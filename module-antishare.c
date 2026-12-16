#define MODULE_LOG_PREFIX "antishare"

#include "globals.h"

#ifdef CS_ANTICASC

#include <errno.h>
#include <limits.h>
#include <math.h>
#include <time.h>
#ifndef _WIN32
#include <unistd.h>
#endif

#include "module-antishare.h"
#include "oscam-antishare-core.h"
#include "oscam-client.h"
#include "oscam-config.h"
#include "oscam-failban.h"
#include "oscam-lock.h"
#include "oscam-llist.h"
#include "oscam-net.h"
#include "oscam-string.h"
#include "oscam-time.h"
#include "oscam-work.h"

extern CS_MUTEX_LOCK fakeuser_lock;

#ifdef WEBIF
#include "module-webif-lib.h"
#include "module-webif-tpl.h"
#endif

/* =============================================================================
 *  oscam.antishare  -  written in the same style as oscam.conf / oscam.user
 *
 *    [antishare]   focused protection settings (enabled, maxsids, ban, IP lock)
 *    [account]     optional username exemption
 *
 * ECM cadence is learned automatically by the core. Legacy reader, channel,
 * and group sections are accepted but ignored so older files still load.
 *
 *  The active policy is confirmed concurrent-SID detection and IP ownership.
 *  Legacy country, relay, score, sensitivity and parallel-IP settings are ignored.
 * ============================================================================= */

#define AS_CFG_FILE    "oscam.antishare"
#define AS_OLD_STATE_FILE "oscam.antishare.state"   /* no longer used; deleted at start */
#define AS_TEXT_MAX    24000
#define AS_OWNER_ACTIVE_SEC 60   /* an IP counts as "in use" if it sent an ECM (or connected) this recently */

typedef struct
{
	as_conf c;                       /* what the engine uses                     */
	int     ban_minutes;
	int     ip_lock_minutes;          /* cooldown between different source-IP owners */
} as_cfg;

static as_core        *g_core;
static as_cfg         *g_cfg;
static pthread_mutex_t g_lock;
static int             g_ready;

static const char *const level_name[] = { "OK", "WARNING", "BAN" };

/* ----------------------------------------------------------------------------- helpers */

/* strict number parsing: "abc9" or "" is an error, never silently 0 */
static int parse_num(const char *s, double *out)
{
	char *end = NULL;
	double v;
	errno = 0;
	if(!s || !*s) { return 0; }
	v = strtod(s, &end);
	if(end == s || errno == ERANGE || !isfinite(v)) { return 0; }
	while(*end == ' ' || *end == '\t' || *end == '\r' || *end == '\n') { end++; }
	if(*end != 0) { return 0; }
	*out = v;
	return 1;
}

static void cfg_defaults(as_cfg *g)
{
	memset(g, 0, sizeof(*g));
	as_conf_defaults(&g->c);
	g->ban_minutes = 10;
	g->ip_lock_minutes = 5;
	g->c.ban_base_sec = 600;
}

static void warn_add(char *warn, size_t wsz, int ln, const char *msg, const char *what)
{
	size_t l = strlen(warn);
	if(l + 8 >= wsz) { return; }
	if(ln > 0) { snprintf(warn + l, wsz - l, "line %d: %s '%s'\n", ln, msg, what); }
	else       { snprintf(warn + l, wsz - l, "%s '%s'\n", msg, what); }
}

/* ----------------------------------------------------------------------------- parser */

enum { SEC_NONE, SEC_GLOBAL, SEC_READER, SEC_CHANNEL, SEC_ACCOUNT, SEC_GROUP };

typedef struct
{
	int kind, ln;
	char user[64];
	int ms, ex, off;
} blk;

static void blk_reset(blk *b, int kind, int ln)
{
	memset(b, 0, sizeof(*b));
	b->kind = kind; b->ln = ln; b->ms = -1;
}

static int blk_flush(as_cfg *g, blk *b, char *warn, size_t wsz, int show_lines)
{
	int lnr = show_lines ? b->ln : 0;
	if(b->kind != SEC_ACCOUNT) return 0; /* legacy reader/channel/group sections are ignored */
	if(!b->user[0]) { warn_add(warn, wsz, lnr, "[account] needs user", ""); return 1; }
	if(g->c.nprof >= AS_MAX_PROFILES) { warn_add(warn, wsz, lnr, "too many [account] sections", ""); return 1; }
	as_profile *p = &g->c.prof[g->c.nprof++];
	memset(p, 0, sizeof(*p));
	p->streams = b->ms; p->exempt = b->ex; p->off = b->off;
	cs_strncpy(p->user, b->user, sizeof(p->user));
	return 0;
}

/* sets one option of an [account] block; returns 0 if the key is not one of them */
static int blk_option(blk *b, const char *key, const char *val, char *warn, size_t wsz, int lnr, int *errors)
{
	double v;
	if(!strcmp(key, "enabled"))            /* rule on/off: enabled = 0 keeps the rule but disables it */
	{
		if(!parse_num(val, &v) || (v != 0 && v != 1))
			{ warn_add(warn, wsz, lnr, "enabled must be 0 or 1, not", val); (*errors)++; }
		else b->off = !(int)v;
		return 1;
	}
	if(!strcmp(key, "countries")) return 1; /* removed legacy GeoIP option */
	if(!strcmp(key, "maxips") || !strcmp(key, "ips"))
	{
		/* Legacy per-account IP caps are accepted but no longer enforced.
		 * Source-IP ownership is handled exclusively by the five-minute IP lock. */
		if(!parse_num(val, &v) || v < 0 || v > 32)
		{ warn_add(warn, wsz, lnr, "legacy maxips must be a number 0..32, not", val); (*errors)++; }
		return 1;
	}
	if(!strcmp(key, "maxsids") || !strcmp(key, "maxstreams") || !strcmp(key, "sids") || !strcmp(key, "exempt"))
	{
		int ok = parse_num(val, &v);
		int isex = !strcmp(key, "exempt");
		if(!ok || (isex ? (v != 0 && v != 1) : (v < 1 || v > 32)))
		{
			warn_add(warn, wsz, lnr, isex ? "exempt must be 0 or 1, not" : "maxsids must be a number 1..32; use exempt=1 to bypass the guard, not", val);
			(*errors)++;
			return 1;
		}
		if(isex) b->ex = (int)v;
		else b->ms = (int)v;
		return 1;
	}
	return 0;
}

#define NUMKEYS_MAX 32
typedef struct { const char *name, *alias; double lo, hi; } gkey;
static const gkey gkeys[] =
{
	{ "enabled",      NULL,               0,   1 },
	{ "maxsids",      "maxstreams",       1,   32 },
	{ "bantime",      "ban_minutes",      1,   100000 },
	{ "iplock",       "ip_lock_minutes",1,   1440 },
	{ "confirm",      "confirm_periods",  2,   10 },
	{ "alivefactor",  "alive_factor",     1.2, 4.0 },
	{ "minecmtime",   "min_period",       0.5, 60 },
	{ "maxecmtime",   "max_period",       2,   600 },
	{ "minsamples",   "min_samples",      3,   8 },
	{ "grace",        "alive_grace_ms",   0,   30000 },
	{ "margin",       "overlap_margin_ms",0,   30000 },
	{ NULL, NULL, 0, 0 }
};

static void apply_num(as_cfg *g, const char *name, double v)
{
	as_conf *c = &g->c;
	if(!strcmp(name, "enabled")) c->enabled = (int)v;
	else if(!strcmp(name, "maxsids")) c->def_streams = (int)v;
	else if(!strcmp(name, "bantime")) g->ban_minutes = (int)v;
	else if(!strcmp(name, "iplock")) g->ip_lock_minutes = (int)v;
	else if(!strcmp(name, "confirm")) c->confirm_periods = (int)v;
	else if(!strcmp(name, "alivefactor")) c->alive_factor = v;
	else if(!strcmp(name, "minecmtime")) c->min_period_ms = (int)(v * 1000);
	else if(!strcmp(name, "maxecmtime")) c->max_period_ms = (int)(v * 1000);
	else if(!strcmp(name, "minsamples")) c->min_samples = (int)v;
	else if(!strcmp(name, "grace")) c->alive_grace_ms = (int)v;
	else if(!strcmp(name, "margin")) c->overlap_margin_ms = (int)v;
}

/* Parses a whole settings text.  Returns the number of errors; bad lines are
 * skipped and described in warn[]. */
static int cfg_parse(const char *text, as_cfg *g, char *warn, size_t wsz, int show_lines)
{
	int errors = 0, ln = 0, sec = SEC_NONE;
	blk b;
	char *copy = strdup(text), *save = NULL, *line;
	cfg_defaults(g);
	warn[0] = 0;
	if(!copy) return 1;
	blk_reset(&b, SEC_NONE, 0);

	for(line = strtok_r(copy, "\n", &save); line; line = strtok_r(NULL, "\n", &save))
	{
		char buf[512];
		int lnr;
		ln++;
		lnr = show_lines ? ln : 0;
		if(strlen(line) >= sizeof(buf)) { warn_add(warn, wsz, lnr, "line too long", "maximum 510 characters"); errors++; continue; }
		cs_strncpy(buf, line, sizeof(buf));
		{ char *hash = strchr(buf, '#'); if(hash) *hash = 0; }
		trim(buf);
		if(!buf[0] || buf[0] == ';') continue;

		/* ---- [section] ---- */
		if(buf[0] == '[')
		{
			char *close = strchr(buf, ']');
			if(!close || close == buf + 1) { warn_add(warn, wsz, lnr, "bad section header", buf); errors++; continue; }
			*close = 0;
			errors += blk_flush(g, &b, warn, wsz, show_lines);
			if(!strcasecmp(buf + 1, "antishare") || !strcasecmp(buf + 1, "global")) sec = SEC_GLOBAL;
			else if(!strcasecmp(buf + 1, "reader"))  sec = SEC_READER;
			else if(!strcasecmp(buf + 1, "channel")) sec = SEC_CHANNEL;
			else if(!strcasecmp(buf + 1, "account")) sec = SEC_ACCOUNT;
			else if(!strcasecmp(buf + 1, "group"))   sec = SEC_GROUP;
			else { warn_add(warn, wsz, lnr, "unknown section (use antishare or account):", buf + 1); errors++; sec = SEC_NONE; }
			blk_reset(&b, sec, ln);
			continue;
		}

		char *eq = strchr(buf, '=');
		char *key, *val;
		if(!eq) { warn_add(warn, wsz, lnr, "expected key = value:", buf); errors++; continue; }
		*eq = 0;
		key = buf; val = eq + 1;
		trim(key); trim(val);
		if(sec == SEC_GROUP || sec == SEC_READER || sec == SEC_CHANNEL) continue; /* obsolete Anti-Share overrides */

		/* Legacy Anti-Share group overrides are accepted but no longer applied. */
		if(sec == SEC_NONE && (!strcmp(key, "group") || !strcmp(key, "reader") || !strcmp(key, "channel"))) continue;

		/* ---- legacy one-line account form ---- */
		if(sec == SEC_NONE && !strcmp(key, "user"))
		{
			blk lb; char *sv = NULL, *tok, tmp[300];
			blk_reset(&lb, SEC_ACCOUNT, ln);
			cs_strncpy(tmp, val, sizeof(tmp));
			tok = strtok_r(tmp, " \t", &sv);
			if(!tok) { warn_add(warn, wsz, lnr, "missing value for", key); errors++; continue; }
			cs_strncpy(lb.user, tok, sizeof(lb.user));
			for(tok = strtok_r(NULL, " \t", &sv); tok; tok = strtok_r(NULL, " \t", &sv))
			{
				char *e2 = strchr(tok, '=');
				if(!e2) { warn_add(warn, wsz, lnr, "expected option=value:", tok); errors++; break; }
				*e2++ = 0;
				if(!blk_option(&lb, tok, e2, warn, wsz, lnr, &errors)) { warn_add(warn, wsz, lnr, "unknown option", tok); errors++; break; }
			}
			errors += blk_flush(g, &lb, warn, wsz, show_lines);
			continue;
		}

		/* ---- keys inside [account] ---- */
		if(sec == SEC_ACCOUNT)
		{
			if(!strcmp(key, "user")) cs_strncpy(b.user, val, sizeof(b.user));
			else if(blk_option(&b, key, val, warn, wsz, lnr, &errors)) { }
			else { warn_add(warn, wsz, lnr, "unknown setting in [account]:", key); errors++; }
			continue;
		}

		/* ---- [antishare] / global keys ---- */
		if(!strcmp(key, "penalty") || !strcmp(key, "action"))
		{
			if(!strcasecmp(val, "log")) g->c.max_action = AS_ACT_LOG;
			else if(!strcasecmp(val, "ban") || !strcasecmp(val, "delay") || !strcasecmp(val, "fake")) g->c.max_action = AS_ACT_BAN;   /* delay/fake of old files = ban */
			else { warn_add(warn, wsz, lnr, "penalty must be log or ban, not", val); errors++; }
		}
		else if(!strcmp(key, "relaycheck") || !strcmp(key, "relay_check") || !strcmp(key, "relaypenalty") || !strcmp(key, "relay_action") ||
		        !strcmp(key, "relayhours") || !strcmp(key, "relay_hours") || !strcmp(key, "relaychannels") || !strcmp(key, "relay_channels") ||
		        !strcmp(key, "sensitivity") || !strcmp(key, "speed") || !strcmp(key, "zaplimit") || !strcmp(key, "zap_limit") ||
		        !strcmp(key, "delaytime") || !strcmp(key, "delay_ms") || !strcmp(key, "forgettime") || !strcmp(key, "forgive_hours") ||
		        !strcmp(key, "warn_after") || !strcmp(key, "delay_after") || !strcmp(key, "fake_after") || !strcmp(key, "ban_after"))
		{ /* Removed score, relay and sensitivity options: ignored so older files still load. */ }
		else if(!strcmp(key, "countries") || !strcmp(key, "countrypenalty") ||
		        !strcmp(key, "country_mode") || !strcmp(key, "unknowncountry") ||
		        !strcmp(key, "exemptips") || !strcmp(key, "watchclean") || !strcmp(key, "watch_clean_minutes") || !strcmp(key, "maxbantime") || !strcmp(key, "ban_max_hours"))
		{ /* Removed GeoIP and exemptips options: ignored so older files still load. */ }
		else if(!strcmp(key, "readertime") || !strcmp(key, "ecmtime") || !strcmp(key, "maxips") || !strcmp(key, "ips"))
		{
			/* Legacy reader timing and IP caps are ignored; timing is automatic and
			 * IP ownership is handled by the authentication lock. */
		}
		else
		{
			const gkey *k;
			for(k = gkeys; k->name; k++) if(!strcmp(key, k->name) || (k->alias && !strcmp(key, k->alias))) break;
			if(!k->name) { warn_add(warn, wsz, lnr, "unknown setting", key); errors++; }
			else
			{
				double v;
				if(!parse_num(val, &v) || v < k->lo || v > k->hi)
				{
					char msg[80];
					snprintf(msg, sizeof(msg), "%s must be a number %g..%g, not", k->name, k->lo, k->hi);
					warn_add(warn, wsz, lnr, msg, val); errors++;
				}
				else
				{
					apply_num(g, k->name, v);
				}
			}
		}
	}
	errors += blk_flush(g, &b, warn, wsz, show_lines);
	free(copy);
	if(g->c.min_period_ms >= g->c.max_period_ms)
		{ warn_add(warn, wsz, 0, "minecmtime must be less than maxecmtime", "ecm time range"); errors++; }
	/* Timing is automatic. Keep a 10-second internal warm-up fallback only. */
	g->c.default_period_ms = 10000;
	/* The Anti-Share policy uses one authoritative signal: confirmed concurrent SIDs. */
	g->c.ban_base_sec = g->ban_minutes * 60;
	return errors;
}

/* ----------------------------------------------------------------------------- files */

static char *cfg_path(char *dst, size_t sz, const char *file)
{
	return get_config_filename(dst, sz, file);
}

static int read_text_file(const char *path, char *out, size_t sz)
{
	FILE *fp = fopen(path, "r");
	if(!fp) { return -1; }
	size_t n = fread(out, 1, sz - 1, fp);
	int too_large = (n == sz - 1 && fgetc(fp) != EOF);
	int failed = ferror(fp);
	out[n] = 0;
	fclose(fp);
	return failed ? -1 : too_large ? -2 : 0;
}

static int write_text_file(const char *path, const char *text)
{
	char tmp[320];
	FILE *fp;
	int rc = 0;
	if(snprintf(tmp, sizeof(tmp), "%s.tmp", path) >= (int)sizeof(tmp)) return -1;
	fp = fopen(tmp, "w");
	if(!fp) return -1;
	if(fputs(text, fp) < 0 || fflush(fp) != 0) rc = -1;
#ifndef _WIN32
	if(rc == 0 && fsync(fileno(fp)) != 0) rc = -1;
#endif
	if(fclose(fp) != 0) rc = -1;
	if(rc == 0 && rename(tmp, path) != 0) rc = -1;
	if(rc != 0) remove(tmp);
	return rc;
}

/* ----------------------------------------------------------------------------- start-up */

static int64_t now_ms(void)
{
#ifdef CLOCK_MONOTONIC
	struct timespec ts;
	if(clock_gettime(CLOCK_MONOTONIC, &ts) == 0)
		return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
#endif
	struct timeb tp;
	cs_ftime(&tp);
	return (int64_t)tp.time * 1000 + tp.millitm;
}

static void core_ensure(void)   /* call with g_lock held */
{
	if(!g_core && g_cfg->c.enabled)
	{
		g_core = as_core_new();
		if(!g_core) { return; }
	}
}

static void log_summary(void)
{
	int i, exempt = 0;
	for(i = 0; i < g_cfg->c.nprof && i < AS_MAX_PROFILES; i++) if(g_cfg->c.prof[i].exempt) exempt++;
	cs_log("antishare %s (%s): concurrent-SID guard=%d | ban=%d min | IP lock=%d min | %d exempt account(s)",
	       g_cfg->c.enabled ? "ON" : "OFF", g_cfg->c.max_action < AS_ACT_BAN ? "log only" : "ban", g_cfg->c.def_streams, g_cfg->ban_minutes,
	       g_cfg->ip_lock_minutes, exempt);
}

void as_init(void)
{
	SAFE_MUTEX_INIT(&g_lock, NULL);
	g_cfg = calloc(1, sizeof(*g_cfg));
	if(!g_cfg) { return; }
	cfg_defaults(g_cfg);

	char path[256], warn[2048];
	char *text = malloc(AS_TEXT_MAX);
	if(text && read_text_file(cfg_path(path, sizeof(path), AS_CFG_FILE), text, AS_TEXT_MAX) == 0)
	{
		as_cfg *tmp = calloc(1, sizeof(*tmp));
		if(tmp)
		{
			int e = cfg_parse(text, tmp, warn, sizeof(warn), 1);
			*g_cfg = *tmp;
			free(tmp);
			if(e) { cs_log("antishare: %d problem(s) in %s (those lines are ignored):\n%s", e, AS_CFG_FILE, warn); }
		}
	}
	free(text);
	{ char old[256]; remove(cfg_path(old, sizeof(old), AS_OLD_STATE_FILE)); }   /* results are not kept across restarts */
	g_ready = 1;
	SAFE_MUTEX_LOCK(&g_lock);
	core_ensure();
	SAFE_MUTEX_UNLOCK(&g_lock);
	log_summary();
}

/* ----------------------------------------------------------------------------- unban */

/* The operator removed a ban (failban page or API): drop the engine's record too,
 * otherwise the next ECM would ban the account again for the remaining time. */
void as_unban(const char *usr)
{
	if(!g_ready || !usr || !*usr) return;
	SAFE_MUTEX_LOCK(&g_lock);
	as_core_unban(g_core, usr);
	SAFE_MUTEX_UNLOCK(&g_lock);
}

/* ----------------------------------------------------------------------------- login policy */

/* Latest-IP-Wins is enforced at authentication time. The current IP owns the
 * account for ip_lock_minutes; different IPs are rejected during that window.
 * After it expires, the next different IP takes over and old-IP sessions stop. */
int as_client_login(struct s_client *cl)
{
	struct s_client *old;
	uint8_t ip[16] = { 0 };
	char usr[AS_USR_LEN];
	int enabled = 0, login_result = AS_LOGIN_SAME, remaining = 0, owner_active = 0;
	if(!g_ready || !cl || cl->typ != 'c' || !cl->account || !cl->account->usr[0]) return 1;
	if(get_module(cl)->listenertype == LIS_DVBAPI) return 1;
#ifdef CS_CACHEEX
	if(cl->account->cacheex.mode) return 1;
#endif
#ifdef IPV6SUPPORT
	memcpy(ip, &cl->ip, 16);
#else
	ip[10] = 0xFF; ip[11] = 0xFF;
	memcpy(ip + 12, &cl->ip, sizeof(cl->ip));
#endif
	cs_strncpy(usr, cl->account->usr, sizeof(usr));

	/* Serialize simultaneous logins: exactly one competing IP can take ownership. */
	cs_writelock(__func__, &fakeuser_lock);
	/* The lock only protects a session that is really in use. If no connection from another IP of this
	 * user has been active recently, the user simply moved (WiFi <-> mobile): allow the switch now. */
	{
		time_t nowt = time(NULL);
		for(old = first_client ? first_client->next : NULL; old; old = old->next)
		{
			time_t act;
			if(old == cl || old->typ != 'c' || old->kill || !old->account ||
				strcmp(old->account->usr, usr) || IP_EQUAL(old->ip, cl->ip)) continue;
			act = old->lastecm > old->login ? old->lastecm : old->login;
			if(nowt - act <= AS_OWNER_ACTIVE_SEC) { owner_active = 1; break; }
		}
	}
	SAFE_MUTEX_LOCK(&g_lock);
	enabled = g_cfg && g_cfg->c.enabled;
	if(enabled)
	{
		core_ensure();
		if(g_core)
		{
			int lock_ms = owner_active ? (g_cfg->ip_lock_minutes > 0 ? g_cfg->ip_lock_minutes : 5) * 60 * 1000 : 0;
			login_result = as_core_login_ip(g_core, usr, ip, now_ms(), lock_ms, &remaining);
		}
		else login_result = AS_LOGIN_REJECT;
	}
	SAFE_MUTEX_UNLOCK(&g_lock);

	if(enabled && login_result == AS_LOGIN_REJECT)
	{
		cs_log("antishare: rejected login for user '%s' from IP %s; current IP owner is locked for another %d seconds",
		       usr, cs_inet_ntoa(cl->ip), remaining);
		cs_writeunlock(__func__, &fakeuser_lock);
		return 0; /* caller rejects only this new connection; owner session stays online */
	}

	if(enabled && login_result != AS_LOGIN_SAME)
	{
		for(old = first_client ? first_client->next : NULL; old; old = old->next)
		{
			if(old == cl || old->typ != 'c' || old->kill || !old->account ||
				strcmp(old->account->usr, usr) || IP_EQUAL(old->ip, cl->ip)) continue;
			old->dup = 1;
			old->aureader_list = NULL;
			cs_log("antishare: IP ownership %s for user '%s' -> allow %s, disconnect previous IP %s",
			       login_result == AS_LOGIN_SWITCH ? "switched" : "set", usr,
			       cs_inet_ntoa(cl->ip), cs_inet_ntoa(old->ip));
			kill_thread(old);
		}
	}
	cs_writeunlock(__func__, &fakeuser_lock);
	return 1;
}

/* ----------------------------------------------------------------------------- the hook */

void as_chk(struct s_client *cl, ECM_REQUEST *er)
{
	uint8_t ip[16] = { 0 };
	uint8_t cw[16];
	char usr[AS_USR_LEN];
	as_result r;
	int enabled_now = 0;
	if(!g_ready || !cl || !er || cl->typ != 'c' || !cl->account || !cl->account->usr[0]) return;
	if(get_module(cl)->listenertype == LIS_DVBAPI) return;
#ifdef CS_CACHEEX
	if(cl->account->cacheex.mode) return;      /* a cache-exchange peer is not a viewer */
#endif
	/* called after ac_chk() and before E_FAKE is mapped to E_FOUND; only SUCCESSFUL answers count */
	if(er->rc != E_FOUND && er->rc != E_CACHE1 && er->rc != E_CACHE2 && er->rc != E_CACHEEX) return;
#ifdef IPV6SUPPORT
	memcpy(ip, &cl->ip, 16);
#else
	ip[10] = 0xFF; ip[11] = 0xFF;
	memcpy(ip + 12, &cl->ip, sizeof(cl->ip));
#endif
	memcpy(cw, er->cw, sizeof(cw));
	cs_strncpy(usr, cl->account->usr, sizeof(usr));
	SAFE_MUTEX_LOCK(&g_lock);
	enabled_now = g_cfg && g_cfg->c.enabled;
	if(enabled_now)
	{
		core_ensure();
		if(g_core)
		{
			r = as_core_ecm_ok(g_core, &g_cfg->c, usr,
			                   er->caid, er->prid, er->srvid, cw, ip, now_ms());
		}
		else enabled_now = 0;
	}
	SAFE_MUTEX_UNLOCK(&g_lock);
	if(!enabled_now) return;

	if(r.level_changed)
	{
		if(r.action == AS_ACT_NONE) cs_log("antishare: user '%s' is back to normal", usr);
		else
		{
			const char *src = r.period_src == 1 ? "auto-learned" :
			                   r.period_src == 4 ? "adaptive estimate" : "internal warm-up";
			cs_log("antishare: user '%s' ip %s -> %s | %s | timing %.1fs (%s)%s",
			       usr, cs_inet_ntoa(cl->ip), level_name[r.action], r.reason,
			       r.period_ms / 1000.0, src,
			       r.action == AS_ACT_BAN ? " | temporary ban" : "");
		}
	}

	if(r.action == AS_ACT_BAN)
	{
		cs_add_violation_acosc(cl, usr, r.ban_sec);
		add_job(cl, ACTION_CLIENT_KILL, NULL, 0);
		er->rc = E_DISABLED;
	}
}

/* ============================================================================
 *  Web page (Config -> Anti-Share)
 * ============================================================================ */
#ifdef WEBIF

static const char *last_param(struct uriparams *p, const char *name)
{
	int i; const char *v = NULL;
	for(i = 0; i < p->paramcount; i++) { if(!strcmp(p->params[i], name)) { v = p->values[i]; } }
	return v;
}

/* form value without anything after a line break, so a field can never inject new lines */
static const char *one_line(struct uriparams *p, const char *name, char *buf, size_t sz)
{
	const char *v = last_param(p, name);
	size_t n;
	if(!v) { buf[0] = 0; return buf; }
	cs_strncpy(buf, v, sz);
	n = strcspn(buf, "\r\n");
	buf[n] = 0;
	trim(buf);
	return buf;
}

static void cat(char *dst, size_t sz, const char *fmt, ...) __attribute__((format(printf, 3, 4)));
static void cat(char *dst, size_t sz, const char *fmt, ...)
{
	size_t l = strlen(dst);
	va_list ap;
	if(l + 2 >= sz) return;
	va_start(ap, fmt);
	vsnprintf(dst + l, sz - l, fmt, ap);
	va_end(ap);
}

static int valid_exception_username(const char *name)
{
	size_t i, n = name ? strlen(name) : 0;
	int literal = 0;
	if(n == 0 || n >= AS_USR_LEN) return 0;
	for(i = 0; i < n; i++)
	{
		unsigned char c = (unsigned char)name[i];
		if(c == '*' || c == '?') continue;   /* wildcard, matched by the engine */
		if(!((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z') ||
		     (c >= '0' && c <= '9') || c == '_' || c == '-' || c == '.' || c == '@')) return 0;
		literal++;
	}
	return literal > 0;                       /* "*" alone would exempt everyone */
}

/* The page edits one thing: the list of exempt users. The browser submits one "xn" field per row;
 * rows can be added and removed freely. */
static int collect_users(struct uriparams *p, char (*names)[AS_USR_LEN], int max)
{
	int i, n = 0;
	char buf[160];
	memset(names, 0, (size_t)max * AS_USR_LEN);
	for(i = 0; i < p->paramcount; i++)
	{
		if(!p->params[i] || strcmp(p->params[i], "xn")) continue;
		cs_strncpy(buf, p->values[i] ? p->values[i] : "", sizeof(buf));
		buf[strcspn(buf, "\r\n")] = 0;
		trim(buf);
		if(n < max) cs_strncpy(names[n], buf, AS_USR_LEN);
		n++;
	}
	return n < max ? n : max;
}

static int validate_users(char (*names)[AS_USR_LEN], int n, char *warn, size_t wsz)
{
	int i, errors = 0;
	for(i = 0; i < n; i++)
		if(names[i][0] && !valid_exception_username(names[i]))
		{
			warn_add(warn, wsz, 0, "invalid user name (letters, digits, _ - . @ * ? only)", names[i]);
			errors++;
		}
	return errors;
}

static void form_to_text(struct uriparams *params, char (*names)[AS_USR_LEN], int n, const as_cfg *cur, char *out, size_t sz)
{
	char a[512];
	const char *v;
	int i, j;
	out[0] = 0;
	cat(out, sz, "# oscam.antishare - Anti-Share settings\n[antishare]\n");
	cat(out, sz, "enabled       = %d\n", (v = last_param(params, "as_enabled")) && !strcmp(v, "1") ? 1 : 0);
	cat(out, sz, "penalty       = %s\n", (v = last_param(params, "as_penalty")) && !strcmp(v, "log") ? "log" : "ban");
	cat(out, sz, "maxsids       = %s\n", one_line(params, "as_maxstreams", a, sizeof(a))[0] ? a : "1");
	cat(out, sz, "bantime       = %s\n", one_line(params, "as_bantime", a, sizeof(a))[0] ? a : "10");
	cat(out, sz, "iplock        = %s\n", one_line(params, "as_iplock", a, sizeof(a))[0] ? a : "5");

	for(i = 0; i < n; i++)
	{
		if(!names[i][0] || !valid_exception_username(names[i])) continue;
		for(j = 0; j < i; j++) if(!strcmp(names[j], names[i])) break;
		if(j < i) continue;                               /* duplicate row */
		cat(out, sz, "\n[account]\nuser = %s\nexempt = 1\n", names[i]);
	}

	/* Rules written by hand in the file (own maxsids for a user, or a switched-off rule) are not
	 * shown on the page; keep them when the page saves. */
	if(cur)
		for(i = 0; i < cur->c.nprof && i < AS_MAX_PROFILES; i++)
		{
			const as_profile *p = &cur->c.prof[i];
			if(!p->user[0] || (p->exempt && !p->off) || (!p->exempt && p->streams < 0)) continue;
			for(j = 0; j < n; j++) if(!strcmp(names[j], p->user)) break;
			if(j < n) continue;                           /* the page's list wins */
			cat(out, sz, "\n[account]\nuser = %s\n", p->user);
			if(p->exempt) cat(out, sz, "exempt = 1\n"); else cat(out, sz, "maxsids = %d\n", p->streams);
			if(p->off) cat(out, sz, "enabled = 0\n");
		}
}

static const char *state_html(int ban_left, char *buf, size_t sz)
{
	if(ban_left > 0) { snprintf(buf, sz, "<b style=\"color:#c00\">BANNED</b> %d min", (ban_left + 59) / 60); return buf; }
	return "<span style=\"color:#080\">OK</span>";
}

static void user_html(struct templatevars *vars, const char *user)
{
	tpl_printf(vars, TPLAPPEND, "AS_EXEDIT",
	           "<TR><TD><input name=\"xn\" maxlength=\"63\" value=\"%s\" placeholder=\"username\"></TD>"
	           "<TD style=\"width:1%%\"><input type=\"button\" value=\"Remove\" onclick=\"asDel(this)\"></TD></TR>\n",
	           xml_encode(vars, user));
}

/* After a failed save the page shows what the user typed, not defaults or zeros. */
static void show_field(struct templatevars *vars, struct uriparams *params, int failed,
                       const char *var, const char *field, int value)
{
	char a[64];
	if(failed && last_param(params, field))
	{
		one_line(params, field, a, sizeof(a));
		tpl_addVar(vars, TPLADD, var, xml_encode(vars, a));
	}
	else tpl_printf(vars, TPLADD, var, "%d", value);
}

char *as_webif_page(struct templatevars *vars, struct uriparams *params)
{
	char warn[2048] = "";
	as_cfg *disp = calloc(1, sizeof(*disp));
	as_cfg *cur = calloc(1, sizeof(*cur));
	char (*names)[AS_USR_LEN] = calloc(AS_MAX_PROFILES, AS_USR_LEN);
	int i, failed = 0, nnames = 0;
	if(!disp || !cur || !names || !g_cfg) { free(disp); free(cur); free(names); return tpl_getTpl(vars, "CONFIGANTISHARE"); }
	SAFE_MUTEX_LOCK(&g_lock);
	*cur = *g_cfg;
	SAFE_MUTEX_UNLOCK(&g_lock);

	if(streq(getParam(params, "action"), "execute"))
	{
		if(cfg.http_readonly) { tpl_addMsg(vars, "WebIf is in readonly mode. No changes are possible!"); }
		else
		{
			char *text = malloc(AS_TEXT_MAX);
			if(!text) { tpl_addMsg(vars, "ERROR: not enough memory to save Anti-Share settings"); }
			else
			{
				int e;
				text[0] = 0;
				nnames = collect_users(params, names, AS_MAX_PROFILES);
				e = validate_users(names, nnames, warn, sizeof(warn));
				if(!e)
				{
					form_to_text(params, names, nnames, cur, text, AS_TEXT_MAX);
					e = cfg_parse(text, disp, warn, sizeof(warn), 0);
				}
				if(e) { tpl_addMsg(vars, "Not saved - fix the problems below"); failed = 1; }
				else
				{
					char path[256];
					if(write_text_file(cfg_path(path, sizeof(path), AS_CFG_FILE), text) != 0)
						{ tpl_addMsg(vars, "ERROR: could not write oscam.antishare"); failed = 1; }
					else
					{
						SAFE_MUTEX_LOCK(&g_lock);
						*g_cfg = *disp;
						core_ensure();
						SAFE_MUTEX_UNLOCK(&g_lock);
						log_summary();
						tpl_addMsg(vars, "Saved. Active now, no restart needed.");
					}
				}
				free(text);
			}
		}
	}
	if(!failed)
	{
		SAFE_MUTEX_LOCK(&g_lock);
		*disp = *g_cfg;
		SAFE_MUTEX_UNLOCK(&g_lock);
	}

	{
		const char *en = last_param(params, "as_enabled"), *pen = last_param(params, "as_penalty");
		int on  = failed ? (en && !strcmp(en, "1")) : disp->c.enabled;
		int log = failed ? (pen && !strcmp(pen, "log")) : disp->c.max_action < AS_ACT_BAN;
		if(on) tpl_addVar(vars, TPLADD, "AS_ENABLED_CHK", "checked");
		tpl_addVar(vars, TPLADD, log ? "AS_PEN_LOG" : "AS_PEN_BAN", "selected");
	}
	show_field(vars, params, failed, "AS_MAXSTREAMS", "as_maxstreams", disp->c.def_streams);
	show_field(vars, params, failed, "AS_BANTIME",    "as_bantime",    disp->ban_minutes);
	show_field(vars, params, failed, "AS_IPLOCK",     "as_iplock",     disp->ip_lock_minutes);
	if(warn[0])
		tpl_printf(vars, TPLADD, "AS_WARN", "<TR><TD COLSPAN=\"2\" style=\"color:#c00;white-space:pre-wrap\"><b>Problems:</b>\n%s</TD></TR>", xml_encode(vars, warn));

	/* Exempt users: one row each; rows are added and removed in the browser. */
	if(failed)
		for(i = 0; i < nnames; i++) { if(names[i][0]) user_html(vars, names[i]); }
	else
		for(i = 0; i < disp->c.nprof; i++)
		{
			const as_profile *p = &disp->c.prof[i];
			if(p->user[0] && p->exempt && !p->off) user_html(vars, p->user);
		}

	/* live status */
	{
		as_acct_row *rows = malloc(sizeof(*rows) * 60);
		int na = 0;
		if(rows)
		{
			SAFE_MUTEX_LOCK(&g_lock);
			if(g_core)
			{
				int64_t t = now_ms();
				na = as_core_snapshot_accounts(g_core, &g_cfg->c, t, rows, 60);
			}
			SAFE_MUTEX_UNLOCK(&g_lock);
		}
		for(i = 0; i < na; i++)
		{
			char sb[160];
			tpl_printf(vars, TPLAPPEND, "AS_ACCTROWS",
			           "<TR><TD>%s</TD><TD>%d</TD><TD>%s</TD></TR>\n",
			           xml_encode(vars, rows[i].usr), rows[i].streams,
			           state_html(rows[i].ban_left_sec, sb, sizeof(sb)));
		}
		if(!na) tpl_addVar(vars, TPLADD, "AS_ACCTROWS", "<TR><TD COLSPAN=\"3\">No active users</TD></TR>");
		free(rows);
	}

	free(disp);
	free(cur);
	free(names);
	return tpl_getTpl(vars, "CONFIGANTISHARE");
}
#endif /* WEBIF */

#endif /* CS_ANTICASC */
