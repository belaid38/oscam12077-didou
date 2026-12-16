#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <limits.h>
#include <math.h>
#include "oscam-antishare-core.h"

#define AS_ACCOUNT_PROBES 32
#define AS_PAIR_MIN_GAP_MS 1000

typedef struct
{
	int used;
	uint8_t ip[16];
	uint8_t cw[16];
	int64_t cw_ms;
	uint16_t caid;
	uint32_t prid;
	uint16_t srvid;
	int64_t first_ms, last_ms, last_counted_ms, last_sample_ms;
	/* A separate visit segment is used for concurrency. Long-term timing samples
	 * may survive a pause, but an old visit must not overlap a later return to the
	 * same service. */
	int64_t active_first_ms, active_last_ms, active_counted_ms;
	int active_hits;
	int hits;
	int32_t deltas[AS_DELTAS];
	unsigned delta_count, delta_pos;
	int32_t cand_ms;     /* last gap that was longer than the expected window (maybe the real rhythm) */
	int32_t rhythm_ms;   /* a rhythm confirmed by two equal long gaps: beats a wrong declared time    */
} as_pair;

typedef struct
{
	int used;
	char usr[AS_USR_LEN];
	int64_t last_seen_ms;
	as_pair pair[AS_MAX_PAIRS];
	int overflow_hits;
	int64_t overflow_first_ms, overflow_last_ms, overflow_counted_ms;
	uint8_t overflow_ip[16];
	uint16_t overflow_caid, overflow_srvid;
	uint32_t overflow_prid;
	int64_t shared_cw_ms;
	int64_t ban_until_ms;
	int last_action, streams, ips;
	uint8_t login_ip[16];
	int login_ip_set;
	int64_t login_ip_since_ms; /* monotonic time when the current IP became owner */
} as_acct;

struct as_core { as_acct *acct; };

typedef struct { int period_ms, src, jitter_ms; double confidence; } as_period;

static int clampi(int v, int lo, int hi) { return v < lo ? lo : v > hi ? hi : v; }
static double clampd(double v, double lo, double hi) { return v < lo ? lo : v > hi ? hi : v; }

void as_conf_defaults(as_conf *c)
{
	memset(c, 0, sizeof(*c));
	c->enabled = 0;
	c->max_action = AS_ACT_BAN;            /* enforcement is available when the feature is enabled */
	c->default_period_ms = 10000;
	c->min_period_ms = 1000;
	c->max_period_ms = 120000;
	c->alive_factor = 2.2;
	c->alive_grace_ms = 2000;
	c->overlap_margin_ms = 4000;
	c->def_streams = 1;
	c->ban_base_sec = 600;
	c->confirm_periods = 2;               /* ECMs that confirm a service visit */
	c->min_samples = 3;                   /* gaps needed before the learned cadence is trusted */
}

as_core *as_core_new(void)
{
	as_core *s = calloc(1, sizeof(*s));
	if(!s) return NULL;
	s->acct = calloc(AS_ACCT_TABLE, sizeof(as_acct));
	if(!s->acct) { free(s); return NULL; }
	return s;
}

void as_core_free(as_core *s)
{
	if(!s) return;
	free(s->acct);
	free(s);
}

static uint32_t hash_str(const char *s)
{
	uint32_t h = 2166136261u;
	while(*s) h = (h ^ (uint8_t)*s++) * 16777619u;
	return h;
}

static int glob_match(const char *p, const char *s)
{
	const char *star = NULL, *retry = NULL;
	while(*s)
	{
		if(*p == '?' || *p == *s) { p++; s++; continue; }
		if(*p == '*') { star = p++; retry = s; continue; }
		if(star) { p = star + 1; s = ++retry; continue; }
		return 0;
	}
	while(*p == '*') p++;
	return *p == 0;
}

static as_acct *acct_find(as_core *s, const char *usr)
{
	uint32_t base = hash_str(usr) % AS_ACCT_TABLE;
	int i;
	for(i = 0; i < AS_ACCOUNT_PROBES; i++)
	{
		as_acct *a = &s->acct[(base + i) % AS_ACCT_TABLE];
		if(a->used && strncmp(a->usr, usr, AS_USR_LEN - 1) == 0) return a;
	}
	return NULL;
}

static int account_has_live_pair(const as_acct *a, int64_t now)
{
	int i;
	for(i = 0; i < AS_MAX_PAIRS; i++)
		if(a->pair[i].used && now >= a->pair[i].last_ms && now - a->pair[i].last_ms < 30LL * 60 * 1000) return 1;
	return a->ban_until_ms > now;
}

static as_acct *acct_get(as_core *s, const char *usr, int64_t now)
{
	uint32_t base = hash_str(usr) % AS_ACCT_TABLE;
	as_acct *empty = NULL, *victim = NULL;
	int i;
	for(i = 0; i < AS_ACCOUNT_PROBES; i++)
	{
		as_acct *a = &s->acct[(base + i) % AS_ACCT_TABLE];
		if(a->used && strncmp(a->usr, usr, AS_USR_LEN - 1) == 0) return a;
		if(!a->used) { if(!empty) empty = a; continue; }
		if(now >= a->last_seen_ms && now - a->last_seen_ms > 24LL * 60 * 60 * 1000 &&
		   !account_has_live_pair(a, now) && (!victim || a->last_seen_ms < victim->last_seen_ms)) victim = a;
	}
	/* Scan the full probe window before inserting: an empty slot may precede a
	 * colliding account created before an old slot was recycled. */
	as_acct *slot = empty ? empty : victim;
	if(!slot) return NULL;
	memset(slot, 0, sizeof(*slot));
	slot->used = 1;
	snprintf(slot->usr, sizeof(slot->usr), "%s", usr);
	slot->last_seen_ms = now;
	return slot;
}

/* Reset only observed channel activity. Account ownership and an active ban
 * deliberately survive IP changes and service resets. */
static void clear_stream_history(as_acct *a)
{
	memset(a->pair, 0, sizeof(a->pair));
	a->overflow_hits = 0;
	a->overflow_first_ms = a->overflow_last_ms = a->overflow_counted_ms = 0;
	a->streams = a->ips = 0;
}

static const as_profile *profile_for(const as_conf *c, const char *usr)
{
	int i, n = clampi(c->nprof, 0, AS_MAX_PROFILES);
	for(i = 0; i < n; i++)
		if(!c->prof[i].off && c->prof[i].user[0] && glob_match(c->prof[i].user, usr)) return &c->prof[i];
	return NULL;
}

static int cmp_i32(const void *a, const void *b)
{
	int32_t x = *(const int32_t *)a, y = *(const int32_t *)b;
	return (x > y) - (x < y);
}

/* Median of the measured gaps between this account's successful answers on this channel+IP.
 * NOTE: this is the REQUEST rhythm of one viewer (what the sharing check needs), measured from
 * successful answers; it is not proof of the head-end's crypto period. */
static int pair_measured(const as_conf *c, const as_pair *p, as_period *out)
{
	int32_t v[AS_DELTAS], dev[AS_DELTAS];
	int n = p->delta_count < AS_DELTAS ? (int)p->delta_count : AS_DELTAS, i;
	if(n < c->min_samples) return 0;
	memcpy(v, p->deltas, sizeof(int32_t) * n);
	qsort(v, n, sizeof(int32_t), cmp_i32);
	memset(out, 0, sizeof(*out));
	out->period_ms = (n & 1) ? v[n / 2] : (int)(((int64_t)v[n/2 - 1] + v[n/2]) / 2);
	for(i = 0; i < n; i++)
	{
		int64_t d = (int64_t)p->deltas[i] - out->period_ms;
		if(d < 0) d = -d;
		dev[i] = (int32_t)d;
	}
	qsort(dev, n, sizeof(int32_t), cmp_i32);
	out->jitter_ms = (n & 1) ? dev[n / 2] : (int)(((int64_t)dev[n/2 - 1] + dev[n/2]) / 2);
	out->confidence = clampd((double)n / (double)(c->min_samples + 2), 0.0, 1.0) *
	                  (1.0 - clampd(2.0 * out->jitter_ms / (double)(out->period_ms > 0 ? out->period_ms : 1), 0.0, 1.0) * 0.5);
	out->src = 1;
	return 1;
}

/* ECM cadence is learned per account/service/IP from successful answers.
 * The 10-second value is an internal warm-up fallback, not an operator setting. */
static as_period pair_period(const as_conf *c, const as_pair *p)
{
	as_period out, m;
	memset(&out, 0, sizeof(out));
	out.period_ms = c->default_period_ms;
	if(pair_measured(c, p, &m)) return m;
	if(p->rhythm_ms > 0 && (double)p->rhythm_ms > 1.4 * out.period_ms)
	{ out.period_ms = p->rhythm_ms; out.src = 4; out.confidence = 0.5; }
	return out;
}

static int64_t alive_window(const as_conf *c, as_period p)
{
	double v = c->alive_factor * p.period_ms + c->alive_grace_ms + 2.0 * p.jitter_ms;
	double cap = 4.0 * p.period_ms + 30000.0;
	if(v > cap) v = cap;
	if(v < p.period_ms) v = p.period_ms;
	return (int64_t)v;
}

/* Concurrency tracking deliberately uses a shorter session window than the
 * timing learner. A viewer who leaves a channel must not keep that old service
 * "active" merely because its normal ECM timeout is generous. */
static int64_t concurrency_window(const as_conf *c, as_period p)
{
	double v = 1.5 * p.period_ms + c->alive_grace_ms + 2.0 * p.jitter_ms;
	double cap = 2.0 * p.period_ms + 5000.0;
	if(v > cap) v = cap;
	if(v < p.period_ms) v = p.period_ms;
	return (int64_t)v;
}

static void reason_add(as_result *r, const char *fmt, int a, int b)
{
	size_t n = strlen(r->reason);
	if(n >= sizeof(r->reason) - 1) return;
	snprintf(r->reason + n, sizeof(r->reason) - n, fmt, a, b);
}

static void reason_add_text(as_result *r, const char *text)
{
	size_t n = strlen(r->reason);
	if(n >= sizeof(r->reason) - 1) return;
	snprintf(r->reason + n, sizeof(r->reason) - n, "%s", text);
}

static void pair_reset_run(as_pair *p, int64_t now)
{
	p->first_ms = now;
	p->last_ms = now;
	p->last_counted_ms = now;
	p->last_sample_ms = now;
	p->hits = 1;
}

static void push_delta(as_pair *p, int32_t d)
{
	p->deltas[p->delta_pos++ % AS_DELTAS] = d;
	if(p->delta_count < UINT_MAX) p->delta_count++;
}

static void pair_sample(as_pair *p, const as_conf *c, int64_t now)
{
	{
		as_period pp = pair_period(c, p);
		int64_t live = concurrency_window(c, pp);
		int64_t min_gap = pp.period_ms / 2;
		if(min_gap < AS_PAIR_MIN_GAP_MS) min_gap = AS_PAIR_MIN_GAP_MS;
		if(!p->active_last_ms || now < p->active_last_ms || now - p->active_last_ms > live)
		{
			p->active_first_ms = now;
			p->active_hits = 1;
			p->active_counted_ms = now;
			p->active_last_ms = now;
		}
		else if(now - p->active_counted_ms >= min_gap)
		{
			if(p->active_hits < INT_MAX) p->active_hits++;
			p->active_counted_ms = now;
			p->active_last_ms = now;
		}
	}
	if(!p->last_ms || now < p->last_ms)
	{
		pair_reset_run(p, now);
		p->last_sample_ms = now;
		p->last_ms = now;
		return;
	}
	as_period before = pair_period(c, p);
	int64_t win = alive_window(c, before);
	if(now - p->last_ms > win)
	{
		/* Longer than the expected window. Either the viewer really left, or the expected time is
		 * wrong (reader value too small). Two equal long gaps in a row mean a steady rhythm: keep the
		 * session and learn from it instead of throwing it away. */
		int64_t gap = now - p->last_ms;
		int64_t cap = c->max_period_ms < 60000 ? c->max_period_ms : 60000;
		if(gap >= c->min_period_ms && gap <= cap)
		{
			if(p->cand_ms > 0 && (gap > p->cand_ms ? gap - p->cand_ms : p->cand_ms - gap) * 100 <= 35LL * p->cand_ms)
			{
				if(p->delta_count == 0) push_delta(p, p->cand_ms);
				push_delta(p, (int32_t)gap);
				p->rhythm_ms = (int32_t)gap; p->cand_ms = (int32_t)gap;
				if(p->hits < INT_MAX) p->hits++;
				p->last_counted_ms = now; p->last_sample_ms = now; p->last_ms = now;
				return;
			}
			p->cand_ms = (int32_t)gap;
		}
		else p->cand_ms = 0;
		p->rhythm_ms = 0;
		pair_reset_run(p, now);
		p->last_ms = now;
		return;
	}
	if(!p->rhythm_ms) p->cand_ms = 0;
	int64_t delta = now - p->last_sample_ms;
	if(delta >= c->min_period_ms && delta <= c->max_period_ms)
	{
		push_delta(p, (int32_t)delta);
		p->last_sample_ms = now;
	}
	else if(delta > c->max_period_ms)
	{
		p->last_sample_ms = now;
	}
	as_period after = pair_period(c, p);
	int64_t min_gap = after.period_ms / 2;
	if(min_gap < AS_PAIR_MIN_GAP_MS) min_gap = AS_PAIR_MIN_GAP_MS;
	if(now - p->last_counted_ms >= min_gap)
	{
		if(p->hits < INT_MAX) p->hits++;
		p->last_counted_ms = now;
	}
	p->last_ms = now;
}

static as_pair *pair_get(as_acct *a, const uint8_t ip[16], uint16_t caid,
                         uint32_t prid, uint16_t sid, int64_t now,
                         const as_conf *c)
{
	as_pair *freep = NULL, *expired = NULL;
	int i;
	for(i = 0; i < AS_MAX_PAIRS; i++)
	{
		as_pair *p = &a->pair[i];
		if(p->used && p->caid == caid && p->prid == prid && p->srvid == sid && !memcmp(p->ip, ip, 16)) return p;
		if(!p->used && !freep) freep = p;
		if(p->used && now >= p->last_ms && now - p->last_ms > concurrency_window(c, pair_period(c, p)) &&
		   (!expired || p->last_ms < expired->last_ms)) expired = p;
	}
	as_pair *p = freep ? freep : expired;
	if(!p) return NULL;
	memset(p, 0, sizeof(*p));
	p->used = 1;
	memcpy(p->ip, ip, 16);
	p->caid = caid; p->prid = prid; p->srvid = sid;
	return p;
}

static void eval_streams(as_acct *a, const as_conf *c, int64_t now, int *streams, int *ips)
{
	as_pair *active[AS_MAX_PAIRS];
	int n = 0, i, j, k, best_sids = 0, best_ips = 0;
	int overflow_active = a->overflow_hits >= c->confirm_periods &&
		now >= a->overflow_last_ms &&
		now - a->overflow_last_ms <= concurrency_window(c, (as_period){ c->default_period_ms, 0, 0, 0.0 });

	for(i = 0; i < AS_MAX_PAIRS; i++)
	{
		as_pair *p = &a->pair[i];
		if(!p->used || p->active_hits < c->confirm_periods || now < p->active_last_ms) continue;
		if(now - p->active_last_ms > concurrency_window(c, pair_period(c, p))) continue;
		active[n++] = p;
	}

	/* A SID is one service, not one (service, IP) pair. Count distinct SIDs and
	 * distinct source IPs at the same instant. A user switching channels on one
	 * IP therefore remains one active SID; two IPs on the same SID are reflected
	 * by the IP limit, not double-counted as two SIDs. */
	for(i = 0; i < n + (overflow_active ? 1 : 0); i++)
	{
		int64_t t = i < n ? active[i]->active_first_ms : a->overflow_first_ms;
		uint16_t sid_caid[AS_MAX_PAIRS + 1];
		uint32_t sid_prid[AS_MAX_PAIRS + 1];
		uint16_t sid_srvid[AS_MAX_PAIRS + 1];
		uint8_t seen_ip[AS_MAX_PAIRS + 1][16];
		int nsid = 0, nip = 0;

		for(j = 0; j < n; j++)
		{
			as_pair *p = active[j];
			int margin = c->overlap_margin_ms;
			/* A banned account is watched more closely. */
			if(a->ban_until_ms > now) margin = margin * 3 / 4;
			int half_period = pair_period(c, p).period_ms / 2;
			/* A large user-configured margin must not erase real concurrent traffic. */
			if(margin > half_period) margin = half_period;
			if(p->active_first_ms > t || p->active_last_ms - margin <= t) continue;
			for(k = 0; k < nsid; k++)
				if(sid_caid[k] == p->caid && sid_prid[k] == p->prid && sid_srvid[k] == p->srvid) break;
			if(k == nsid)
			{
				sid_caid[nsid] = p->caid;
				sid_prid[nsid] = p->prid;
				sid_srvid[nsid] = p->srvid;
				nsid++;
			}
			for(k = 0; k < nip; k++) if(!memcmp(seen_ip[k], p->ip, 16)) break;
			if(k == nip) memcpy(seen_ip[nip++], p->ip, 16);
		}

		int overflow_margin = c->overlap_margin_ms;
		if(a->ban_until_ms > now) overflow_margin = overflow_margin * 3 / 4;
		if(overflow_margin > c->default_period_ms / 2) overflow_margin = c->default_period_ms / 2;
		if(overflow_active && a->overflow_first_ms <= t &&
		   a->overflow_last_ms - overflow_margin > t)
		{
			for(k = 0; k < nsid; k++)
				if(sid_caid[k] == a->overflow_caid && sid_prid[k] == a->overflow_prid &&
				   sid_srvid[k] == a->overflow_srvid) break;
			if(k == nsid)
			{
				sid_caid[nsid] = a->overflow_caid;
				sid_prid[nsid] = a->overflow_prid;
				sid_srvid[nsid] = a->overflow_srvid;
				nsid++;
			}
			for(k = 0; k < nip; k++) if(!memcmp(seen_ip[k], a->overflow_ip, 16)) break;
			if(k == nip) memcpy(seen_ip[nip++], a->overflow_ip, 16);
		}

		if(nsid > best_sids || (nsid == best_sids && nip > best_ips))
		{
			best_sids = nsid;
			best_ips = nip;
		}
	}

	*streams = best_sids;
	*ips = best_ips;
}

static int cw_nonzero(const uint8_t cw[16])
{
	int i;
	for(i = 0; i < 16; i++) if(cw[i]) return 1;
	return 0;
}

/* Diagnostic only: viewers independently watching the same encrypted service
 * normally receive the same CW during its validity period. A cross-IP match is
 * useful correlation context, but is not proof of sharing and never causes a ban. */
static int cw_seen_on_other_ip(const as_acct *a, const as_pair *current,
                               const uint8_t cw[16], const as_conf *c, int64_t now)
{
	int i;
	if(!cw_nonzero(cw)) return 0;
	for(i = 0; i < AS_MAX_PAIRS; i++)
	{
		const as_pair *p = &a->pair[i];
		int64_t window;
		if(!p->used || p == current || !p->cw_ms || now < p->cw_ms) continue;
		if(p->caid != current->caid || p->prid != current->prid || p->srvid != current->srvid) continue;
		if(!memcmp(p->ip, current->ip, 16) || memcmp(p->cw, cw, 16)) continue;
		window = alive_window(c, pair_period(c, p));
		if(window < 3000) window = 3000;
		if(now - p->cw_ms <= window && p->hits >= 1) return 1;
	}
	return 0;
}

as_result as_core_ecm_ok(as_core *s, const as_conf *c, const char *usr,
                         uint16_t caid, uint32_t prid, uint16_t srvid,
                         const uint8_t cw[16], const uint8_t ip[16], int64_t now)
{
	as_result r;
	memset(&r, 0, sizeof(r));
	if(!s || !c || !c->enabled || !usr || !*usr || !cw || !ip || now < 0) return r;
	as_acct *a = acct_get(s, usr, now);
	if(!a) { snprintf(r.reason, sizeof(r.reason), "account table full; observation skipped"); return r; }
	const as_profile *pf = profile_for(c, usr);
	int lim_streams = (pf && pf->streams >= 0) ? pf->streams : c->def_streams;
	r.exempt = pf ? pf->exempt : 0;

	/* A completed ban starts a fresh observation window. Old channel visits
	 * must not cause an immediate second ban when the account returns. */
	if(a->ban_until_ms && a->ban_until_ms <= now)
	{
		a->ban_until_ms = 0;
		clear_stream_history(a);
		a->last_action = AS_ACT_NONE;
		r.level_changed = 1;
	}
	a->last_seen_ms = now;
	as_pair *p = pair_get(a, ip, caid, prid, srvid, now, c);
	if(p)
	{
		if(cw_seen_on_other_ip(a, p, cw, c, now))
		{
			r.shared_cw = 1;
			a->shared_cw_ms = now;
		}
		pair_sample(p, c, now);
		memcpy(p->cw, cw, 16);
		p->cw_ms = now;
	}
	else
	{
		/* The table is full. Keep one bounded overflow session without mixing
		 * different SIDs/IPs into a fictitious long-running stream. A change of
		 * service or source resets this marker; it never evicts a tracked session. */
		int same_overflow = a->overflow_last_ms && now >= a->overflow_last_ms &&
			now - a->overflow_last_ms <= concurrency_window(c, (as_period){ c->default_period_ms, 0, 0, 0.0 }) &&
			a->overflow_caid == caid && a->overflow_prid == prid && a->overflow_srvid == srvid &&
			!memcmp(a->overflow_ip, ip, 16);
		if(!same_overflow)
		{
			a->overflow_first_ms = now;
			a->overflow_counted_ms = now;
			memcpy(a->overflow_ip, ip, 16);
			a->overflow_caid = caid; a->overflow_prid = prid; a->overflow_srvid = srvid;
			a->overflow_hits = 1;
		}
		else if(now - a->overflow_counted_ms >= c->default_period_ms / 2)
		{
			if(a->overflow_hits < INT_MAX) a->overflow_hits++;
			a->overflow_counted_ms = now;
		}
		a->overflow_last_ms = now;
	}

	int streams = 0, ips = 0;
	eval_streams(a, c, now, &streams, &ips);
	a->streams = streams; a->ips = ips;
	r.streams = streams; r.ips = ips;
	if(p)
	{
		as_period pp = pair_period(c, p);
		r.period_ms = pp.period_ms; r.period_src = pp.src;
		r.period_jitter_ms = pp.jitter_ms; r.period_confidence = pp.confidence;
	}
	else { r.period_ms = c->default_period_ms; }

	if(lim_streams > 0 && streams > lim_streams) reason_add(&r, "%d active SIDs (allowed %d); ", streams, lim_streams);
	if(r.shared_cw) reason_add_text(&r, "CW also observed on another IP (diagnostic only); ");
	if(r.exempt) return r;

	int action = AS_ACT_NONE;
	if(lim_streams > 0 && streams > lim_streams)
	{
		/* A confirmed multi-service overlap is the only Anti-Share violation. */
		if(c->max_action <= AS_ACT_LOG)
		{
			/* Log-only mode: report the violation, never block. */
			reason_add(&r, "confirmed concurrent SIDs %d (allowed %d); log only; ", streams, lim_streams);
			action = AS_ACT_LOG;
		}
		else
		{
			if(a->ban_until_ms <= now)
			{
				int64_t sec = c->ban_base_sec;   /* fixed duration, no escalation */
				a->ban_until_ms = now + sec * 1000;
				r.ban_sec = (int)sec;
				r.level_changed = 1;
				reason_add(&r, "confirmed concurrent SIDs %d (allowed %d); immediate ban; ", streams, lim_streams);
			}
			else r.ban_sec = (int)((a->ban_until_ms - now + 999) / 1000);
			action = AS_ACT_BAN;
		}
	}
	else if(a->ban_until_ms > now)
	{
		action = AS_ACT_BAN;
		r.ban_sec = (int)((a->ban_until_ms - now + 999) / 1000);
	}
	r.action = action;
	r.level_changed = r.level_changed || action != a->last_action;
	a->last_action = action;
	return r;
}

static int row_cmp(const void *a, const void *b)
{
	const as_acct_row *x = a, *y = b;
	return (x->last_seen_ms < y->last_seen_ms) - (x->last_seen_ms > y->last_seen_ms);
}

int as_core_snapshot_accounts(as_core *s, const as_conf *c, int64_t now, as_acct_row *rows, int max)
{
	int i, n = 0;
	if(!s || !c || !rows || max <= 0) return 0;
	for(i = 0; i < AS_ACCT_TABLE && n < max; i++)
	{
		as_acct *a = &s->acct[i];
		if(!a->used || now < a->last_seen_ms || now - a->last_seen_ms > 10LL * 60 * 1000) continue;
		as_acct_row *r = &rows[n++];
		memset(r, 0, sizeof(*r));
		snprintf(r->usr, sizeof(r->usr), "%s", a->usr);
		eval_streams(a, c, now, &r->streams, &r->ips);
		r->action = a->last_action;
		r->shared_cw = a->shared_cw_ms && now >= a->shared_cw_ms && now - a->shared_cw_ms <= 10LL * 60 * 1000;
		r->last_seen_ms = a->last_seen_ms;
		r->ban_left_sec = a->ban_until_ms > now ? (int)((a->ban_until_ms - now) / 1000) : 0;
	}
	qsort(rows, n, sizeof(*rows), row_cmp);
	return n;
}

static int chanrow_cmp(const void *a, const void *b)
{
	const as_chan_row *x = a, *y = b;
	if(x->caid != y->caid) return (int)x->caid - (int)y->caid;
	if(x->prid != y->prid) return x->prid < y->prid ? -1 : 1;
	return (int)x->srvid - (int)y->srvid;
}

int as_core_snapshot_channels(as_core *s, const as_conf *c, int64_t now, as_chan_row *rows, int max)
{
	int i, j, n = 0;
	if(!s || !c || !rows || max <= 0) return 0;
	for(i = 0; i < AS_ACCT_TABLE; i++)
	{
		as_acct *a = &s->acct[i];
		if(!a->used) continue;
		for(j = 0; j < AS_MAX_PAIRS; j++)
		{
			as_pair *p = &a->pair[j];
			if(!p->used || now < p->last_ms || now - p->last_ms > 15LL * 60 * 1000) continue;
			int k;
			for(k = 0; k < n; k++) if(rows[k].caid == p->caid && rows[k].prid == p->prid && rows[k].srvid == p->srvid) break;
			if(k == n)
			{
				if(n >= max) continue;
				memset(&rows[n], 0, sizeof(rows[n]));
				rows[n].caid = p->caid; rows[n].prid = p->prid; rows[n].srvid = p->srvid;
				rows[n].period_ms = c->default_period_ms; rows[n].src = 0;
				k = n++;
			}
			as_period pp = pair_period(c, p);
			if(rows[k].src == 0 || pp.src == 1 || pp.src == 3)
			{
				rows[k].period_ms = pp.period_ms;
				rows[k].src = pp.src;
			}
		}
	}
	qsort(rows, n, sizeof(*rows), chanrow_cmp);
	return n;
}

int as_core_login_ip(as_core *s, const char *usr, const uint8_t ip[16],
                     int64_t now, int lock_ms, int *remaining_sec)
{
	as_acct *a;
	int reset = 0;
	if(remaining_sec) *remaining_sec = 0;
	if(!s || !usr || !*usr || !ip || now < 0 || lock_ms < 0) return AS_LOGIN_REJECT;
	a = acct_get(s, usr, now);
	if(!a) return AS_LOGIN_REJECT;

	if(a->login_ip_set && memcmp(a->login_ip, ip, 16) == 0)
	{
		/* Same-IP reconnects are allowed, but never extend the ownership lock. */
		a->last_seen_ms = now;
		return AS_LOGIN_SAME;
	}

	if(a->login_ip_set)
	{
		int64_t elapsed = now >= a->login_ip_since_ms ? now - a->login_ip_since_ms : 0;
		if(elapsed < lock_ms)
		{
			if(remaining_sec) *remaining_sec = (int)((lock_ms - elapsed + 999) / 1000);
			a->last_seen_ms = now;
			return AS_LOGIN_REJECT;
		}
		reset = 1;
	}
	if(reset)
	{
		/* A new IP starts with clean stream observations, but it must not erase
		 * an account ban. Otherwise an IP switch becomes a trivial way to evade it. */
		clear_stream_history(a);
		a->last_action = a->ban_until_ms > now ? AS_ACT_BAN : AS_ACT_NONE;
	}
	memcpy(a->login_ip, ip, 16);
	a->login_ip_set = 1;
	a->login_ip_since_ms = now;
	a->last_seen_ms = now;
	return reset ? AS_LOGIN_SWITCH : AS_LOGIN_OWNER_SET;
}

void as_core_unban(as_core *s, const char *usr)
{
	if(!s || !usr || !*usr) return;
	as_acct *a = acct_find(s, usr);
	/* Forget everything about the account (ban, observed SIDs, IP owner), so it cannot
	 * be banned again from what was seen before. Clearing the slot is safe: lookups
	 * always scan the whole probe window. */
	if(a) memset(a, 0, sizeof(*a));
}
