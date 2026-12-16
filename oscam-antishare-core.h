#ifndef OSCAM_ANTISHARE_CORE_H_
#define OSCAM_ANTISHARE_CORE_H_

#include <stdint.h>

#define AS_USR_LEN       64
#define AS_MAX_PAIRS     32
#define AS_DELTAS        8
#define AS_ACCT_TABLE    1024
#define AS_MAX_PROFILES  256

enum { AS_ACT_NONE = 0, AS_ACT_LOG = 1, AS_ACT_BAN = 2 };

typedef struct
{
	char     user[AS_USR_LEN];
	int      streams;
	int      exempt;
	int      off;       /* rule kept in the file but disabled */
} as_profile;

typedef struct
{
	int enabled;
	int max_action;                /* AS_ACT_LOG (report only) or AS_ACT_BAN */
	int default_period_ms;         /* internal warm-up ECM period, not an operator setting */
	int min_period_ms, max_period_ms, min_samples;
	double alive_factor;
	int alive_grace_ms, overlap_margin_ms, confirm_periods;
	int def_streams;               /* allowed distinct active SIDs per account */
	int ban_base_sec;              /* fixed ban length */
	as_profile prof[AS_MAX_PROFILES];
	int nprof;
} as_conf;

typedef struct
{
	int action, ban_sec;
	int streams, ips;
	int shared_cw;
	int period_ms, period_src, period_jitter_ms;
	double period_confidence;
	int level_changed, exempt;
	char reason[192];
} as_result;

typedef struct as_core as_core;

typedef struct
{
	char usr[AS_USR_LEN];
	int streams, ips, action, ban_left_sec;
	int shared_cw;
	int64_t last_seen_ms;
} as_acct_row;

typedef struct
{
	uint16_t caid;
	uint32_t prid;
	uint16_t srvid;
	int period_ms, src;
} as_chan_row;

void as_conf_defaults(as_conf *c);
as_core *as_core_new(void);
void as_core_free(as_core *s);

/* Call after Anti-Cascading has finalized the ECM result. CW is the 16-byte decoded
 * control word; it is compared in memory only as an advisory cross-IP overlap signal
 * and is never persisted. now_mono_ms must be CLOCK_MONOTONIC milliseconds. Per-service
 * ECM timing is learned automatically; a small built-in warm-up fallback is internal only. */
as_result as_core_ecm_ok(as_core *s, const as_conf *c, const char *usr,
                         uint16_t caid, uint32_t prid, uint16_t srvid,
                         const uint8_t cw[16], const uint8_t ip[16], int64_t now_mono_ms);

int as_core_snapshot_accounts(as_core *s, const as_conf *c, int64_t now_mono_ms,
                              as_acct_row *rows, int max);
int as_core_snapshot_channels(as_core *s, const as_conf *c, int64_t now_mono_ms,
                              as_chan_row *rows, int max);

/* Authentication-time IP ownership. A different IP cannot take ownership until
 * lock_ms has elapsed since the current owner was established. Same-IP reconnects
 * are always allowed and do not extend the lock. On takeover, stream observations
 * are reset (an account ban is kept). remaining_sec is optional and is set on rejection.
 */
enum { AS_LOGIN_REJECT = 0, AS_LOGIN_SAME = 1, AS_LOGIN_OWNER_SET = 2, AS_LOGIN_SWITCH = 3 };
int as_core_login_ip(as_core *s, const char *usr, const uint8_t ip[16],
                     int64_t now_mono_ms, int lock_ms, int *remaining_sec);
void as_core_unban(as_core *s, const char *usr);

#endif
