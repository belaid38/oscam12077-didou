/* Regression test / simulator for the focused concurrent-SID guard.
 * Build: gcc -O2 -Wall -Wextra -I. devtools/antishare_sim.c oscam-antishare-core.c -o /tmp/antishare_sim -lm
 * Every viewer of a channel gets the same ECM in a crypto period. The group and
 * reader-hint fields of the fixtures are kept only to prove they change nothing. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "oscam-antishare-core.h"

typedef struct { const char *usr; uint64_t grp; int ip; int chan; int T; int64_t start, end; int64_t jit; int rdp; } viewer;
typedef struct { int64_t t; const viewer *v; int64_t n; } ev;
static int cmp(const void *a, const void *b){ int64_t x=((ev*)a)->t,y=((ev*)b)->t; return (x>y)-(x<y); }

typedef struct { int maxact, cw_matches; int64_t first[3]; int streams, ips; } outcome;

/* Group assignments and reader ECM hints are accepted but must not alter the detector. */
static as_result sim_ecm(as_core *s, const as_conf *c, const char *usr,
                         uint64_t ignored_group, uint16_t caid, uint32_t prid,
                         uint16_t srvid, const uint8_t cw[16], const uint8_t ip[16],
                         int ignored_reader_hint_ms, int64_t now_ms)
{
	(void)ignored_group;
	(void)ignored_reader_hint_ms;
	return as_core_ecm_ok(s, c, usr, caid, prid, srvid, cw, ip, now_ms);
}

static outcome simulate(const as_conf *c, const viewer *vs, int nv)
{
	as_core *s = as_core_new();
	size_t cap = 400000, ne = 0, k; ev *evs = malloc(sizeof(ev) * cap); int i; outcome o; memset(&o,0,sizeof(o));
	for(i=0;i<nv;i++)
		for(int64_t t=vs[i].start; t<vs[i].end; t+=vs[i].T){
			int64_t j = vs[i].jit ? (rand()%(2*vs[i].jit+1))-vs[i].jit : 0;
			if(ne>=cap){ fprintf(stderr,"cap\n"); exit(2); }
			evs[ne].t=t+j; evs[ne].v=&vs[i]; evs[ne].n=t/vs[i].T; ne++;
		}
	qsort(evs, ne, sizeof(ev), cmp);
	for(k=0;k<ne;k++){
		const viewer *v=evs[k].v; uint8_t ip[16]={0}, h[16]={0}; ip[0]=10; ip[3]=(uint8_t)v->ip;
		uint64_t hv=(uint64_t)v->chan*1000003ULL+evs[k].n; memcpy(h,&hv,8);
		as_result r = sim_ecm(s,c,v->usr,v->grp,0x1830,0,(uint16_t)v->chan,h,ip,v->rdp,100000+evs[k].t);
		if(r.shared_cw) o.cw_matches++;
		if(r.action>o.maxact) o.maxact=r.action;
		if(r.action && !o.first[r.action]) o.first[r.action]=(evs[k].t-v->start)/1000;
		if(r.streams>o.streams) o.streams=r.streams;
		if(r.ips>o.ips) o.ips=r.ips;
	}
	free(evs); as_core_free(s); return o;
}

static int run(const char *name, const as_conf *c, const viewer *vs, int nv, int expect)
{
	outcome o = simulate(c, vs, nv);
	int ok = (o.maxact==expect);
	printf("%-58s %s  action=%d (expected %d) activeSIDs<=%d sourceIPs<=%d", name, ok?"PASS":"FAIL", o.maxact, expect, o.streams, o.ips);
	if(o.maxact) printf("   first at: %llds",(long long)o.first[o.maxact]);
	printf("\n"); return ok;
}

static int run_exact(const char *name, const as_conf *c, const viewer *vs, int nv,
                     int expect_action, int expect_sids, int expect_ips)
{
	outcome o = simulate(c, vs, nv);
	int ok = o.maxact == expect_action && o.streams == expect_sids && o.ips == expect_ips;
	printf("%-58s %s  action=%d/%d activeSIDs=%d/%d sourceIPs=%d/%d\n",
	       name, ok ? "PASS" : "FAIL", o.maxact, expect_action,
	       o.streams, expect_sids, o.ips, expect_ips);
	return ok;
}

static int run_cw_diagnostic(const char *name, const as_conf *c, const viewer *vs, int nv)
{
	outcome o = simulate(c, vs, nv);
	int ok = o.maxact == AS_ACT_NONE && o.cw_matches > 0;
	printf("%-58s %s  action=%d CW-overlap-events=%d (diagnostic only)\n",
	       name, ok ? "PASS" : "FAIL", o.maxact, o.cw_matches);
	return ok;
}

#define MIN(x) ((x)*60000LL)
#define H(x)   ((x)*3600000LL)

static as_conf mk(void){ as_conf c; as_conf_defaults(&c); c.enabled=1; c.max_action=AS_ACT_BAN; return c; }

int main(void)
{
	srand(7);
	int ok=1;
	as_conf c = mk();
	/* the server of the user: Reader1 = 5 s, Reader2 = 15 s */
	const int R1=5000, R2=15000;

	puts("--- normal people are never touched ---");
	{ viewer v[]={{"alice",0,1,101,R1,MIN(1),MIN(60),300,R1}};   ok&=run("1  one viewer, 5 s ECM cadence, 1h", &c, v, 1, 0); }
	{ viewer v[]={{"bob",0,2,102,R2,MIN(1),MIN(60),300,R2}};     ok&=run("2  one viewer, 15 s ECM cadence, 1h", &c, v, 1, 0); }
	{ viewer v[]={{"zap",0,3,101,R1,MIN(5),MIN(5)+40000,200,R1},{"zap",0,3,102,R2,MIN(5)+40000,MIN(5)+80000,200,R2},
	              {"zap",0,3,101,R1,MIN(5)+80000,MIN(5)+100000,200,R1},{"zap",0,3,102,R2,MIN(5)+100000,MIN(30),200,R2}};
	  ok&=run("3  heavy zapper (4 channel changes in 100 s)", &c, v, 4, 0);
	}
	{ viewer v[]={{"erin",0,9,102,R2,MIN(5),MIN(20),300,R2},{"erin",0,10,102,R2,MIN(20)+3000,MIN(40),300,R2}};
	  ok&=run("4  IP CHANGE: old IP stops, new IP starts (3 s gap)", &c, v, 2, 0); }
	{ viewer v[]={{"erin",0,9,102,R2,MIN(5),MIN(20),300,R2},{"erin",0,10,102,R2,MIN(20)-4000,MIN(40),300,R2}};
	  ok&=run("5  IP CHANGE with a 4 s overlap (ECM in flight)", &c, v, 2, 0); }
	{ viewer v[]={{"gus",0,20,102,R2,MIN(5),MIN(20),400,R2},{"gus",0,21,101,R1,MIN(20),MIN(50),300,R1},{"gus",0,22,102,R2,MIN(50),MIN(80),300,R2}};
	  ok&=run("6  IP change and channel change at once", &c, v, 3, 0); }
	{ viewer v[]={{"hank",0,14,102,R2,MIN(5),MIN(7),300,R2},{"hank",0,15,102,R2,MIN(5),MIN(5)+12000,300,R2}};
	  ok&=run("7  12 s double-up is forgiven", &c, v, 2, 0); }
	{ viewer v[]={{"zap15",0,16,102,R2,MIN(5),MIN(5)+20000,0,R2},
	              {"zap15",0,16,101,R2,MIN(5)+20000,MIN(5)+40000,0,R2},
	              {"zap15",0,16,102,R2,MIN(5)+40000,MIN(5)+60000,0,R2}};
	  ok&=run("7a sequential 20 s visits on a 15 s ECM channel", &c, v, 3, 0); }

	puts("--- sharing is caught fast (strict) ---");
	{ viewer v[]={{"carol",0,4,101,R1,MIN(5),MIN(30),300,R1},{"carol",0,5,101,R1,MIN(5),MIN(30),300,R1}};
	  ok&=run("8  same SID on 2 IPs remains non-banned", &c, v, 2, 0);
	  ok&=run_exact("8a same service on 2 IPs = 1 SID + 2 IPs", &c, v, 2, 0, 1, 2); }
	{ viewer v[]={{"carol",0,4,101,R1,MIN(5),MIN(30),300,R1},{"carol",0,5,101,R1,MIN(5)+7000,MIN(30),300,R1}};
	  ok&=run_exact("8b same SID on 2 IPs with 7 s ECM phase offset", &c, v, 2, 0, 1, 2); }
	{ viewer v[]={{"carol",0,4,102,R2,MIN(5),MIN(30),300,R2},{"carol",0,5,102,R2,MIN(5),MIN(30),300,R2}};
	  ok&=run("9  same 15 s SID on 2 IPs is not a ban reason", &c, v, 2, 0); }
	{ viewer v[]={{"dave",0,6,101,R1,MIN(5),MIN(40),300,R1},{"dave",0,7,102,R2,MIN(5),MIN(40),300,R2},{"dave",0,8,101,R1,MIN(5),MIN(40),300,R1}};
	  ok&=run("10 SHARE, 3 IPs on two services", &c, v, 3, AS_ACT_BAN); }
	{ viewer v[]={{"ivy",0,16,102,R2,MIN(5),MIN(40),300,R2},{"ivy",0,16,101,R1,MIN(5),MIN(40),300,R1}};
	  ok&=run("11 ONE IP, two channels at once (2 TVs), default 1 SID", &c, v, 2, AS_ACT_BAN);
	  ok&=run_exact("11a two simultaneous services on one IP", &c, v, 2, AS_ACT_BAN, 2, 1); }
	{ viewer v[]={{"near",0,17,101,R1,MIN(5),MIN(30),0,R1},
	              {"near",0,17,102,R1,MIN(5)+7000,MIN(30),0,R1}};
	  ok&=run("11b two active services with a 7 s start offset", &c, v, 2, AS_ACT_BAN); }
	{ viewer v[]={{"kim",0,18,101,R1,MIN(5),MIN(40),300,R1},{"kim",0,19,101,R1,MIN(5),MIN(40),300,0}};
	  ok&=run("12 same SID on reader and cache IPs is diagnostic", &c, v, 2, 0); }
	{ viewer v[]={{"nok",0,18,101,R1,MIN(5),MIN(40),300,0},{"nok",0,19,101,R1,MIN(5),MIN(40),300,0}};
	  ok&=run("13 same SID with automatic timing is not banned", &c, v, 2, 0); }

	puts("--- rules and exceptions ---");
	{ as_conf f=c; strcpy(f.prof[0].user,"frank"); f.prof[0].streams=2; f.nprof=1;
	  viewer v[]={{"frank",0,11,101,R1,MIN(5),MIN(25),300,R1},{"frank",0,11,102,R2,MIN(5),MIN(25),300,R2}};
	  ok&=run("15 [account] frank maxstreams=2 (2 TVs, one IP)", &f, v, 2, 0); }
	{ as_conf f=c; strcpy(f.prof[0].user,"vip_*"); f.prof[0].streams=2; f.nprof=1;
	  viewer v[]={{"vip_one",1ULL<<4,30,101,R1,MIN(5),MIN(25),300,R1},{"vip_one",1ULL<<4,30,102,R2,MIN(5),MIN(25),300,R2}};
	  ok&=run("16 account wildcard overrides the global SID limit", &f, v, 2, 0); }
	{ as_conf f=c; strcpy(f.prof[0].user,"vip_*"); f.prof[0].exempt=1; f.prof[0].streams=-1; f.nprof=1;
	  viewer v[]={{"vip_ali",0,30,101,R1,MIN(5),MIN(40),300,R1},{"vip_ali",0,31,101,R1,MIN(5),MIN(40),300,R1}};
	  ok&=run("17 [account] vip_* exempt", &f, v, 2, 0); }
	{ viewer v[]={{"zeroip",0,32,101,R1,MIN(5),MIN(30),300,R1},{"zeroip",0,33,101,R1,MIN(5),MIN(30),300,R1}};
	  ok&=run("17a two source IPs on one SID are not a ban reason", &c, v, 2, 0);
	  ok&=run_cw_diagnostic("17c identical CW across IPs is diagnostic only", &c, v, 2); }

	puts("--- automatic ECM timing ---");
	{ viewer v[]={{"mal",0,40,102,R2,MIN(5),MIN(40),300,3000}};
	  ok&=run("18 one viewer on a 15 s cadence remains allowed", &c, v, 1, 0); }
	{ viewer v[]={{"auto",0,60,101,R1,MIN(5),MIN(30),300,3000},{"auto",0,61,102,R2,MIN(5),MIN(30),300,40000}};
	  ok&=run("19 auto-learning detects two overlapping SIDs despite legacy hints", &c, v, 2, AS_ACT_BAN); }
	{ viewer v[]={{"slow",0,62,102,40000,MIN(5),MIN(40),600,10000},{"slow",0,63,103,40000,MIN(5),MIN(40),600,10000}};
	  ok&=run("20 two slow 40 s SIDs are detected without reader settings", &c, v, 2, AS_ACT_BAN); }

	puts("--- how fast? (violation starts when the 2nd stream is confirmed) ---");
	{ as_conf f=mk();
	  viewer v1[]={{"x",0,4,101,R1,MIN(5),MIN(60),300,R1},{"x",0,5,102,R2,MIN(5),MIN(60),300,R2}};
	  ok&=run("22 two SIDs, 5 s cadence",&f,v1,2,AS_ACT_BAN);
	  viewer v2[]={{"x",0,4,102,R2,MIN(5),MIN(60),300,R2},{"x",0,5,103,R2,MIN(5),MIN(60),300,R2}};
	  ok&=run("23 two SIDs, 15 s cadence",&f,v2,2,AS_ACT_BAN);
	  viewer v3[]={{"x",0,4,101,R1,MIN(5),MIN(60),300,R1},{"x",0,4,102,R2,MIN(5),MIN(60),300,R2}};
	  ok&=run("24 1 IP, 2 TVs (1 extra stream)",&f,v3,2,AS_ACT_BAN); }

	puts("--- IP ownership lock ---");
	{
		as_core *a = as_core_new();
		uint8_t ip1[16]={10,0,0,1}, ip2[16]={10,0,0,2};
		int rem = 0;
		int64_t mono = 1000000;
		int first = as_core_login_ip(a, "locktest", ip1, mono, 300000, &rem);
		int reject = as_core_login_ip(a, "locktest", ip2, mono + 299000, 300000, &rem);
		int rem_ok = rem == 1;
		int same = as_core_login_ip(a, "locktest", ip1, mono + 299500, 300000, &rem);
		int still_reject = as_core_login_ip(a, "locktest", ip2, mono + 299999, 300000, &rem);
		int sw = as_core_login_ip(a, "locktest", ip2, mono + 300000, 300000, &rem);
		int reject_old = as_core_login_ip(a, "locktest", ip1, mono + 300001, 300000, &rem);
		int same_new = as_core_login_ip(a, "locktest", ip2, mono + 450000, 300000, &rem);
		int sw_back = as_core_login_ip(a, "locktest", ip1, mono + 600000, 300000, &rem);
		int p = first == AS_LOGIN_OWNER_SET && reject == AS_LOGIN_REJECT && rem_ok &&
		        same == AS_LOGIN_SAME && still_reject == AS_LOGIN_REJECT &&
		        sw == AS_LOGIN_SWITCH && reject_old == AS_LOGIN_REJECT &&
		        same_new == AS_LOGIN_SAME && sw_back == AS_LOGIN_SWITCH;
		printf("%-58s %s\n", "28 first IP owns 5 min; same IP reconnect does not extend", p?"PASS":"FAIL"); ok &= p;
		as_core_free(a);
	}

	/* Duplicate/burst ECMs must not confirm a second service: each active SID
	 * needs independently spaced successful ECM activity. */
	{
		as_conf f=mk(); as_core *a=as_core_new();
		uint8_t ip[16]={10,0,0,61}, h[16]={0};
		uint64_t hv=1; memcpy(h,&hv,8);
		sim_ecm(a,&f,"burst",0,0x1830,0,201,h,ip, R1,100000);
		hv=2; memcpy(h,&hv,8);
		sim_ecm(a,&f,"burst",0,0x1830,0,202,h,ip, R1,100000);
		hv=3; memcpy(h,&hv,8);
		sim_ecm(a,&f,"burst",0,0x1830,0,201,h,ip, R1,100100);
		hv=4; memcpy(h,&hv,8);
		as_result burst=sim_ecm(a,&f,"burst",0,0x1830,0,202,h,ip, R1,100100);
		hv=5; memcpy(h,&hv,8);
		sim_ecm(a,&f,"burst",0,0x1830,0,201,h,ip, R1,105000);
		hv=6; memcpy(h,&hv,8);
		as_result confirmed=sim_ecm(a,&f,"burst",0,0x1830,0,202,h,ip, R1,105000);
		int pass=burst.action!=AS_ACT_BAN && confirmed.action==AS_ACT_BAN;
		printf("%-58s %s\n", "33 ECM bursts do not fake a second active SID", pass?"PASS":"FAIL"); ok &= pass;
		as_core_free(a);
	}

	/* Log-only mode reports but never blocks; a disabled rule is ignored; the IP lock
	 * only applies while the owner is in use (the caller passes lock_ms = 0 otherwise). */
	{ as_conf f=c; f.max_action=AS_ACT_LOG;
	  viewer v[]={{"ivy",0,16,102,R2,MIN(5),MIN(40),300,R2},{"ivy",0,16,101,R1,MIN(5),MIN(40),300,R1}};
	  ok&=run("34 log-only mode: violation is logged, never banned", &f, v, 2, AS_ACT_LOG); }
	{ as_conf f=c; strcpy(f.prof[0].user,"vip_*"); f.prof[0].exempt=1; f.prof[0].streams=-1; f.prof[0].off=1; f.nprof=1;
	  viewer v[]={{"vip_ali",0,30,101,R1,MIN(5),MIN(40),300,R1},{"vip_ali",0,30,102,R2,MIN(5),MIN(40),300,R2}};
	  ok&=run("35 disabled exempt rule is ignored (user is banned)", &f, v, 2, AS_ACT_BAN); }
	{
		as_core *a=as_core_new(); uint8_t ip1[16]={10,0,0,1}, ip2[16]={10,0,0,2}; int rem=0, r1, r2, r3, pass;
		r1=as_core_login_ip(a,"mover",ip1,1000,300000,&rem);
		r2=as_core_login_ip(a,"mover",ip2,2000,300000,&rem);   /* owner in use: refused */
		r3=as_core_login_ip(a,"mover",ip2,3000,0,&rem);        /* owner idle/closed: allowed now */
		pass = r1==AS_LOGIN_OWNER_SET && r2==AS_LOGIN_REJECT && r3==AS_LOGIN_SWITCH;
		printf("%-58s %s\n", "36 IP switch allowed at once when owner is not in use", pass?"PASS":"FAIL"); ok &= pass;
		as_core_free(a);
	}

	printf("\n%s\n", ok?"ALL PASS":"SOME FAILED");
	return !ok;
}
