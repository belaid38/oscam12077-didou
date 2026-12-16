#ifndef MODULE_ANTISHARE_H_
#define MODULE_ANTISHARE_H_

#ifdef CS_ANTICASC
void as_init(void);
void as_chk(struct s_client *cl, ECM_REQUEST *er);
int as_client_login(struct s_client *cl);
void as_unban(const char *usr);
#ifdef WEBIF
struct templatevars;
struct uriparams;
char *as_webif_page(struct templatevars *vars, struct uriparams *params);
#endif
#else
static inline void as_init(void) { }
static inline void as_chk(struct s_client *UNUSED(cl), ECM_REQUEST *UNUSED(er)) { }
static inline int as_client_login(struct s_client *UNUSED(cl)) { return 1; }
static inline void as_unban(const char *UNUSED(usr)) { }
#endif

#endif
