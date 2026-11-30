#ifndef TH_H
#define TH_H
#include "relay/relay_types.h"
#include "relay/relay_crypto.h"
#include "relay/relay_cbor.h"
#include "relay/relay_object.h"
#include "relay/relay_prosp.h"
#include "relay/relay_caps.h"
#include "relay/relay_fabric.h"
#include "relay/relay_storage.h"
#include "relay/relay_host_logdev.h"
#include "relay/relay_node.h"
#include "relay/relay_session.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

enum { CAT_UNIT, CAT_VECTOR, CAT_SIM, CAT_FAULT, CAT_N };
extern int g_pass[CAT_N], g_fail[CAT_N]; extern const char *g_catname[CAT_N]; extern int g_verbose;
void th_check(int cat, int ok, const char *file, int line, const char *fmt, ...);
#define CHECK(cat, cond, ...) th_check((cat), !!(cond), __FILE__, __LINE__, __VA_ARGS__)
size_t hexd(const char *h, uint8_t *out, size_t cap);
void hexs(const uint8_t *p, size_t n, char *out);

typedef struct { uint8_t priv[32], x[32], y[32], id[32]; } tkey;
void tkey_gen(tkey *k);
typedef struct { tkey auth; uint8_t ws[32]; uint8_t auth_cose[80]; size_t auth_cose_n; } tworld;
void tworld_init(tworld *w);
/* authority-signed ENROLL credential (bare COSE_Sign1) for the subject key (replacement_key = subject COSE_Key, subject_id = its hash) */
int tcred(const tworld *w, const uint8_t sx[32], const uint8_t sy[32], uint32_t roles, uint64_t pe, uint64_t from, int has_until, uint64_t until, uint8_t *out, size_t cap, size_t *n);
/* generic authority update: type 0 ENROLL,1 CHANGE_ROLES,2 REVOKE,3 ROTATE_KEY,4 POLICY_EPOCH; key may be NULL (null replacement_key) */
int tupd(const tworld *w, int type, const uint8_t subject_id[32], const uint8_t *kx, const uint8_t *ky, uint32_t roles, uint64_t pe, uint8_t *out, size_t cap, size_t *n);
extern uint8_t g_authctx[32];   /* authorization_context written by tb_atom (default 0xAC...; fixtures treat it as a known object) */
typedef struct { relay_host_logdev dev; relay_node node; char path[160]; } tnode;
int tnode_open(tnode *t, tworld *w, const char *name, bool provision, uint32_t roles, uint32_t capacity);
void tnode_reopen(tnode *t, tworld *w);     /* power cycle: reopen log, rerun relay_node_init */
void tnode_close(tnode *t);
/* sign+store a MESSAGE or EVIDENCE etc. locally */
int tnode_message(tnode *t, const char *body, uint8_t oid[32]);

/* ---- parsed-object builders for PROSP tests (not signed; structure+schema validated) ---- */
typedef struct { uint8_t b[2048]; size_t n; uint8_t oid[32]; relay_env env; } tobj;
size_t xnc(uint8_t *out, size_t cap, int op, const uint8_t *args, size_t an, size_t nargs);
size_t xn(uint8_t *out, int op, const uint8_t *args, size_t an, size_t nargs);   /* [op,id16,args...] with valid node id */
size_t x_const(uint8_t *out, int v);
size_t a_sel(uint8_t *out, const uint8_t ent[32], uint32_t pred);
size_t a_term_sel(uint8_t *out, const uint8_t ent[32], uint32_t pred);
size_t a_term_lit(uint8_t *out, int type, long long v, int exp, int unit);
size_t a_uint(uint8_t *out, uint64_t v);
size_t a_b32(uint8_t *out, const uint8_t id[32]);
typedef struct { uint32_t pred, role; } tsr; typedef struct { uint32_t pred; uint8_t src[32]; int closed; } tcr;
int tb_contract(tobj *o, const uint8_t ws[32], const uint8_t origin[32], const uint8_t scope[32], const uint8_t (*ents)[32], int nents,
                const uint8_t *expr, size_t en, const tsr *sr, int nsr, const tcr *cr, int ncr, const uint8_t (*blk)[16], int nblk, int lim_nodes);
int tb_atom(tobj *o, const uint8_t ws[32], const uint8_t ent[32], uint32_t pred, int vt, long long v, int vexp, int unit, const uint8_t src[32], uint64_t seq,
            int ekind, uint64_t evalue, uint32_t eunc, int conf, const uint8_t (*deps)[32], int ndeps, const uint8_t origin[32]);
int tb_cov(tobj *o, const uint8_t ws[32], const uint8_t src[32], const uint8_t scope[32], const uint8_t (*ents)[32], int nents, int ekind, uint64_t es, uint64_t ee, int ngaps);
int tb_inval(tobj *o, const uint8_t ws[32], const uint8_t issuer[32], const uint8_t scope[32], const uint8_t (*targets)[32], int nt, int ekind, uint64_t eff);

int run_unit(void); int run_vectors(void); int run_sim(void); int run_fault(void);
#endif
