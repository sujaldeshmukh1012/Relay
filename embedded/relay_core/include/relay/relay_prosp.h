/* PROSP evaluator (core/spec/05-prosp.md). Pure, bounded, allocation-free. */
#ifndef RELAY_PROSP_H
#define RELAY_PROSP_H
#include "relay_types.h"
#include "relay_cbor.h"
#include "relay_object.h"

#define RELAY_MAX_SOURCE_RULES 32
#define RELAY_MAX_EVIDENCE     64      /* design bound on atoms resident for one evaluation */
#define RELAY_MAX_COVERAGE     16
#define RELAY_MAX_INVALIDATIONS 16
#define RELAY_MAX_MEMBERS      16
#define RELAY_MAX_OUT_IDS      64

typedef struct { uint8_t type; int8_t exp; int64_t i; const uint8_t *p; uint16_t n; } relay_tv; /* typed value: 0 bool,1 int,2 fixed(i*10^exp),3 tstr,4 bstr */
typedef struct { uint8_t is_sel; uint16_t unit; uint32_t pred; const uint8_t *ent; relay_tv v; } relay_term;

typedef struct {
  uint8_t op, depth, parent, nelems, cval;
  uint8_t id[16];
  uint32_t k;                          /* THRESHOLD k */
  const uint8_t *raw; uint16_t rawn;   /* raw encoded argument bytes: all args for leaves; k item for THRESHOLD */
} relay_xnode;                          /* args are parsed lazily from raw: keeps one node ~40 B */
typedef struct { relay_xnode n[RELAY_MAX_NODES]; uint8_t count; uint8_t max_depth; uint8_t obligations; } relay_expr;

/* Parse+validate expression: node ids, arity, nodes<=128, depth<=16. 0 / 1003 / 1201 / 1206. */
int relay_expr_parse(relay_cur c, relay_expr *ex);
/* canonical encoding of the expression, optionally replacing nodes (repl[i]: 0 none, 1 FALSE-const, 2 TRUE-const) */
int relay_expr_encode(const relay_expr *ex, const uint8_t *repl, uint8_t *out, size_t cap, size_t *n);
void relay_const_node_id(uint8_t value, uint8_t id[16]);

typedef struct { uint32_t pred, role; } relay_srule;
typedef struct { uint32_t pred; uint64_t max_age; uint8_t kind, minc; } relay_frule;
typedef struct { uint32_t pred; const uint8_t *src; bool closed; } relay_crule;
typedef struct {
  uint8_t id[32], ws[32], origin[32];
  uint32_t version; const uint8_t *scope_id; uint8_t nents; relay_cur ents_cur; /* cursor at entity_ids array */
  relay_expr ex;
  relay_srule sr[RELAY_MAX_SOURCE_RULES]; uint8_t nsr;
  relay_frule fr[RELAY_MAX_SOURCE_RULES]; uint8_t nfr;
  relay_crule cr[RELAY_MAX_SOURCE_RULES]; uint8_t ncr;
  uint8_t trust_policy[32];
  uint16_t lim_nodes; uint8_t lim_depth; uint16_t lim_obl;
  uint8_t blockers[RELAY_MAX_SOURCE_RULES]; uint8_t nblk;   /* node indexes of global BLOCK nodes */
  bool valid; bool unsupported;   /* !valid: Eval yields INVALID; unsupported: contract limits exceed MIP-1 -> UNSUPPORTED */
} relay_contract;
/* Build from a validated signed MISSION_CONTRACT (env.payload cursor). Bounded violations are reported in rc; semantic invalidity in c->valid. */
int relay_contract_from_object(const relay_env *env, const uint8_t oid[32], relay_contract *c);

typedef struct { uint8_t scope_id[32]; relay_cur ents; uint8_t nents; relay_epoch epoch; uint8_t conf; uint64_t policy_epoch; uint8_t trust[32]; } relay_evalctx;
int  relay_evalctx_read(relay_cur c, relay_evalctx *x);     /* from payload map */
void relay_evalctx_hash(const relay_evalctx *x, uint8_t h[32]);

typedef struct {
  uint8_t id[32], ws[32], entity[32], source[32], auth_ctx[32];
  uint32_t pred; relay_tv v; uint16_t unit; uint64_t seq; relay_epoch obs; uint8_t confirmation;
  relay_cur deps; uint8_t ndeps; bool origin_matches_source;
} relay_atom;
typedef struct {
  uint8_t id[32], ws[32], source[32], scope_id[32]; relay_cur ents; uint8_t nents;
  uint64_t seq_start, seq_end; relay_epoch es, ee; uint8_t ngaps;
} relay_cov;
typedef struct { uint8_t id[32], issuer[32], scope_id[32]; relay_cur targets; uint8_t ntargets; relay_epoch eff; } relay_inval;
typedef struct { uint8_t id[32]; uint32_t roles; } relay_member;

int relay_atom_from_object(const relay_env *env, const uint8_t oid[32], relay_atom *a);
int relay_cov_from_object(const relay_env *env, const uint8_t oid[32], relay_cov *c);
int relay_inval_from_object(const relay_env *env, const uint8_t oid[32], relay_inval *v);

typedef struct {
  const relay_atom *atoms; size_t natoms;          /* sorted by id ascending */
  const relay_cov *covs; size_t ncovs;
  const relay_inval *invs; size_t ninvs;
  const relay_member *members; size_t nmembers;
  bool (*exists)(void *u, const uint8_t id[32]); void *eu;   /* dependency existence beyond the set (store); may be NULL */
} relay_evset;

typedef struct {
  uint8_t state, root_value;
  uint8_t val[RELAY_MAX_NODES];                    /* per-node value (postorder results) */
  uint8_t evidence_ids[RELAY_MAX_OUT_IDS][32]; uint8_t n_ev;
  uint8_t coverage_ids[RELAY_MAX_OUT_IDS][32]; uint8_t n_cov;
  uint8_t conflict_ids[RELAY_MAX_OUT_IDS][32]; uint8_t n_conf;
  uint8_t excluded_inactive; uint16_t excluded_inadmissible;  /* reported separately */
  relay_epoch freshness_boundary;
  uint8_t residual[RELAY_MAX_OBJECT_RECORD]; size_t residual_n;
} relay_result;

/* Eval(contract,E,C,I,T,X). Always returns a state (never fails on semantics). Bounded violations -> 0 rc with state UNSUPPORTED/INVALID. */
int relay_prosp_eval(const relay_contract *k, const relay_evalctx *x, const relay_evset *e, relay_result *r);
const char *relay_state_name(int s);
int relay_value_to_state(int v);

/* ---- set helpers / merge ---- */
size_t relay_idset_union(const uint8_t (*a)[32], size_t na, const uint8_t (*b)[32], size_t nb, uint8_t (*out)[32], size_t cap);
/* Merge preconditions: 1502 if contract ids differ, 1504 if context hashes differ, else 0 */
int relay_merge_check(const uint8_t cid_a[32], const uint8_t cid_b[32], const relay_evalctx *xa, const relay_evalctx *xb);

/* ---- reduction verification (spec 05 s6): recompute, replace exactly those nodes, compare bytes ---- */
typedef struct {
  const uint8_t *parent_residual; size_t parent_n;   /* canonical expression bytes the reduction applies to */
  const uint8_t (*reduced)[16]; size_t nreduced;
  const uint8_t *prior_hash; const uint8_t *result_bytes; size_t result_n;
  const uint8_t (*evidence_ids)[32]; size_t nev;     /* every id must be in the evset or exists() -> else 1202 */
} relay_reduction;
int relay_verify_reduction(const relay_contract *k, const relay_evalctx *x, const relay_evset *e, const relay_reduction *r);

/* ---- capsules (spec/05 s12.9; PROOF_CAPSULE incl. key 14 invalidation_ids) ---- */
typedef struct {
  const uint8_t (*sat)[16]; size_t nsat; const uint8_t (*rem)[16]; size_t nrem; const uint8_t (*req)[32]; size_t nreq;
  const uint8_t (*conf)[32]; size_t nconf; const uint8_t (*cov)[32]; size_t ncov; const uint8_t (*ev)[32]; size_t nev;
  const uint8_t (*par)[32]; size_t npar; const uint8_t (*inv)[32]; size_t ninv; uint8_t hops;
} relay_capsule_spec;
size_t relay_residual_node_ids(const uint8_t *residual, size_t rn, uint8_t (*ids)[16], size_t cap);   /* ids of non-CONST nodes, ascending */
size_t relay_satisfied_ids(const relay_contract *k, const relay_result *r, uint8_t (*ids)[16], size_t cap);  /* obligation nodes TRUE, ascending */
int relay_capsule_encode(const relay_contract *k, const relay_evalctx *x, const uint8_t *residual, size_t rn, const relay_capsule_spec *sp, uint8_t *out, size_t cap, size_t *n);

/* ---- witness requests (spec 05 s10) ---- */
typedef struct { uint8_t node_id[16]; uint32_t pred; uint8_t entity[32]; uint8_t klass; uint8_t reason; } relay_witness;
size_t relay_witness_generate(const relay_contract *k, const relay_result *r, relay_witness *out, size_t cap);

/* ---- payload encoders ---- */
int relay_encode_verification_result(const relay_contract *k, const relay_evalctx *x, const relay_result *r, uint8_t *out, size_t cap, size_t *n);
#endif
