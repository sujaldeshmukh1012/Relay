#ifndef T_FIX_H
#define T_FIX_H
#include "th.h"
/* A small PROSP world: workspace, scope, 2 entities, 2 evidence sources (members) */
typedef struct {
  uint8_t ws[32], scope[32], ent[2][32], srcA[32], srcB[32], approver[32], verifier[32];
  relay_member members[5]; uint32_t rolesA;
} pwld;
void pw_init(pwld *w, uint32_t rolesA);
/* Evaluate a one-node-or-more contract; returns state/value in *res. objects arrays given by caller. */
typedef struct { tobj *atoms; int na; tobj *covs; int nc; tobj *invs; int ni; } pobjs;
int pw_eval(const pwld *w, const uint8_t *expr, size_t en, const tsr *sr, int nsr, const tcr *cr, int ncr, const uint8_t (*blk)[16], int nb,
            pobjs *po, int ekind, uint64_t evalue, uint8_t conf, relay_result *res);
/* prosp cross-cutting negative fixtures */
void prosp_negative_codes(int *e1202, int *e1501, int *e1504);
int prosp_reduction_ok(void);   /* 0 on success */
#endif
