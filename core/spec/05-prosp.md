# PROSP Formal Specification

## 1. Pure evaluation function

PROSP evaluates an immutable contract against admissible evidence `E`, coverage `C`, invalidations `I`, trust policy `T`, and evaluation context `X=(scope,evaluation_epoch,time_confidence,policy_epoch,trust_policy_id)`:

`Eval(contract,E,C,I,T,X) → (state,root_value,residual,dependencies,provenance)`.

Inputs are sets keyed by object ID and serialized in ascending bytewise ID order. Evaluation is pure: identical canonical inputs yield byte-identical residuals and the same outcome. Arrival order, local time, database order, platform, and transport are not inputs. Evaluation-context identity is SHA-256 of its canonical CBOR.

## 2. Values and result states

Verification values and result-state numbers are frozen in Protocol Constants §8. Mapping is TRUE→SUPPORTED, FALSE→BLOCKED, UNKNOWN→INCOMPLETE, CONFLICT→CONFLICTED, STALE→STALE, UNSUPPORTED→UNSUPPORTED, INVALID→INVALID.

Every node is visited in postorder; there is no semantic short-circuit. AND returns the first value present in this order: `INVALID, CONFLICT, UNSUPPORTED, FALSE, STALE, UNKNOWN, TRUE`. OR returns the first present in: `INVALID, CONFLICT, UNSUPPORTED, TRUE, STALE, UNKNOWN, FALSE`. Decisive truth therefore never hides an invalid, conflicted, or unsupported branch.

## 3. Expressions and terms

Expression encoding and node-ID calculation are fixed in Protocol Constants §8. Children occur in encoded order and are not sorted. A selector is `{0:entity_id bstr32,1:predicate_id uint32}`; term encodings are fixed in Protocol Constants §7. Epoch kind and ordering are judged only by FRESH (below); no other operator inspects them, and an atom dated after the evaluation epoch remains admissible. For each source, a selector chooses the admissible atom with the greatest source_sequence. Equal sequence with different IDs is CONFLICT. It then resolves across sources to the unique typed value, UNKNOWN if none exists, or CONFLICT if values differ.

| Operator | Exact arguments and semantics |
|---|---|
| CONST | `[0,node,value]`; returns value |
| AND | `[1,node,child...]`, 2..32; ordered rule above |
| OR | `[2,node,child...]`, 2..32; ordered rule above |
| NOT | `[3,node,child]`; child must be PRESENT or a comparison and every selector it uses must have a closed-world coverage rule; swaps TRUE/FALSE and propagates other values |
| EQ/NE/LT/LE/GT/GE | `[op,node,left-term,right-term]`; same typed values and unit required; mismatch INVALID |
| THRESHOLD | `[10,node,k uint8,child...]`, 1..32 children; rule below |
| PRESENT | `[11,node,selector]`; CONFLICT if selector resolution is CONFLICT; else TRUE with an active admissible match, FALSE only under applicable closed coverage, otherwise UNKNOWN |
| FRESH | `[12,node,selector,max_age uint64,epoch_kind uint8,min_confidence uint8]`; with compatible epochs/confidence let `age_min=(eval.value-eval.uncertainty)-(obs.value+obs.uncertainty)` and `age_max=(eval.value+eval.uncertainty)-(obs.value-obs.uncertainty)` using signed mathematical integers; if age_max<0 return INVALID, if age_min<0≤age_max return UNKNOWN, if age_max≤max_age return TRUE, if age_min>max_age return STALE, otherwise UNKNOWN; incomparable epochs are UNKNOWN |
| AUTH_SOURCE | `[13,node,selector,required_role uint32]`; examines each source's selected atom before cross-source resolution; TRUE iff every such atom's source holds the role; FALSE if a used value lacks it; UNKNOWN with no value |
| COVERED | `[14,node,selector,source_id bstr32]`; TRUE for applicable gap-free coverage, FALSE for an applicable gap over the required interval, otherwise UNKNOWN |
| BLOCK | `[15,node,child]`; TRUE child becomes FALSE, FALSE becomes TRUE, other values propagate |

Comparison operators evaluate in this order: (1) INVALID if the typed-value types or units differ, or an ordering operator (LT/LE/GT/GE) is applied to bool/tstr/bstr; (2) CONFLICT if either term's selector resolution is CONFLICT; (3) UNKNOWN if either has no value; (4) otherwise the exact comparison, where fixed-point values compare as exact rationals `coefficient×10^exponent` and bstr/tstr compare bytewise. A selector term takes its unit from the atom's `unit_id`.

THRESHOLD first returns INVALID, CONFLICT, or UNSUPPORTED if any child has that value, in that order. Otherwise it returns TRUE if `true_count >= k`; FALSE if `false_count > n-k`; STALE if any child is STALE; otherwise UNKNOWN. `k` outside 1..n is INVALID.

Contract field 10 lists global BLOCK node IDs. Each MUST exist and be a BLOCK node. Evaluation conceptually ANDs the root with every listed BLOCK result. A confirmed blocker yields BLOCKED; conflict or invalidity about it yields CONFLICTED/INVALID; a missing blocker remains INCOMPLETE.

## 4. Evidence admissibility and conflict

Process Evidence Atoms by ascending object ID. An atom is admissible only if: ID/signature validate; workspace/scope match; envelope origin equals payload source; source is authorized for predicate at observation epoch; dependencies exist and validate; it is not inactive under §8; type/unit and confirmation are allowed; and its epoch is meaningful under the contract.

Every predicate referenced by the expression MUST have at least one source_rule; otherwise the contract is INVALID. In MIP-1 a FRESH node's own arguments are authoritative and field 5 `freshness_rules` never changes Eval output; it only drives WITNESS_REQUEST generation. Freshness is tested only by FRESH nodes. Absence of a coverage rule means the predicate is open-world. MIP-1 CANDIDATE atoms are never admissible; an authorized human/sensor validation creates a new OBSERVED or CONFIRMED atom rather than mutating the candidate.

Malformed or unauthentic objects are excluded and separately reported. An invalid contract, expression, policy, or context makes evaluation INVALID. Authentic stale evidence remains auditable and produces STALE only where freshness is required.

Unequal canonical typed values for one selector are CONFLICT. Equal values agree despite different provenance. v1 has no source-precedence override: arrival time, local receipt time, source sequence across different sources, and authority priority never resolve conflict. AI output is candidate evidence until a contract-authorized operation creates or confirms an Evidence Atom.

## 5. Coverage and absence

A Coverage Attestation asserts only one source's declared coverage for its scope and interval. It is applicable when source, scope, epoch kind, and interval cover the contract rule. Any declared or sequence gap over the required interval prevents closed coverage. Absence becomes FALSE only for a closed-world rule with applicable gap-free coverage from every required source; otherwise absence is UNKNOWN. Coverage never proves physical-world completeness.

## 6. Residualization and reduction verification

A reduction may replace only TRUE or FALSE nodes with `[CONST,new_node_id,value]` (exact verification procedure: §12.8). Other values remain structurally present. Nodes not replaced keep their original `node_id` from the contract even though their descendants changed; the `node_id` formula is applied only to the original contract and to each replacement CONST (`first16(SHA-256(canonical CBOR [0,value]))`). Supporting IDs are recorded in PROOF_REDUCTION, not the CONST. Omitted children remain recoverable from the immutable contract.

A receiver validates a reduction by checking contract/context/prior residual hash, obtaining every reference, recomputing every named node from the original contract, replacing exactly those nodes, encoding canonically, and comparing the resulting bytes/hash. Any mismatch returns error 1501 and leaves the parent unchanged. A signature alone never validates a reduction.

## 7. Capability-aware decomposition

A complete subtree with stable node ID may be assigned when its boundary inputs and source/coverage rules are explicit, the recipient advertises every operator/type/limit, parent context and global blockers remain attached, and policy permits all dependencies. The recipient need not execute the parent.

Decomposition is forbidden for a partial subtree, unsupported operator, hidden cross-boundary dependency, prohibited data, or a subproblem exceeding negotiated limits. Returned work is accepted only through §6 recomputation. Cost-based decomposition is experimental; correctness-preserving subtree decomposition is MIP-1.

## 8. Invalidation

In v1 an INVALIDATION may target only Evidence Atom or Coverage Attestation IDs. It cannot target contracts, results, capsules, reductions, or another invalidation. It applies only when its issuer is authorized for every target and scope/effective epoch cover each target. `authority_priority` is exactly zero.

Invalidation is monotonic: if any valid applicable invalidation names an object, that object is inactive. Multiple invalidations cannot disagree. Replacement references do not activate anything; replacements are ordinary independently validated objects. Dependency indexes locate affected nodes, which are restored from the contract, and the root is reevaluated. Caches are allowed only when observable output equals full reevaluation.

## 9. Merge and convergence

For the same contract ID and byte-identical evaluation context:

`Merge(A,B)=Eval(contract,E_A∪E_B,C_A∪C_B,I_A∪I_B,T,X)`.

Sets contain unique IDs in ascending bytewise order. Claimed completion, cached values, and reductions are not authoritative merge inputs. Set union plus pure Eval makes merge idempotent, commutative, and associative. Different contract IDs return 1502; different context hashes return 1504. A caller may explicitly begin a new evaluation, but MUST NOT label that operation a merge.

## 10. Witness generation

Generate requests for unresolved selectors, stale values, conflicts, coverage gaps, and missing dependencies. Base priority: security update/invalidation; result-affecting blocker/conflict; missing dependency; expiring result-changing evidence; other required evidence; optional evidence. Within a class sort by expiry (null last), estimated bytes, then ID. After 60 minutes of cumulative eligible wait, promote one class, never above security items. Privacy/authorization filters run before scoring and requirements are never weakened.

## 11. Bounds

MIP-1 accepts 128 nodes, depth 16, 32 obligations, and 64 dependencies. Evaluation uses postorder traversal with an explicit bounded stack and indexed evidence lookup. Arbitrary code, loops, recursion dependent on remote input, dynamic modules, side effects, and floating point are forbidden.

## 12. Normative clarifications (v1.0.1)

Where this section differs from earlier text in this document it governs. Protocol Constants §14 holds the trust-state and wire rules these depend on.

### 12.1 Obligations
An *obligation* is a node whose operator consumes evidence: EQ, NE, LT, LE, GT, GE, PRESENT, FRESH, AUTH_SOURCE or COVERED. The limit of 32 counts these nodes, each once.

### 12.2 Operator arguments
A selector is the map `{0:entity_id bstr32,1:predicate_id uint32}`. PRESENT, FRESH, AUTH_SOURCE and COVERED take the bare selector map as their first argument. Comparison operators take two terms: a selector term is the one-element array `[selector]`; a literal term is the two-element array `[typed_value,unit_id]`. Node ID of every node is `first16(SHA-256(canonical CBOR of [operator_id, arguments...]))` where each child expression appears with its own node ID included.

### 12.3 Admissibility additions
In addition to §4: (a) the atom's `entity_id` is in the contract scope `entity_ids` when that list is non-empty; (b) the source is authorized for the predicate if for at least one `source_rule` naming that predicate the source holds all bits of the rule's role under Protocol Constants §14.4; (c) every object in the atom's `dependencies` and its `authorization_context` is known and not directly invalidated (non-transitive); (d) unit rule of §14.4. An atom failing only because a dependency or credential is unknown is retained incomplete and is not admissible until it arrives.

### 12.4 FRESH and freshness_boundary
When several agreeing atoms resolve a selector, FRESH uses the one with the greatest `observed_epoch.value`, ties broken by smallest object ID. Its epoch kind must equal the FRESH `epoch_kind` and the evaluation epoch kind, and the context `time_confidence` must be at least `min_confidence`; otherwise FRESH returns UNKNOWN. VERIFICATION_RESULT `freshness_boundary` is `{0:evaluation_epoch.kind,1:v,2:0}` where `v` is the minimum over all FRESH nodes that evaluated TRUE of `(obs.value + max_age)`, or the evaluation epoch value if none.

### 12.5 Coverage applicability
A Coverage Attestation applies to a selector when its `source_id` equals the rule/argument source, its scope `scope_id` equals the contract scope ID, its scope `entity_ids` is empty or contains the selector entity, its epoch kinds equal the evaluation epoch kind, and `epoch_start <= evaluation epoch value <= epoch_end`. It is gap-free when `gaps` is empty. `set_commitment` is carried but not checked in MIP-1.

### 12.6 Invalidation applicability
An INVALIDATION is applicable when its issuer is the target's source or holds EVIDENCE_AUTHORITY or WORKSPACE_AUTHORITY, its scope `scope_id` equals the contract scope ID, its `effective_epoch` has the evaluation epoch kind and a value not greater than the evaluation epoch value. A receiver rejects at acceptance (INVALID_OBJECT) an INVALIDATION naming a known object that is neither an Evidence Atom nor a Coverage Attestation. A target not yet known is retained: the invalidation applies when the target arrives.

### 12.7 Canonical residual of Eval
The residual produced by Eval is the contract expression in which every *obligation node* whose value is TRUE or FALSE is replaced by `[0,new_node_id,value]` with `new_node_id = first16(SHA-256(canonical CBOR [0,value]))`. Interior nodes (AND, OR, NOT, THRESHOLD, BLOCK) keep their original node IDs and children order. Obligation nodes evaluating to any other value remain unchanged. `satisfied_node_ids` are the original IDs of obligation nodes replaced with TRUE; `remaining_node_ids` are the node IDs of all non-CONST nodes of the residual; both ascending. FALSE nodes appear in neither list.

### 12.8 Reduction verification
A PROOF_REDUCTION names `reduced_node_ids`: original contract node IDs, none already CONST in the parent residual. The verifier (1) loads the parent capsule (`parent_capsule_id`) and checks `contract_id`, `evaluation_context`, and `prior_residual_hash = SHA-256(canonical CBOR of the parent capsule's residual_expression)`; (2) obtains every referenced object; (3) evaluates each named node from the original contract using the evidence/coverage/invalidation sets formed by uniting the parent capsule's lists with the reduction's lists; each named node must evaluate to TRUE or FALSE; (4) replaces the named nodes in the parent residual outermost first with `[0,new_node_id,value]` as in §12.7 (a named node absent from the residual at replacement time is an error); (5) compares the canonical bytes with `resulting_residual`. Any failure is INVALID_REDUCTION (1501); the parent is unchanged. A reduction may replace interior nodes, unlike the canonical Eval residual.

### 12.9 Capsules and merge
A capsule created from a reduction has `parent_capsule_ids=[parent]`, `evidence_ids`/`coverage_ids`/`invalidation_ids` equal to the unions above, `satisfied_node_ids` = the parent's plus the nodes reduced to TRUE, `remaining_node_ids` per §12.7, and `required_dependencies` = the contract ID plus the `authorization_context` IDs of every cited evidence atom. The initial capsule has no parent and `residual_expression` equal to the contract expression. A PROOF_MERGE's `resulting_capsule_id` is the ID of a capsule whose residual is the canonical Eval residual (§12.7) over the unions; `input_capsule_ids` contributes only its evidence, coverage and invalidation sets.
