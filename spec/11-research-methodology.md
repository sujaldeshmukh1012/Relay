# RELAY Research Methodology

## 1. Hypothesis

Capability-aware, partition-resumable verification using transferable residual proof capsules can reduce transmitted bytes and time to supported verification across heterogeneous disconnected devices without weakening declared verification semantics.

This is a testable hypothesis, not an established result or novelty claim.

## 2. Candidate contribution

The isolated mechanism is capability-conditioned decomposition of immutable contract expression subtrees; transfer of residual computations with explicit dependencies/context; independent evidence-backed reduction on heterogeneous devices; evidence-set recomposition; and dependency-targeted reopening after invalidation.

BLE, CBOR, store-carry-forward, offline messaging, mesh routing, logical partial evaluation, signatures, and capability negotiation are established ingredients and are not individually claimed as novel.

## 3. Baselines

- Full-record replication.
- Compressed delta synchronization.
- Static priority synchronization.
- Adaptive evidence acquisition without transferable residuals.
- Conventional distributed predicate evaluation.
- Relevant decentralized monitoring methods identified by a documented prior-art review.

All use identical datasets, trust policies, transport traces, device limits, and objectives.

## 4. Workloads and experiment matrix

Use reproducible synthetic timelines with known admissible outcomes, recorded intermittent-contact traces, and physical iOS/Android/ESP32 runs. Vary evidence cardinality, expression topology, conflict rate, invalidation locality, freshness, bandwidth/MTU, contact duration, loss, storage, device capability asymmetry, and witness location.

Include adversarial and unfavorable cases: dense expressions with little residual compression; all evidence required; small datasets where control overhead dominates; frequent global invalidation; incompatible operators; misleading contact predictions; and high signature cost.

## 5. Metrics

Total transmitted bytes; payload/control/signature/ACK/retransmission breakdown; time to supported or blocking result; verification availability; abstention frequency; unsupported definitive results (target zero); CPU time; peak RAM; flash writes; energy; interruption recovery; convergence time; and behavior under capability asymmetry.

## 6. Correctness and statistics

Define soundness relative to contract/admissibility/context, residual equivalence, invalidation dependency completeness, and merge convergence. Use property/model checking where feasible. Report distributions and confidence intervals across seeded trials, device counts, failures, and raw traces. Never replace measurements with illustrative payload arithmetic.

## 7. Decision rule

The hypothesis is supported only if semantics remain identical to the reference evaluator, unsupported definitive results remain zero, and improvements are statistically/practically meaningful in predeclared workload regions. Publish regions where baselines win.

## 8. IP process

Maintain dated design records, exact algorithms, alternatives, failure modes, and measured deltas. Conduct professional prior-art and legal analysis before any patentability statement. Product uniqueness is not evidence of novelty.
