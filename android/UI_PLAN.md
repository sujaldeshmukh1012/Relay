# Android platform UI and runtime plan

Design baseline: supplied design v3.0. Protocol baseline: frozen Core v1.0.1. Core is read-only. The original local exercise slice has been replaced by the independent Kotlin MIP runtime.

| Route | Native components | Runtime fields | Actual commands |
|---|---|---|---|
| Home | Scaffold, featured mission, grouped rows | Selected workspace, stored contracts, local evaluation snapshot, activity | Open mission; create workspace |
| Missions | LazyColumn, native search/filter | Authorized stored contracts ordered by opened timestamp and ID | Create reviewed exercise contract; open received contract |
| Mission | Verification summary, actual expression tree | General evaluator node values, context hash, evidence provenance | Capture a selector; inspect contract; open portable proof |
| Capture/review | TextField, radio controls, type/unit choices | Contract selectors/literals, source authorization, explicit epoch | Review; sign Evidence Atom; transactionally commit; reevaluate |
| Evidence detail | Grouped rows, confirmation dialog | Signed source, value, epoch, candidate/admissible/inactive state | Issue a signed targeted invalidation; preserve historical bytes |
| Portable proof | Grouped capsule list, native selection | Actual capsule IDs, cited sets, residual nodes and context | Create capsule, recompute reduction, merge compatible input sets, issue witness, record result |
| Network | Permission launcher, Bluetooth-style list | Real scan callbacks, actual GATT/session state and logical byte totals | Discover, connect, subscribe, mutually authenticate, exchange, disconnect |
| Transfers | Grouped receipt rows | Persisted signed ACKs and scheduling states | Inspect queued, relay-received, delivered, expired or rejected states |
| Messages/thread | LazyColumn, bubbles, keyboard-aware composer | Authorized addressed MESSAGE objects and separate local drafts | Queue signed message to enrolled ID; retain label-only local draft |
| Enrollment | Native form and explicit review | Local public key, invitation workspace/authority/roles | Review supplied CBOR; compare fingerprints; explicitly pin and enroll |
| Issue enrollment | Native form and role selection | Pinned authority and supplied recipient public key | Issue authority-signed ENROLL; copy local provisioning blob |
| Settings/Lab | Grouped native rows | Identity, workspace, appearance, permission/storage state and implementation scope | Open OS settings; change appearance; inspect diagnostics |

A single protocol executor serializes native GATT and local commands. All crypto, schema, trust, evaluation and transactional acceptance are owned by the runtime. UI uses versioned runtime snapshots; it does not resolve conflicts or infer delivery from writes. Both authentication directions and subscription completion precede inventories. Incomplete data cannot generate a destination-applied receipt.

Workspace switching isolates drafts, message drafts, activity and view save state, resets selected routes, and filters application objects by workspace/audience. The old 0.1 store is preserved separately. No fixture data enters the application store in the delivered APK.

Light/dark semantic colors, scalable local fonts, ordinary system Back and four persistent roots are retained. Larger layouts use a rail. Deep proof trees cap visual indentation and keep explicit logical group/level labels. Physical accessibility and BLE interoperability are release gates, separately recorded from emulator captures.

Protocol issues are captured in PROTOCOL_ISSUES.md and repository ISSUES.md. They are not resolved by changing the frozen core or adding wire extensions.
