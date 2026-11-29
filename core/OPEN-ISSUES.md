# RELAY Core v1.0 Open Issues

## Specification blockers

None known. Constants, schemas, MIP-1 topology, state machines, cryptographic inputs, deterministic verification behavior, and static vectors are frozen for independent implementation.

## Post-specification evidence still required

These do not require platform teams to make architectural choices, but they prevent claims stronger than “implements the v1.0.0 specification”:

1. Three implementations must independently pass the vector and behavioral suites.
2. The physical iOS–Android–ESP32 scenario must demonstrate actual exchange and convergence.
3. ESP32 RAM, binary size, energy, flash wear, and throughput targets must be measured.
4. Parser fuzzing, storage fault injection, and independent security review must complete before production use.
5. Prior-art/legal review is required before novelty or patentability claims.

Implementation discoveries are specification errata candidates. A fix changing canonical bytes or outcomes requires a new protocol/schema version, not a silent v1.0 edit.
