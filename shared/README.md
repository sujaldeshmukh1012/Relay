# shared

Code used by more than one RELAY component.

- `verify/`: TypeScript RELAY verifier (strict canonical CBOR, COSE_Sign1 ES256, envelope, workspace trust). Used by RELAY Command (`dashboard/`) and the cloud admin service (`cloud/admin/`). Tested against the frozen vectors in `core/conformance/vectors`.
- `verify/factory.ts`: test-only helper that mints correctly encoded, freshly signed objects. Never import it from production code.
