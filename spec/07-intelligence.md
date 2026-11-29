# RELAY Intelligence

## 1. Principle

Inference is optional and non-authoritative. A Transport or Verification Participant remains conformant without AI. An AI response becomes evidence only through an explicit policy-controlled acceptance or validation operation.

## 2. Request schema

AI_REQUEST payload fields are: request ID, registered task ID, typed input references/inline bounded inputs, required structured output schema, privacy class, allowed execution locations bitmask (`LOCAL=1`, `PEER=2`, `CLOUD=4`, `MANUAL=8`), resource limits, expiration, audience, and policy ID.

AI_RESPONSE contains request ID, execution location, provider/model descriptor when disclosure is allowed, structured candidate output, input commitment, completion epoch, and error. AI_CANCEL references request ID and reason. Exact fields are in Protocol Constants §7.

## 3. Routing

Routing evaluates privacy and allowed locations before availability or cost. `LOCAL_ONLY` never leaves the device. `PEER_ONLY` never falls back to cloud. Peer execution requires an authenticated authorized session and capability advertisement. Cloud execution requires Internet/cloud reachability, provider authorization, and policy. If none applies, return INFERENCE_UNAVAILABLE and expose manual fallback where defined.

Cancellation is best-effort; a late response is retained only per policy and MUST NOT be silently attached to an expired request.

## 4. Validation boundary

Candidate output MUST be schema-validated, linked to its input commitment/request, and marked AI-originated. Domain policy may require human confirmation, sensor corroboration, or an authorized reviewer. AI MUST NOT approve contracts, alter trust, resolve protocol conflicts, invent coverage, or authorize high-risk physical action.

## 5. Firebase adapter

Firebase AI Logic is a mobile provider adapter, not a protocol dependency. iOS/Android reference shells SHOULD implement supported hybrid inference and Firebase App Check for the hackathon build. Provider payloads, tokens, and SDK types stay behind the adapter; only canonical AI_REQUEST/RESPONSE objects cross RELAY. Loss of Firebase MUST leave local communication and PROSP operational.
