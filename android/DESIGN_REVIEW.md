# Android design v3 review — 0.3.0

Scope: the native Android application. The attached design is the product baseline; it does not authorize changing frozen Core v1.0.1. iOS and embedded UI implementation are separate platform work. Physical acceptance remains NOT RUN because the user confirmed no devices are available.

## Implemented Android behavior

| Design area | Runtime-backed implementation |
|---|---|
| Navigation and visual system | Four roots, per-root saved stacks, system Back, secondary back controls, scalable native type, light/dark semantic palette, wide navigation rail, large-text destination caption, no remote assets or required animation |
| Onboarding and trust | Create local authority workspace or explicitly join with reviewed signed invitation and authority fingerprint; real permission checks; no advertising-based trust |
| Home and Missions | Actual readiness line opens Health; current mission, operator-derived verdict/reason and Proof Path; unresolved next step; recency ordering, search/filter, attention and local activity |
| Mission/requirements | Real expression tree, capped visual indentation with logical grouping/levels, requirement detail, admissible/competing observations and source identity; state descriptions independent of color |
| Capture/review | Contract selectors and authorized roles; type/unit/range validation; whole-row radio controls; saved input; explicit Unix observation time when required; source/workspace epochs otherwise; no fabricated independently confirmed evidence; save returns to mission with local feedback |
| Evidence | Provenance, observation/receipt time distinction and missing-time labels, candidate/observed/confirmed/inadmissible/retracted/conflict distinctions, authorized invalidation with confirmation; no automatic conflict winner |
| Discovery/exchange | Real filtered discovery; advertised peer detail explicitly unverified; connect performs mutual authentication; actual session/byte fields; no background execution guarantee |
| Capsules | Real signed capsule creation, context inspection, recomputation/reduction, witness request, result and exact compatible merge; protocol limitations disclosed |
| Messages/transfers | Local draft versus signed enrolled audience; actual durable/destination receipt distinction; accessible message detail with latest held signed receipt per peer; no read-receipt claim; durable pending objects survive interruption |
| Health/Settings | Independent permission/Bluetooth/internet/storage/workspace/protocol checks and available remediation; privacy/execution and storage pages; trusted workspace selector disconnects session and clears selected routes; data/drafts scoped by workspace |
| Accessibility/localization | Native roles/labels/selected state, merged logical rows, headings, 48dp minimum critical action controls, auto-mirrored directional icons, resource-based initial English strings, platform date/time and keyboard insets |
| Storage/identity | Android Keystore non-exportable signing key; fail closed if a signed store exists without its key; no silent identity replacement; bounded signed-object storage and transactional sequence/receipt acceptance; no cloud backup |

## Verification scope

The delivered verification archive contains the final build log, JVM and emulator XML reports, lint report and actual emulator captures. Tests use isolated synthetic data, never release-store seeds. General operator tests cover 45 frozen cases and all 16 operators; exchange tests simulate segmented attributes, restart/retry and relay versus destination receipts. Android tests use actual emulator Keystore/SQLite and native Compose routes. The added conflict test checks that the displayed verdict refreshes when admissible competing evidence arrives.

Responsive review covers a 320dp display at 200% font scale, ordinary phone size, tablet width, light/dark, denied Nearby permissions and no validated internet. Screens remain scrollable at large text sizes. Test navigation uses semantic actions for controls that can temporarily be covered by a save snackbar. Token contrast tests cover normal foreground/background and state combinations; actual screenshots are reviewed separately. Disabled native controls retain Android's disabled styling and are not represented as 4.5:1 enabled text. This is bounded test evidence, not a universal WCAG certification.

TalkBack results are recorded separately in the final test report. Enabling the service, discovering labels and requesting accessibility focus do not establish every spoken utterance, gesture or physical-device interaction. Physical TalkBack and one-handed field use remain in DEVICE_VALIDATION.md.

## Unexecuted acceptance gates

- Physical Android/ESP32/third-device BLE, MTU negotiation, radio interference, throughput and power-cut recovery.
- Physical system Back/keyboard, glare, touch accuracy, screen-reader gestures and speech, current/older OS device matrix.
- Physical cold-start p50/p95 and interaction/memory budgets; no measured 2-second claim.
- Embedded panel photographs, actual resolution, lighting, buttons/encoder alternatives and transfer responsiveness.
- Release signing and independent security/privacy review before public distribution.
- Frozen protocol discrepancies ANDROID-001 and ANDROID-002 remain open, as documented in PROTOCOL_ISSUES.md. UI changes do not resolve them.

The 0.3 package is a debug validation build. It must not be described as fully physical-device-qualified or unconditionally MIP-1 conformant.
