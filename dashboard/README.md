# RELAY Command

Browser-first emergency operations interface. The initial vertical slice provides the EOC shell, incident queue, schematic offline map state, verified-record activity feed, and a tested delivery lifecycle. All bundled records are explicitly exercise fixtures; no item is represented as live device telemetry.

```sh
npm install
npm test
npm run build
npm run dev
```

Status: paused (2026-12-06). The operational dashboard is now the macOS RELAY Station in `../station/`. This prototype and `../shared/verify` are kept as an independent TypeScript verifier / conformance implementation. The dashboard must remain usable from IndexedDB when Firestore is unavailable.
