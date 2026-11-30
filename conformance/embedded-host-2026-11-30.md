# Embedded (relay_core C library) host run - 2026-11-30 (UTC)

- Platform: macOS 26.6.2 (arm64), Apple clang 21.0.0, cmake 4.2.3, OpenSSL 3.6.3 (host crypto backend)
- Commit hash: n/a (the monorepo is not a git repository in this environment)
- Vector-suite hash: `core/conformance/vectors/SHA256SUMS` = 94a8f5cab096c65d8feb712fbab89c0bc5b16b16efa65f1b88f8f5be7907be61; `shasum -a 256 -c SHA256SUMS` -> all 6 JSON files OK
- Categories executed: unit, golden-vector, simulated transport, storage-fault-injection (host). NOT executed: physical BLE, cross-platform, ESP32 firmware build, mbedTLS backend.
- Command: `cmake -S embedded/host_tests -B build -DCMAKE_BUILD_TYPE=Release -DOPENSSL_ROOT_DIR=/opt/homebrew/opt/openssl@3 && cmake --build build && ctest --test-dir build && build/relay_host_tests all`

## ctest
```
1/4 Test #1: unit .............................   Passed    0.12 sec
    Start 2: vectors
2/4 Test #2: vectors ..........................   Passed    0.01 sec
    Start 3: sim
3/4 Test #3: sim ..............................   Passed    0.06 sec
    Start 4: fault
4/4 Test #4: fault ............................   Passed    0.03 sec

100% tests passed, 0 tests failed out of 4

Total Test time (real) =   0.22 sec
```

## relay_host_tests all (Release)
```
RESULT unit                     pass=216 fail=0
RESULT golden-vector            pass=123 fail=0
RESULT simulated-transport      pass=82 fail=0
RESULT storage-fault-injection  pass=25 fail=0
```

## Same suite under AddressSanitizer + UBSan (Debug, -fsanitize=address,undefined)
```
RESULT unit                     pass=216 fail=0
RESULT golden-vector            pass=123 fail=0
RESULT simulated-transport      pass=82 fail=0
RESULT storage-fault-injection  pass=25 fail=0
```

## Host struct sizes (NOT an ESP32 measurement)
```
FOOTPRINT (host x86-64/arm64 sizeof; NOT an ESP32 measurement) bytes:
  sizeof(relay_session     ) =   22568
  sizeof(relay_link        ) =   26816
  sizeof(relay_node        ) =    9280
  sizeof(relay_store       ) =    5744
  sizeof(relay_trust       ) =    3144
  sizeof(relay_xfer_rx     ) =    4256
  sizeof(relay_contract    ) =    8176
  sizeof(relay_expr        ) =    6152
  sizeof(relay_result      ) =   10408
  sizeof(relay_atom        ) =     272
  sizeof(relay_signed      ) =     384
  sizeof(relay_caps        ) =     192
  link+node (session, 3 seg assemblers, store index, trust, caps)  = 36096 B
  + evaluator working set (contract+result+atoms+eval-pool statics) ~ 49816 B
```

## Verbose list of every check
Run `build/relay_host_tests all -v` for one PASS/FAIL line per check (rerun to regenerate; not stored here).
