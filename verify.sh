#!/bin/sh
set -u

ROOT=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
FAILED=0
SKIPPED=0

run() {
  name=$1
  dir=$2
  shift 2
  printf '\n== %s ==\n' "$name"
  if (cd "$dir" && "$@"); then
    printf 'PASS %s\n' "$name"
  else
    printf 'FAIL %s\n' "$name"
    FAILED=$((FAILED + 1))
  fi
}

skip() {
  printf '\nSKIP %s: %s\n' "$1" "$2"
  SKIPPED=$((SKIPPED + 1))
}

if command -v python3 >/dev/null 2>&1; then
  run "frozen protocol vectors" "$ROOT" python3 -I core/conformance/verify_vectors.py
else
  skip "frozen protocol vectors" "python3 not installed"
fi

if command -v ctest >/dev/null 2>&1 && [ -f "$ROOT/embedded/build/CTestTestfile.cmake" ]; then
  run "embedded host tests" "$ROOT" ctest --test-dir embedded/build --output-on-failure
else
  skip "embedded host tests" "configure embedded/build first"
fi

if command -v swift >/dev/null 2>&1; then
  run "Swift core tests" "$ROOT/ios/RelayCore" swift test
else
  skip "Swift core tests" "Swift toolchain not installed"
fi

if command -v npm >/dev/null 2>&1 && [ -d "$ROOT/dashboard/node_modules" ]; then
  run "RELAY Command tests" "$ROOT/dashboard" npm test
  run "RELAY Command production build" "$ROOT/dashboard" npm run build
else
  skip "RELAY Command" "run npm install in dashboard first"
fi

# Android is opt-in: it needs the Android SDK and downloads Gradle/dependencies. Run with RELAY_VERIFY_ANDROID=1.
if [ "${RELAY_VERIFY_ANDROID:-0}" = 1 ] && [ -x "$ROOT/android/gradlew" ]; then
  run "Android tests" "$ROOT/android" ./gradlew testDebugUnitTest
else
  skip "Android tests" "opt-in (set RELAY_VERIFY_ANDROID=1; needs the Android SDK)"
fi

if command -v npm >/dev/null 2>&1 && [ -d "$ROOT/shared/node_modules" ]; then
  run "Shared verifier tests" "$ROOT/shared" npm test
else
  skip "Shared verifier tests" "run npm install in shared first"
fi

if command -v swift >/dev/null 2>&1; then
  run "Station engine tests" "$ROOT/station" swift test
else
  skip "Station engine tests" "Swift toolchain not installed"
fi

printf '\nVerification finished: %s failure(s), %s skipped suite(s).\n' "$FAILED" "$SKIPPED"
[ "$FAILED" -eq 0 ]
