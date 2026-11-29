#!/bin/bash
# Build fp2-migrate's two payloads into payloads/out/ with payloads.json.
#   ESPHOME (default: esphome on PATH) builds the bootstrap first; that also
#   installs ESP-IDF 5.5.6 in ESPHome's cache, which then builds the canary
#   (or set IDF_PATH to an exported ESP-IDF 5.5.x, or IDF_EXPORT to its export.sh).
#   ./build.sh [qemu]   also builds the canary's QEMU test variant (out/qemu/)
set -euo pipefail
cd "$(dirname "$0")"
OUT=$PWD/out
mkdir -p "$OUT"

ESPHOME=${ESPHOME:-esphome}
(cd bootstrap && "$ESPHOME" compile fp2-bootstrap.yaml > "$OUT/bootstrap.log" 2>&1) || { tail -30 "$OUT/bootstrap.log"; exit 1; }
cp bootstrap/.esphome/build/fp2-migrated/build/fp2-migrated.bin "$OUT/fp2-bootstrap.bin"

if [ -z "${IDF_PATH:-}" ]; then
  C=${IDF_CACHE:-$HOME/.cache/esphome/idf}
  export IDF_PATH=$C/frameworks/5.5.6 IDF_TOOLS_PATH=$C IDF_PYTHON_ENV_PATH=$C/penvs/5.5.6
  . "$IDF_PATH/export.sh" > /dev/null
elif [ -n "${IDF_EXPORT:-}" ]; then
  . "$IDF_EXPORT" > /dev/null
fi

build_canary() {  # build_canary <dir> <defaults>
  rm -f "$1/sdkconfig"
  (cd canary && idf.py -B "$1" -D SDKCONFIG="$1/sdkconfig" -D SDKCONFIG_DEFAULTS="$2" build > "$1.log" 2>&1) \
    || { tail -30 "$1.log"; exit 1; }
}
build_canary "$OUT/build-canary" "sdkconfig.defaults"
cp "$OUT/build-canary/fp2_backup_canary.bin" "$OUT/fp2-backup-canary.bin"
if [ "${1:-}" = qemu ]; then
  build_canary "$OUT/build-canary-qemu" "sdkconfig.defaults;sdkconfig.qemu"
  mkdir -p "$OUT/qemu" && cp "$OUT/build-canary-qemu/fp2_backup_canary.bin" "$OUT/qemu/fp2-backup-canary.bin"
fi


python3 - "$OUT" <<'PY'
import hashlib, json, sys, pathlib
out = pathlib.Path(sys.argv[1])
m = {k: {"file": f, "sha256": hashlib.sha256((out / f).read_bytes()).hexdigest(), "size": (out / f).stat().st_size}
     for k, f in (("canary", "fp2-backup-canary.bin"), ("bootstrap", "fp2-bootstrap.bin"))}
(out / "payloads.json").write_text(json.dumps(m, indent=2) + "\n")
print(json.dumps(m, indent=2))
PY
