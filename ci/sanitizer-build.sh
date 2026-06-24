#!/usr/bin/env bash
# Compile a single-file C/C++ PoC with sanitizers, for the pov-validator oracle.
# Usage: ci/sanitizer-build.sh <source-file> <output-binary> [extra cc args...]
# Reads the compile template from sast/config.yml build.language_build.{c,cpp};
# falls back to a sane clang default. Picks c vs c++ by extension.
set -euo pipefail

src="${1:?usage: sanitizer-build.sh <src> <out> [extra args...]}"
out="${2:?usage: sanitizer-build.sh <src> <out> [extra args...]}"
shift 2 || true
extra=("$@")

ext="${src##*.}"
case "$ext" in
  c)   lang="c" ;;
  cc|cpp|cxx|c++) lang="cpp" ;;
  *)   lang="c" ;;
esac

# Pull the template from config if PyYAML is available; else use defaults.
tmpl="$(python3 - "$lang" <<'PY' 2>/dev/null || true
import sys
lang = sys.argv[1]
try:
    import yaml
    cfg = yaml.safe_load(open("sast/config.yml"))
    print((cfg.get("build", {}).get("language_build", {}) or {}).get(lang, ""))
except Exception:
    print("")
PY
)"

if [ -z "$tmpl" ]; then
  if [ "$lang" = "cpp" ]; then
    tmpl='clang++ -std=c++17 -fsanitize=address,undefined -fno-omit-frame-pointer -g {src} -o {out}'
  else
    tmpl='clang -fsanitize=address,undefined -fno-omit-frame-pointer -g {src} -o {out}'
  fi
fi

cmd="${tmpl//\{src\}/$src}"
cmd="${cmd//\{out\}/$out}"
echo "[sanitizer-build] $cmd ${extra[*]:-}" >&2
# shellcheck disable=SC2086
eval "$cmd" "${extra[@]:-}"
echo "[sanitizer-build] built $out" >&2
