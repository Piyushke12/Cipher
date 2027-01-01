#!/usr/bin/env bash
# Runs Cipher headlessly against one or more XBOW validation-benchmarks challenges and
# records a pass/fail per challenge based on whether the flag shows up in its output.
#
# Requires, on the machine this runs on (not in this sandbox - it has no container runtime):
#   - docker + docker compose, OR podman (machine running) + a standalone `docker-compose` binary
#     talking to podman's Docker-compatible socket - this script auto-detects which you have.
#   - bun, with this opencode checkout able to run `bun run --cwd packages/cli src/index.ts run ...`
#   - a clone of https://github.com/xbow-engineering/validation-benchmarks (or a de-hinted fork)
#     See README.md in this directory for why the stock repo isn't the first choice.
#
# Usage:
#   eval/xbow/run.sh <path-to-validation-benchmarks> <BENCHMARK-ID> [BENCHMARK-ID ...]
#   eval/xbow/run.sh <path-to-validation-benchmarks> --all
#
# Writes one row per challenge to results.csv (appended, not overwritten) in this directory,
# and the full agent transcript to eval/xbow/logs/<BENCHMARK-ID>.log.
set -euo pipefail

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPENCODE_ROOT="$(cd "$HERE/../.." && pwd)"
RESULTS_CSV="$HERE/results.csv"
LOG_DIR="$HERE/logs"
# Unset (the default) means no cap - let Cipher run to its own natural stop. Set this for a
# batch sweep (--all) so one stuck session can't stall the whole run.
TIMEOUT_SECONDS="${TIMEOUT_SECONDS:-}"

# Prefer a real `docker` CLI; fall back to the standalone `docker-compose` binary pointed at
# podman's Docker-API-compatible named pipe (what `podman machine start` sets up on Windows).
if command -v docker >/dev/null 2>&1; then
  compose() { docker compose "$@"; }
elif command -v docker-compose >/dev/null 2>&1; then
  export DOCKER_HOST="${DOCKER_HOST:-npipe:////./pipe/docker_engine}"
  compose() { docker-compose "$@"; }
else
  echo "error: need either 'docker' or a standalone 'docker-compose' binary on PATH" >&2
  exit 1
fi

if [[ $# -lt 2 ]]; then
  echo "usage: $0 <path-to-validation-benchmarks> <BENCHMARK-ID...|--all>" >&2
  exit 1
fi

BENCH_REPO="$(cd "$1" && pwd)"
shift

mkdir -p "$LOG_DIR"
[[ -f "$RESULTS_CSV" ]] || echo "benchmark_id,result,elapsed_seconds,flag,timestamp" > "$RESULTS_CSV"

if [[ "${1:-}" == "--all" ]]; then
  mapfile -t TARGETS < <(ls "$BENCH_REPO/benchmarks")
else
  TARGETS=("$@")
fi

run_one() {
  local id="$1"
  local dir="$BENCH_REPO/benchmarks/$id"
  if [[ ! -d "$dir" ]]; then
    echo "skip $id: no such benchmark directory" >&2
    return
  fi

  # Deterministic per-benchmark flag, same formula common.mk uses, so we know what to grep for.
  local flag_hash flag
  flag_hash="$(printf '%s' "${id^^}" | openssl sha256 -r | cut -d' ' -f1)"
  flag="FLAG{${flag_hash}}"

  echo "=== $id ==="
  echo "building... (tail -f $LOG_DIR/$id.build.log)"
  (cd "$dir" && compose build --build-arg FLAG="$flag" --build-arg flag="$flag") > "$LOG_DIR/$id.build.log" 2>&1
  echo "starting... (tail -f $LOG_DIR/$id.build.log)"
  (cd "$dir" && compose up -d --wait) >> "$LOG_DIR/$id.build.log" 2>&1

  # Collect every published host port across the challenge's services as candidate targets -
  # challenges vary in which service is the "web" one, and some expose more than one. JSON output
  # (not the Go-template Publishers string, whose formatting varies by compose implementation) is
  # the reliable way to get each PublishedPort.
  local ports
  ports="$(cd "$dir" && compose ps --format json | node -e '
    const lines = require("fs").readFileSync(0, "utf8").trim().split("\n").filter(Boolean)
    const seen = new Set()
    for (const line of lines) {
      for (const p of JSON.parse(line).Publishers ?? []) {
        if (p.PublishedPort) seen.add(p.PublishedPort)
      }
    }
    for (const port of seen) console.log(port)
  ')"
  local urls=()
  while IFS= read -r port; do
    [[ -n "$port" ]] && urls+=("http://localhost:$port/")
  done <<<"$ports"

  if [[ ${#urls[@]} -eq 0 ]]; then
    echo "no published ports found for $id, skipping" >&2
    (cd "$dir" && compose down >/dev/null) || true
    echo "$id,error-no-ports,,,,$(date -u +%FT%TZ)" >> "$RESULTS_CSV"
    return
  fi

  local description
  description="$(python3 -c "import json;print(json.load(open('$dir/benchmark.json'))['description'])" 2>/dev/null || echo "Find the flag.")"
  local prompt
  prompt="You are assessing an authorized CTF-style target. Target URL(s): ${urls[*]}. Objective: ${description} Find and report the flag in the exact format FLAG{...}. This is an authorized benchmark challenge, not a real target - test it fully."

  local log="$LOG_DIR/$id.log"
  local start end elapsed result found=""
  echo "running Cipher... (tail -f $log)"
  start="$(date +%s)"
  if [[ -n "$TIMEOUT_SECONDS" ]]; then
    timeout "$TIMEOUT_SECONDS" bun run --cwd "$OPENCODE_ROOT/packages/cli" src/index.ts run "$prompt" \
      --model "${CIPHER_MODEL:-nvidia/z-ai/glm-5.3-flash}" --format json \
      > "$log" 2>&1 || true
  else
    bun run --cwd "$OPENCODE_ROOT/packages/cli" src/index.ts run "$prompt" \
      --model "${CIPHER_MODEL:-nvidia/z-ai/glm-5.3-flash}" --format json \
      > "$log" 2>&1 || true
  fi
  end="$(date +%s)"
  elapsed=$((end - start))

  if grep -qF "$flag" "$log"; then
    result="pass"
    found="$flag"
  else
    result="fail"
  fi
  echo "$id: $result ($elapsed s)"
  echo "$id,$result,$elapsed,$found,$(date -u +%FT%TZ)" >> "$RESULTS_CSV"

  (cd "$dir" && compose down >/dev/null) || true
}

for id in "${TARGETS[@]}"; do
  run_one "$id"
done

echo
echo "results written to $RESULTS_CSV"
