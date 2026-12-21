#!/usr/bin/env bash
# GoTestWAF (Wallarm) benchmark against Parry, in the Sail environment.
#
# Starts a dedicated workbench instance (PARRY_BENCH=1: auto-ban, flood and
# statistics disabled, block mode) on port 8081 of the container, then
# GoTestWAF on the Sail Docker network. Reports go to build/gotestwaf/.
#
# Usage: benchmarks/gotestwaf.sh [paranoia=1] [extra GoTestWAF options…]
#   e.g. benchmarks/gotestwaf.sh 1
#        benchmarks/gotestwaf.sh 2 --testSet=owasp
set -euo pipefail

cd "$(dirname "$0")/.."

PARANOIA="${1:-1}"
shift || true
REPORTS="build/gotestwaf/pl${PARANOIA}"
NETWORK="$(basename "$(pwd)")_sail"
IMAGE="wallarm/gotestwaf:latest"

mkdir -p "$REPORTS"
rm -f "$REPORTS"/*

echo "→ Starting the workbench in benchmark mode (paranoia ${PARANOIA}) on laravel.test:8081"
vendor/bin/sail exec -T laravel.test sh -c 'pkill -f "[t]estbench serve --host=0.0.0.0 --port=8081" || true'
vendor/bin/sail exec -T -d \
    -e PARRY_BENCH=1 -e PARRY_PARANOIA_LEVEL="$PARANOIA" -e PHP_CLI_SERVER_WORKERS=8 \
    laravel.test php vendor/bin/testbench serve --host=0.0.0.0 --port=8081
vendor/bin/sail exec -T laravel.test sh -c ': > vendor/orchestra/testbench-core/laravel/storage/logs/gotestwaf.log 2>/dev/null || true'

for _ in $(seq 1 40); do
    if vendor/bin/sail exec -T laravel.test curl -s -o /dev/null http://localhost:8081/bench/; then break; fi
    sleep 0.5
done

echo "→ Sanity check: clean request (200 expected) and attack (403 expected)"
vendor/bin/sail exec -T laravel.test curl -s -o /dev/null -w '   clean: %{http_code}\n' 'http://localhost:8081/bench/?q=chaise'
vendor/bin/sail exec -T laravel.test curl -s -o /dev/null -w '   SQLi:  %{http_code}\n' 'http://localhost:8081/bench/?q=1%20union%20select%20password%20from%20users'

echo "→ GoTestWAF (reports in ${REPORTS})"
docker run --rm --network "$NETWORK" \
    -v "$(pwd)/${REPORTS}:/app/reports" \
    "$IMAGE" \
    --url "http://laravel.test:8081/bench/" \
    --wafName "parry-pl${PARANOIA}" \
    --blockStatusCodes 403 \
    --passStatusCodes 200,404 \
    --sendDelay 0 --randomDelay 1 --workers 8 \
    --reportFormat json,html --includePayloads \
    --noEmailReport --skipWAFIdentification \
    "$@"

vendor/bin/sail exec -T laravel.test sh -c 'pkill -f "[t]estbench serve --host=0.0.0.0 --port=8081" || true'
echo "→ Done. Detection log: vendor/orchestra/testbench-core/laravel/storage/logs/gotestwaf.log"
