#!/usr/bin/env bash
# Run the OpenID Foundation conformance suite's Basic OP plan against moidc.
#
#   ./conformance/run.sh           run the plan, then stop the containers
#   KEEP=1 ./conformance/run.sh    leave them running, to browse the results at
#                                  https://localhost.emobix.co.uk:8443
#
# Needs Docker with the compose plugin, and Python 3 for the summary. Exported results end up in
# conformance/results/, with a Markdown summary in conformance/results/summary.md. In GitHub
# Actions the summary is also added to the job summary ($GITHUB_STEP_SUMMARY).
set -euo pipefail

cd "$(dirname "$0")"

export SUITE_TAG="${SUITE_TAG:-release-v5.3.5}"
PLAN='oidcc-basic-certification-test-plan[server_metadata=discovery][client_registration=static_client]'
CONFIG=/conformance/moidc-basic.json

# The runner scripts aren't in the images: fetch them from the same release as the images.
if [ "$(cat .suite/TAG 2>/dev/null)" != "$SUITE_TAG" ]; then
    echo "Fetching conformance suite scripts for $SUITE_TAG..."
    rm -rf .suite
    mkdir -p .suite
    curl -fsSL "https://gitlab.com/openid/conformance-suite/-/archive/${SUITE_TAG}/conformance-suite-${SUITE_TAG}.tar.gz?path=scripts" \
        | tar -xz -C .suite --strip-components=1
    echo "$SUITE_TAG" > .suite/TAG
fi

compose() { docker compose "$@"; }

cleanup() {
    if [ -z "${KEEP:-}" ]; then
        compose --profile runner down --volumes --remove-orphans >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

compose up --detach --build mongodb server nginx moidc

echo "Waiting for the conformance suite to start..."
for _ in $(seq 1 90); do
    if curl -ksf -o /dev/null https://localhost:8443/api/runner/available; then
        break
    fi
    sleep 2
done
if ! curl -ksf -o /dev/null https://localhost:8443/api/runner/available; then
    echo "The conformance suite did not come up"
    compose logs server | tail -50
    if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
        echo "❌ **The conformance suite did not start.** See the job log." >> "$GITHUB_STEP_SUMMARY"
    fi
    exit 1
fi

rm -rf results
mkdir -p results

status=0
compose run --rm runner sh -c "
    pip install --quiet -r requirements.txt &&
    python run-test-plan.py --verbose --export-dir /conformance/results \
        --expected-failures-file /conformance/expected-failures.json \
        --expected-skips-file /conformance/expected-skips.json \
        '$PLAN' '$CONFIG'
" || status=$?

python3 summary.py results expected-failures.json expected-skips.json --exit-code "$status" \
    > results/summary.md
if [ -n "${GITHUB_STEP_SUMMARY:-}" ]; then
    cat results/summary.md >> "$GITHUB_STEP_SUMMARY"
fi
echo "Summary written to conformance/results/summary.md"

exit "$status"
