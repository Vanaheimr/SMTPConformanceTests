#!/usr/bin/env bash
#
# Every test of a run has to have a result.
#
#   build/check-results.sh artifacts/debian-13-container*.trx
#
# "dotnet test" is green when no test failed. A test whose Assume.That does not
# hold did not fail: the summary counts it neither as passed nor as failed nor
# as skipped, and only the trx log has it, as "NotExecuted". The regression test
# of S-15 was in that state for 28 rounds, and nobody saw it.
#
# A test skipped with Assert.Ignore is "NotExecuted" as well, and is no
# exception here: what the tests of a CI job need is installed in that job.

set -euo pipefail
export LC_ALL=C

files=()
for file in "$@"; do
    # A pattern without a match arrives as it was written.
    [ -f "$file" ] && files+=("$file")
done

if [ "${#files[@]}" -eq 0 ]; then
    echo "::error::No test results to check: $*"
    exit 1
fi

# One line per test: <UnitTestResult ... testName="..." ... outcome="..." ...>
results=$(cat "${files[@]}" | grep -E '<UnitTestResult ' || true)
total=$(  printf '%s' "$results" | grep -c '' || true)
without=$(printf '%s' "$results" | grep -vE ' outcome="(Passed|Failed)"' || true)

if [ "$total" -eq 0 ]; then
    echo "::error::No test ran: ${#files[@]} result files without a test in them"
    exit 1
fi

if [ -n "$without" ]; then
    count=$(printf '%s\n' "$without" | grep -c '')
    echo "::error::$count of $total tests gave no result: skipped, or an Assume.That that did not hold"
    printf '%s\n' "$without" | sed -E 's/.* testName="([^"]*)".* outcome="([^"]*)".*/  \2  \1/' | sort
    exit 1
fi

echo "All $total tests gave a result."
