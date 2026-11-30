#!/bin/bash
# tests/run_tests.sh - checks the three project objectives
#   1. >= 3 log sources, 4 severity levels, >= 95% parsing accuracy
#   2. brute-force detection (>5 fails / 10 min) + report in < 10 s for 100,000 lines
#   3. cron line generation + top-3 anomaly types in a run

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
TMP="$(mktemp -d)"
trap 'rm -rf "$TMP"' EXIT
PASS=0 FAIL=0

check() {   # check "description" command...
    local desc="$1"; shift
    if "$@" >/dev/null 2>&1; then echo "PASS  $desc"; PASS=$((PASS + 1))
    else echo "FAIL  $desc"; FAIL=$((FAIL + 1)); fi
}

echo "== Objective 1: parsing and classification =="
bash "$ROOT/scripts/gen_sample_logs.sh" "$TMP/logs" 2000 >/dev/null
"$ROOT/loganalyzer.sh" -q -t all -o "$TMP/out" \
    -f "$TMP/logs/auth.log" -f "$TMP/logs/syslog" -f "$TMP/logs/app.log" 2>/dev/null
TXT=$(ls "$TMP"/out/report_*.txt | head -1)
CSV=$(ls "$TMP"/out/report_*.csv | head -1)

check "three log sources processed"          grep -q "Total lines read" "$TXT"
check "all four severity levels reported"    bash -c "grep -q CRITICAL '$TXT' && grep -q ERROR '$TXT' && grep -q WARNING '$TXT' && grep -q INFO '$TXT'"
COV=$(grep "Parsing coverage" "$TXT" | grep -o '[0-9.]*%' | tr -d '%')
check "parsing coverage >= 95% (got $COV%)"   awk -v c="$COV" 'BEGIN { exit !(c >= 95) }'

echo "== Objective 2: anomaly detection and speed =="
check "brute-force IP 203.0.113.45 detected"  grep -q "BRUTE_FORCE_SSH.*203.0.113.45" "$TXT"
check "sudo failures detected"                grep -q "SUDO_FAILURES" "$TXT"
check "service restart loop detected"         grep -q "SERVICE_RESTART_LOOP.*apache2" "$TXT"
check "critical event detected"               grep -q "CRITICAL_EVENT" "$TXT"
check "CSV report created"                    grep -q "^anomaly,BRUTE_FORCE_SSH" "$CSV"
check "HTML report created"                   ls "$TMP"/out/report_*.html

bash "$ROOT/scripts/gen_sample_logs.sh" "$TMP/big" 100000 >/dev/null
cat "$TMP"/big/auth.log "$TMP"/big/syslog "$TMP"/big/app.log | head -100000 > "$TMP/big/one.log"
START=$(date +%s.%N)
"$ROOT/loganalyzer.sh" -q -t all -o "$TMP/out2" -f "$TMP/big/one.log" 2>/dev/null
END=$(date +%s.%N)
ELAPSED=$(awk -v s="$START" -v e="$END" 'BEGIN { printf "%.2f", e - s }')
check "100,000 lines analysed in < 10 s (took ${ELAPSED}s)" awk -v t="$ELAPSED" 'BEGIN { exit !(t < 10) }'

echo "== Objective 3: automation and alerting =="
check "cron line is generated"      bash -c "'$ROOT/scripts/install_cron.sh' -p -i 15 | grep -q '\*/15'"
check "alert log written"           test -s "$TMP/out/alerts.log"
TOP3=$(sed -n '/Top 3 recurring/,$p' "$TXT" | grep -c '^  [0-9]\.')
check "top 3 anomaly types listed (got $TOP3)" test "$TOP3" -ge 3

# --- alert de-duplication, retention and test alert ---
touch -d '40 days ago' "$TMP/out/report_19990101_000000.txt"
"$ROOT/loganalyzer.sh" -q -t all -o "$TMP/out" \
    -f "$TMP/logs/auth.log" -f "$TMP/logs/syslog" -f "$TMP/logs/app.log" 2>/dev/null
ALERTS=$(grep -c '^LOG ANALYZER ALERT' "$TMP/out/alerts.log")
check "same attack is not alerted twice (alerts: $ALERTS)"  test "$ALERTS" -eq 1
check "old reports are deleted (retention)"      test ! -e "$TMP/out/report_19990101_000000.txt"
check "alerts.log is kept by retention"          test -s "$TMP/out/alerts.log"
"$ROOT/loganalyzer.sh" -T -o "$TMP/out3" 2>/dev/null
check "test alert option (-T) works"             grep -q TEST_ALERT "$TMP/out3/alerts.log"

echo
echo "Result: $PASS passed, $FAIL failed"
[ "$FAIL" -eq 0 ]
