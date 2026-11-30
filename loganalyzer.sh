#!/bin/bash
# ===================================================================
#  Linux Log Analyzer: Automated Parsing, Monitoring and Anomaly
#  Detection of System Logs using Shell Scripting
#  Course : Linux & Shell Programming (CSET-213)
#
#  Pipeline:  collect -> parse/classify -> detect -> report -> alert
# ===================================================================

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# load the pipeline stages (each stage is one readable shell function)
for module in collect parse detect report alert; do
    # shellcheck disable=SC1090
    . "$SCRIPT_DIR/lib/$module.sh" || { echo "Cannot load lib/$module.sh" >&2; exit 1; }
done

usage() {
    cat <<EOF
Usage: $(basename "$0") [options]

  -f FILE     log file to analyse (can be given several times)
  -j          also read the systemd journal (journalctl)
  -c FILE     configuration file   (default: config/analyzer.conf)
  -o DIR      output directory for reports (default from config)
  -t FORMAT   report format: text | csv | html | all   (default: all)
  -m ADDRESS  e-mail address for alerts (needs the 'mail' command)
  -T          send a test alert (console, alerts.log, e-mail) and exit
  -w SECONDS  watch mode: re-run the analysis every SECONDS (Ctrl-C to stop)
  -q          quiet: do not print the text report on the console
  -h          show this help

Examples:
  $(basename "$0") -f /var/log/auth.log -f /var/log/syslog
  $(basename "$0") -f sample_logs/auth.log -t html -o /tmp/out
  $(basename "$0") -w 60 -f /var/log/auth.log
EOF
}

# ---------------------------------------------------------- option parsing
SOURCES=()
CONF="$SCRIPT_DIR/config/analyzer.conf"
CLI_OUT="" CLI_MAIL="" FORMAT="all" WATCH=0 QUIET=0 USE_JOURNAL=0 TEST_ALERT=0

while getopts "f:jc:o:t:m:w:qTh" opt; do
    case "$opt" in
        f) SOURCES+=("$OPTARG") ;;
        j) USE_JOURNAL=1 ;;
        c) CONF="$OPTARG" ;;
        o) CLI_OUT="$OPTARG" ;;
        t) FORMAT="$OPTARG" ;;
        m) CLI_MAIL="$OPTARG" ;;
        w) WATCH="$OPTARG" ;;
        q) QUIET=1 ;;
        T) TEST_ALERT=1 ;;
        h) usage; exit 0 ;;
        *) usage >&2; exit 2 ;;
    esac
done

case "$FORMAT" in text|csv|html|all) ;; *) echo "Invalid format: $FORMAT" >&2; exit 2 ;; esac
case "$WATCH" in ''|*[!0-9]*) echo "-w needs a number of seconds" >&2; exit 2 ;; esac

# ---------------------------------------------------------- configuration
if [ ! -r "$CONF" ]; then echo "Cannot read config file: $CONF" >&2; exit 1; fi
# shellcheck disable=SC1090
. "$CONF"

[ -n "$CLI_OUT" ]  && REPORT_DIR="$CLI_OUT"
[ -n "$CLI_MAIL" ] && MAIL_TO="$CLI_MAIL"
case "$REPORT_DIR" in /*) ;; *) REPORT_DIR="$SCRIPT_DIR/$REPORT_DIR" ;; esac

if [ ${#SOURCES[@]} -eq 0 ]; then
    # shellcheck disable=SC2206
    SOURCES=($DEFAULT_SOURCES)
fi
[ "$USE_JOURNAL" -eq 1 ] && SOURCES+=("journalctl")

mkdir -p "$REPORT_DIR" || { echo "Cannot create $REPORT_DIR" >&2; exit 1; }

# ---------------------------------------------------------- temp files + traps
WORK="$(mktemp -d)"
cleanup() { rm -rf "$WORK"; }
on_interrupt() { echo; echo "Interrupted - stopping analyzer."; cleanup; exit 130; }
trap cleanup EXIT
trap on_interrupt INT TERM

# ---------------------------------------------------------- test alert (-T)
if [ "$TEST_ALERT" -eq 1 ]; then
    printf 'TEST_ALERT\ttest-entity\t1\t%s\t1\n' "$(date '+%b %e %H:%M:%S')" > "$WORK/test.tsv"
    send_alerts "$WORK/test.tsv" "$REPORT_DIR/alerts.log"    # no state file: always sent
    echo "Test alert sent. Check the console, $REPORT_DIR/alerts.log and your mailbox." >&2
    exit 0
fi

# ---------------------------------------------------------- one analysis run
run_once() {
    local stamp raw records anomalies stats base start end
    stamp="$(date +%Y%m%d_%H%M%S)"
    raw="$WORK/raw.log"; records="$WORK/records.tsv"
    anomalies="$WORK/anomalies.tsv"; stats="$WORK/stats.txt"
    base="$REPORT_DIR/report_$stamp"
    start=$(date +%s)

    # 1. collect
    if ! collect_logs "${SOURCES[@]}" > "$raw"; then
        echo "ERROR: none of the log sources could be read." >&2
        return 1
    fi

    # 2. parse + classify, then sort chronologically (needed by the detector)
    parse_logs "$stats" < "$raw" | sort -t$'\t' -k1,1n -s > "$records"

    # 3. detect anomalies
    detect_anomalies < "$records" > "$anomalies"

    # 4. reports (text is shown on the console and saved with tee)
    if [ "$FORMAT" = "text" ] || [ "$FORMAT" = "all" ]; then
        if [ "$QUIET" -eq 1 ]; then
            report_text "$records" "$anomalies" "$stats" > "$base.txt"
        else
            report_text "$records" "$anomalies" "$stats" | tee "$base.txt"
        fi
    fi
    if [ "$FORMAT" = "csv" ] || [ "$FORMAT" = "all" ]; then
        report_csv "$records" "$anomalies" "$stats" > "$base.csv"
    fi
    if [ "$FORMAT" = "html" ] || [ "$FORMAT" = "all" ]; then
        report_html "$records" "$anomalies" "$stats" > "$base.html"
    fi

    # 5. alerts (only anomalies not reported before; state kept in .alerted)
    send_alerts "$anomalies" "$REPORT_DIR/alerts.log" "$REPORT_DIR/.alerted"

    # 6. retention: remove old reports (alerts.log and .alerted are kept)
    if [ "${REPORT_KEEP_DAYS:-0}" -gt 0 ]; then
        find "$REPORT_DIR" -maxdepth 1 -type f -name 'report_*' \
             -mtime +"$REPORT_KEEP_DAYS" -delete
    fi

    end=$(date +%s)
    echo "Reports saved in $REPORT_DIR (analysis took $((end - start))s)" >&2
}

# ---------------------------------------------------------- main
if [ "$WATCH" -gt 0 ]; then
    echo "Watch mode: running every ${WATCH}s. Press Ctrl-C to stop." >&2
    while true; do
        run_once
        sleep "$WATCH"
    done
else
    run_once
fi
