#!/bin/bash
# scripts/install_cron.sh - schedule the analyzer with cron
#
# Usage: install_cron.sh [-i MINUTES] [-m EMAIL] [-f LOGFILE]... [-r] [-p]
#   -i MINUTES  run interval in minutes (default 30)
#   -m EMAIL    e-mail address for alerts
#   -f FILE     log file to analyse (repeatable; default = config sources)
#   -p          only PRINT the crontab line, do not install it
#   -r          remove the analyzer entry from the crontab

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
MAIN="$(cd "$SCRIPT_DIR/.." && pwd)/loganalyzer.sh"
TAG="# loganalyzer-job"

INTERVAL=30 MAIL="" FILES="" PRINT_ONLY=0 REMOVE=0

while getopts "i:m:f:pr" opt; do
    case "$opt" in
        i) INTERVAL="$OPTARG" ;;
        m) MAIL="-m $OPTARG" ;;
        f) FILES="$FILES -f $OPTARG" ;;
        p) PRINT_ONLY=1 ;;
        r) REMOVE=1 ;;
        *) echo "Usage: $0 [-i minutes] [-m email] [-f file]... [-p] [-r]" >&2; exit 2 ;;
    esac
done

case "$INTERVAL" in ''|*[!0-9]*|0) echo "Interval must be a positive number" >&2; exit 2 ;; esac

if ! command -v crontab >/dev/null 2>&1; then
    echo "crontab is not installed on this machine." >&2
    PRINT_ONLY=1
fi

if [ "$REMOVE" -eq 1 ]; then
    crontab -l 2>/dev/null | grep -v "$TAG" | crontab -
    echo "Analyzer entry removed from crontab."
    exit 0
fi

chmod +x "$MAIN"        # file permissions: make sure the script is executable
LINE="*/$INTERVAL * * * * $MAIN -q -t all$FILES $MAIL >/dev/null 2>&1 $TAG"
LINE=$(echo "$LINE" | sed 's/  */ /g')   # squeeze repeated spaces

if [ "$PRINT_ONLY" -eq 1 ]; then
    echo "Crontab line:"
    echo "$LINE"
else
    ( crontab -l 2>/dev/null | grep -v "$TAG"; echo "$LINE" ) | crontab -
    echo "Installed. The analyzer will run every $INTERVAL minute(s)."
    echo "Check with: crontab -l"
fi
