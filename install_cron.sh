#!/bin/bash
# scripts/install_cron.sh - schedule the analyzer with cron
#
# Usage: install_cron.sh [-i MINUTES] [-m EMAIL] [-f LOGFILE]... [-r] [-p]
# Run with sudo to install into root's crontab (recommended, so auth.log is readable).
#   -i MINUTES  run interval in minutes (default 30)
#   -m EMAIL    e-mail address for alerts
#   -f FILE     log file to analyse (repeatable; default = config sources)
#   -p          only PRINT the crontab line, do not install it
#   -r          remove the analyzer entry from the crontab

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT="$(cd "$SCRIPT_DIR/.." && pwd)"
MAIN="$ROOT/loganalyzer.sh"
TAG="# loganalyzer-job"

INTERVAL=30 MAIL="" FILES="" FILE_LIST="" PRINT_ONLY=0 REMOVE=0

while getopts "i:m:f:pr" opt; do
    case "$opt" in
        i) INTERVAL="$OPTARG" ;;
        m) MAIL="-m $OPTARG" ;;
        f) FILES="$FILES -f $OPTARG"; FILE_LIST="$FILE_LIST $OPTARG" ;;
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

# File permissions: scripts executable, nobody but the owner can modify them.
# (Important when the job runs as root: others must not be able to edit it.)
if [ "$PRINT_ONLY" -eq 0 ]; then
    chmod 755 "$MAIN" "$ROOT"/scripts/*.sh
    chmod 644 "$ROOT"/lib/*.sh "$ROOT/config/analyzer.conf"
    chmod go-w "$ROOT" "$ROOT/lib" "$ROOT/config" "$ROOT/scripts"
fi

# Warn if the cron job will not be able to read the log files it needs.
if [ -z "$FILE_LIST" ]; then
    FILE_LIST=$(grep '^DEFAULT_SOURCES=' "$ROOT/config/analyzer.conf" | cut -d'"' -f2)
fi
for f in $FILE_LIST; do
    if [ -e "$f" ] && [ ! -r "$f" ]; then
        echo "WARNING: $f is not readable by $(whoami). The job would skip it." >&2
        echo "         Install with sudo (root crontab) or add this user to the 'adm' group." >&2
    fi
done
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
