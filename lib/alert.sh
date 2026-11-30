#!/bin/bash
# lib/alert.sh - Stage 5: alerting
# Console alert always; entry in alerts.log always; e-mail only if MAIL_TO is
# set and a mail command is installed.

send_alerts() {
    local ano="$1" alert_log="$2" msg
    [ -s "$ano" ] || return 0

    msg=$(
        echo "LOG ANALYZER ALERT on $(hostname) at $(date '+%F %T')"
        sort -t$'\t' -k3,3nr "$ano" |
            awk -F'\t' '{ printf " - %s: %s (max %s in window, first seen %s)\n", $1, $2, $3, $4 }'
    )

    # 1. console alert (stderr so it does not mix with report output)
    if [ -t 2 ]; then printf '\033[1;31m%s\033[0m\n' "$msg" >&2; else echo "$msg" >&2; fi

    # 2. persistent alert log
    echo "$msg" >> "$alert_log"
    echo >> "$alert_log"

    # 3. optional e-mail
    if [ -n "$MAIL_TO" ]; then
        if command -v mail >/dev/null 2>&1; then
            echo "$msg" | mail -s "Log Analyzer alert: $(hostname)" "$MAIL_TO" \
                && echo "Alert e-mailed to $MAIL_TO" >&2
        else
            echo "WARN: MAIL_TO is set but 'mail' command is not installed" >&2
        fi
    fi
}
