#!/bin/bash
# lib/alert.sh - Stage 5: alerting
# Console alert always; entry in alerts.log always; e-mail only if MAIL_TO is
# set and a mail command is installed.
#
# De-duplication: every run re-reads the whole log, so the same attack would
# be reported again and again. A small state file remembers what was already
# alerted. The key is  TYPE|ENTITY|MONTH DAY  (one alert per anomaly type, per
# source, per day). Reports are NOT affected - they always show everything.
#
# Usage: send_alerts ANOMALIES_FILE ALERT_LOG [STATE_FILE]
#   With no STATE_FILE (used by the -T test option) nothing is filtered or stored.

send_alerts() {
    local ano="$1" alert_log="$2" state="$3"
    local fresh="${ano}.new" keys="${ano}.keys" msg
    local type ent cnt first total key
    : > "$fresh"; : > "$keys"
    [ -s "$ano" ] || return 0

    # keep only anomalies that have not been alerted yet
    while IFS=$'\t' read -r type ent cnt first total; do
        key="$type|$ent|${first% *}"          # drop the time, keep "Mon DD"
        if [ -n "$state" ] && grep -qxF "$key" "$state" 2>/dev/null; then
            continue
        fi
        printf '%s\t%s\t%s\t%s\t%s\n' "$type" "$ent" "$cnt" "$first" "$total" >> "$fresh"
        echo "$key" >> "$keys"
    done < "$ano"

    [ -s "$fresh" ] || return 0               # everything was already reported

    msg=$(
        echo "LOG ANALYZER ALERT on $(hostname) at $(date '+%F %T')"
        sort -t$'\t' -k3,3nr "$fresh" |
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

    # remember what was reported so it is not repeated on the next run
    [ -n "$state" ] && cat "$keys" >> "$state"
    return 0
}
