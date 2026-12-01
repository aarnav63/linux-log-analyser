#!/bin/bash
# lib/detect.sh - Stage 3: threshold based anomaly detection
#
# Input  (stdin) : classified records from parse_logs, sorted by epoch
# Output (stdout): one tab separated line per anomaly
#   TYPE  ENTITY  MAX_COUNT_IN_WINDOW  FIRST_SEEN  TOTAL_EVENTS
#
# Rules (thresholds come from config/analyzer.conf):
#   BRUTE_FORCE_SSH       > TH_SSH_FAIL   failed SSH logins from one IP   in WINDOW_MIN
#   SUDO_FAILURES         > TH_SUDO_FAIL  failed sudo attempts by one user in WINDOW_MIN
#   SERVICE_RESTART_LOOP  > TH_RESTART    crash/restart events of a service in WINDOW_MIN
#   ERROR_SPIKE           > TH_ERROR_SPIKE ERROR+CRITICAL lines per host   in 60 min
#   CRITICAL_EVENT        > TH_CRITICAL   CRITICAL lines per process       (whole log)

detect_anomalies() {
    awk -F'\t' -v OFS='\t' \
        -v win="$((WINDOW_MIN * 60))" \
        -v th_ssh="$TH_SSH_FAIL" -v th_sudo="$TH_SUDO_FAIL" \
        -v th_rst="$TH_RESTART" -v th_err="$TH_ERROR_SPIKE" \
        -v th_crit="$TH_CRITICAL" '
    # Sliding window counter. Records arrive in time order, so for every
    # key we keep the list of event times and advance a "head" pointer past
    # the events that fell out of the window.

    
    function check(type, ent, epoch, ts, thr, w,    key) {
        key = type SUBSEP ent
        if (!(key in total)) { order[++nkeys] = key; typ[key] = type; who[key] = ent; head[key] = 1 }
        total[key]++
        n[key]++
        t[key, n[key]] = epoch
        s[key, n[key]] = ts
        while (t[key, head[key]] < epoch - w) head[key]++
        cnt = n[key] - head[key] + 1
        if (cnt > thr && cnt > best[key]) { best[key] = cnt; first[key] = s[key, head[key]] }
    }
    {
        epoch = $1; ts = $2; host = $3; proc = $4; sev = $5; cat = $6; ip = $7; user = $8
        if (cat == "FAILED_LOGIN" && ip != "-")  check("BRUTE_FORCE_SSH", ip, epoch, ts, th_ssh, win)
        if (cat == "SUDO_FAILURE")               check("SUDO_FAILURES", user, epoch, ts, th_sudo, win)
        if (cat == "SERVICE_RESTART") {
            svc = proc                       # prefer the unit name (apache2.service) from the message
            if (match($9, /[A-Za-z0-9_.@-]+\.service/)) svc = substr($9, RSTART, RLENGTH)
            check("SERVICE_RESTART_LOOP", svc, epoch, ts, th_rst, win)
        }
        if (sev == "ERROR" || sev == "CRITICAL") check("ERROR_SPIKE", host, epoch, ts, th_err, 3600)
        if (sev == "CRITICAL")                   check("CRITICAL_EVENT", proc, epoch, ts, th_crit, 1000000000)
    }
    END {
        for (i = 1; i <= nkeys; i++) {
            k = order[i]
            if (best[k] > 0) print typ[k], who[k], best[k], first[k], total[k]
        }
    }'
}
