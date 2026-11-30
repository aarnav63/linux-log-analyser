#!/bin/bash
# scripts/gen_sample_logs.sh - create realistic demo logs with injected attacks
# Usage: gen_sample_logs.sh [OUTPUT_DIR] [BACKGROUND_LINES]
#   OUTPUT_DIR        default: sample_logs next to this script's parent
#   BACKGROUND_LINES  default: 2000 (use 100000 for the performance test)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUT="${1:-$SCRIPT_DIR/../sample_logs}"
N="${2:-2000}"
mkdir -p "$OUT"

# ---- auth.log : normal logins + one brute-force burst + sudo failures ----
awk -v n="$N" 'BEGIN {
    srand(42)
    split("alice bob carol dave", users, " ")
    for (i = 0; i < n; i++) {
        sec = int(i * 86400 / n)
        ts = sprintf("Nov 20 %02d:%02d:%02d", sec / 3600, (sec % 3600) / 60, sec % 60)
        u = users[int(rand() * 4) + 1]
        r = rand()
        if (r < 0.6)
            printf "%s labpc sshd[%d]: Accepted password for %s from 10.0.0.%d port %d ssh2\n", ts, 1000 + i % 500, u, int(rand() * 50) + 1, 40000 + int(rand() * 9999)
        else if (r < 0.9)
            printf "%s labpc sshd[%d]: pam_unix(sshd:session): session opened for user %s\n", ts, 1000 + i % 500, u
        else if (r < 0.97)
            printf "%s labpc CRON[%d]: pam_unix(cron:session): session closed for user root\n", ts, 2000 + i % 300
        else
            printf "%s labpc sshd[%d]: Failed password for %s from 10.0.0.%d port %d ssh2\n", ts, 1000 + i % 500, u, int(rand() * 50) + 1, 40000 + int(rand() * 9999)
    }
    # injected brute-force attack: 14 failures from 203.0.113.45 in ~2 minutes
    for (j = 0; j < 14; j++)
        printf "Nov 20 03:%02d:%02d labpc sshd[9%03d]: Failed password for invalid user admin from 203.0.113.45 port %d ssh2\n", 14 + j / 7, (j * 9) % 60, j, 50000 + j
    # injected sudo failures
    for (j = 0; j < 5; j++)
        printf "Nov 20 11:30:%02d labpc sudo: pam_unix(sudo:auth): authentication failure; logname=bob uid=1001 euid=0 tty=/dev/pts/0 ruser=bob rhost=  user=bob\n", 10 + j * 8
    # malformed lines (to measure parsing coverage)
    print "this line is not a syslog line"
    print "-- Logs begin at Thu 2026-11-20 --"
}' | sort -k3,3 -s > "$OUT/auth.log"

# ---- syslog : normal daemons + service crash loop + disk / memory problems ----
awk -v n="$N" 'BEGIN {
    srand(7)
    split("systemd NetworkManager cron rsyslogd dbus-daemon", procs, " ")
    for (i = 0; i < n / 2; i++) {
        sec = int(i * 86400 / (n / 2))
        ts = sprintf("Nov 20 %02d:%02d:%02d", sec / 3600, (sec % 3600) / 60, sec % 60)
        p = procs[int(rand() * 5) + 1]
        r = rand()
        if (r < 0.9) printf "%s labpc %s[%d]: Started periodic task %d.\n", ts, p, 300 + i % 200, i
        else if (r < 0.97) printf "%s labpc %s[%d]: warning: connection timeout, will retry\n", ts, p, 300 + i % 200
        else printf "%s labpc %s[%d]: error: unable to open socket\n", ts, p, 300 + i % 200
    }
    # apache2 crash-restart loop
    for (j = 0; j < 6; j++) {
        printf "Nov 20 14:05:%02d labpc systemd[1]: apache2.service: Main process exited, code=exited, status=1/FAILURE\n", j * 6
        printf "Nov 20 14:05:%02d labpc systemd[1]: apache2.service: Scheduled restart job, restart counter is at %d.\n", j * 6 + 2, j + 1
    }
    printf "Nov 20 16:40:01 labpc kernel: EXT4-fs error: No space left on device\n"
    printf "Nov 20 16:41:12 labpc kernel: Out of memory: Killed process 4242 (java)\n"
    printf "Nov 20 17:00:00 labpc monitor[88]: disk usage at 96%% on /var\n"
}' | sort -k3,3 -s > "$OUT/syslog"

# ---- app.log : user supplied application log ----
awk -v n="$N" 'BEGIN {
    srand(99)
    for (i = 0; i < n / 4; i++) {
        sec = int(i * 86400 / (n / 4))
        ts = sprintf("Nov 20 %02d:%02d:%02d", sec / 3600, (sec % 3600) / 60, sec % 60)
        r = rand()
        if (r < 0.92) printf "%s labpc webapp[77]: request served in %d ms\n", ts, int(rand() * 200)
        else if (r < 0.97) printf "%s labpc webapp[77]: warning: slow database response\n", ts
        else printf "%s labpc webapp[77]: ERROR: database connection failed\n", ts
    }
}' > "$OUT/app.log"

echo "Sample logs written to $OUT:"
wc -l "$OUT"/auth.log "$OUT"/syslog "$OUT"/app.log
