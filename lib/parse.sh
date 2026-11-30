#!/bin/bash
# lib/parse.sh - Stage 2: parsing + classification
#
# Input  (stdin) : raw syslog style lines  "Mon DD HH:MM:SS host proc[pid]: message"
# Output (stdout): tab separated records
#   epoch  timestamp  host  process  severity  category  ip  user  message
# Statistics (total / parsed / malformed) are written to the file given as $1.
#
# 'epoch' is a relative second counter (month*31+day days + time of day). It
# is only used to compare timestamps inside the detection windows.

parse_logs() {
    local stats_file="$1"
    awk -v stats="$stats_file" '
    BEGIN {
        OFS = "\t"
        split("Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec", mn, " ")
        for (i = 1; i <= 12; i++) month[mn[i]] = i
    }
    {
        total++
        # Well-formed line = 3-letter month, day, hh:mm:ss, host, "proc:" ...
        if (($1 in month) && $2 ~ /^[0-9]+$/ && $3 ~ /^[0-9][0-9]:[0-9][0-9]:[0-9][0-9]$/ && NF >= 5) {
            parsed++
        } else {
            malformed++
            next
        }

        ts   = $1 " " $2 " " $3   # storing the timestamp
        host = $4
        proc = $5
        sub(/:$/, "", proc)           # strip trailing colon(find it at end and replace with empty string)
        sub(/\[[0-9]+\]$/, "", proc)  # strip [pid]

        # message = everything after the 5th field
        msg = $0
        for (k = 1; k <= 5; k++) sub(/^[ \t]*[^ \t]+/, "", msg)
        sub(/^[ \t]+/, "", msg)

        split($3, t, ":")
        epoch = ((month[$1] - 1) * 31 + $2) * 86400 + t[1] * 3600 + t[2] * 60 + t[3]

        lc = tolower(msg)
        sev = "INFO"; cat = "GENERAL"; ip = "-"; user = "-"

        # ---- category detection ----
        if (proc ~ /sshd/ && lc ~ /failed password|authentication failure|invalid user/) {
            cat = "FAILED_LOGIN"; sev = "WARNING"
        } else if (proc == "sudo" && lc ~ /authentication failure|incorrect password|not in the sudoers/) {
            cat = "SUDO_FAILURE"; sev = "WARNING"
        } else if (lc ~ /scheduled restart job|failed with result|main process exited|segfault|core dumped|entered failed state/) {
            cat = "SERVICE_RESTART"; sev = "ERROR"
        } else if (lc ~ /no space left|disk (usage|space)/) {
            cat = "DISK_WARNING"; sev = "WARNING"
        } else if (lc ~ /out of memory|oom-killer|killed process/) {
            cat = "MEMORY"; sev = "CRITICAL"
        }

        # ---- severity (only raised, never lowered) ----
        if (lc ~ /kernel panic|oom-killer|out of memory|i\/o error|no space left|filesystem corruption|call trace/) sev = "CRITICAL"
        else if (sev == "INFO" && lc ~ /error|fatal|exception|failed|failure|denied|cannot|unable to/) sev = "ERROR"
        else if (sev == "INFO" && lc ~ /warn|timeout|timed out|deprecated|retry|refused/) sev = "WARNING"

        # ---- field extraction (IP address and user name) ----
        if (match(msg, /[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+/)) ip = substr(msg, RSTART, RLENGTH)
        if (match(msg, /(for|user) (invalid user )?[A-Za-z0-9_.-]+/)) {
            u = substr(msg, RSTART, RLENGTH)
            sub(/^(for|user) (invalid user )?/, "", u)
            user = u
        }
        if (cat == "SUDO_FAILURE") {
            if (match(msg, /user=[A-Za-z0-9_.-]+/)) user = substr(msg, RSTART + 5, RLENGTH - 5)
            else if (match(msg, /^[A-Za-z0-9_.-]+ : /)) user = substr(msg, 1, RLENGTH - 3)
        }

        print epoch, ts, host, proc, sev, cat, ip, user, msg
    }
    END {
        printf "total=%d\nparsed=%d\nmalformed=%d\n", total, parsed, malformed > stats
    }'
}
