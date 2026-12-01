#!/bin/bash
# lib/collect.sh - Stage 1: log collection
# Reads every source (files or journalctl) and writes the merged raw lines
# to standard output. Unreadable or missing files are skipped with a warning.

collect_logs() {
    local src count=0
    for src in "$@"; do
        if [ "$src" = "journalctl" ]; then
            if command -v journalctl >/dev/null 2>&1; then
                journalctl --no-pager -o short --since "24 hours ago" 2>/dev/null
                count=$((count + 1))
            else
                echo "WARN: journalctl not available, skipping" >&2
            fi
        elif [ ! -e "$src" ]; then
            echo "WARN: $src does not exist, skipping" >&2
        elif [ ! -r "$src" ]; then
            echo "WARN: $src is not readable (permissions), skipping" >&2
        else
            cat "$src"
            count=$((count + 1))
        fi
    done
    [ "$count" -gt 0 ]   # non-zero exit status if nothing could be read
}
