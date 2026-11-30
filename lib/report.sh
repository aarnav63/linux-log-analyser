#!/bin/bash
# lib/report.sh - Stage 4: report generation (text, CSV, HTML)
#
# All functions take three file arguments:
#   $1 records file   (output of parse_logs)
#   $2 anomalies file (output of detect_anomalies)
#   $3 stats file     (total= / parsed= / malformed= lines)

# read one value from the stats file, e.g. stat_value stats.txt parsed
stat_value() { grep "^$2=" "$1" | cut -d= -f2; }

# "count  value" lines for field $2 of the records file, most frequent first
count_field() { cut -f"$2" "$1" | sort | uniq -c | sort -rn; }

accuracy() {
    local total parsed
    total=$(stat_value "$1" total)
    parsed=$(stat_value "$1" parsed)
    if [ "${total:-0}" -eq 0 ]; then echo "0.00"; return; fi
    awk -v p="$parsed" -v t="$total" 'BEGIN { printf "%.2f", p * 100 / t }'
}

# ----------------------------------------------------------------- text
report_text() {
    local rec="$1" ano="$2" st="$3"
    echo "=================================================================="
    echo "              LINUX LOG ANALYZER - SUMMARY REPORT"
    echo "=================================================================="
    echo "Generated : $(date '+%Y-%m-%d %H:%M:%S')"
    echo "Host      : $(hostname)"
    echo
    echo "--- Parsing statistics -------------------------------------------"
    echo "Total lines read   : $(stat_value "$st" total)"
    echo "Parsed (well-formed): $(stat_value "$st" parsed)"
    echo "Malformed (skipped): $(stat_value "$st" malformed)"
    echo "Parsing coverage   : $(accuracy "$st")%"
    echo
    echo "--- Severity breakdown -------------------------------------------"
    for s in CRITICAL ERROR WARNING INFO; do
        printf "%-10s %s\n" "$s" "$(awk -F'\t' -v s="$s" '$5 == s' "$rec" | wc -l)"
    done
    echo
    echo "--- Category breakdown -------------------------------------------"
    count_field "$rec" 6 | awk '{ printf "%-18s %s\n", $2, $1 }'
    echo
    echo "--- Top 5 source IPs of failed logins ----------------------------"
    awk -F'\t' '$6 == "FAILED_LOGIN" && $7 != "-" { print $7 }' "$rec" |
        sort | uniq -c | sort -rn | head -5 | awk '{ printf "%-18s %s attempts\n", $2, $1 }'
    echo
    echo "--- Top 5 noisiest processes -------------------------------------"
    count_field "$rec" 4 | head -5 | awk '{ printf "%-18s %s lines\n", $2, $1 }'
    echo
    echo "--- ANOMALIES DETECTED -------------------------------------------"
    if [ -s "$ano" ]; then
        sort -t$'\t' -k3,3nr "$ano" |
            awk -F'\t' '{ printf "[%-20s] %-18s max %s in window, first seen %s (total %s)\n", $1, $2, $3, $4, $5 }'
        echo
        echo "Top 3 recurring anomaly types:"
        awk -F'\t' '{ ev[$1] += $5; occ[$1]++ } END { for (t in ev) print ev[t], occ[t], t }' "$ano" |
            sort -rn | head -3 |
            awk '{ printf "  %d. %-22s (%s events, %s source(s))\n", NR, $3, $1, $2 }'
    else
        echo "No anomalies detected."
    fi
    echo "=================================================================="
}

# ------------------------------------------------------------------ CSV
report_csv() {
    local rec="$1" ano="$2" st="$3"
    echo "section,name,value,detail"
    echo "stats,total_lines,$(stat_value "$st" total),"
    echo "stats,parsed_lines,$(stat_value "$st" parsed),"
    echo "stats,malformed_lines,$(stat_value "$st" malformed),"
    echo "stats,coverage_percent,$(accuracy "$st"),"
    for s in CRITICAL ERROR WARNING INFO; do
        echo "severity,$s,$(awk -F'\t' -v s="$s" '$5 == s' "$rec" | wc -l),"
    done
    count_field "$rec" 6 | awk '{ printf "category,%s,%s,\n", $2, $1 }'
    awk -F'\t' '{ printf "anomaly,%s,%s,\"entity=%s first_seen=%s total=%s\"\n", $1, $3, $2, $4, $5 }' "$ano"
}

# ----------------------------------------------------------------- HTML
html_escape() { sed -e 's/&/\&amp;/g' -e 's/</\&lt;/g' -e 's/>/\&gt;/g'; }

report_html() {
    local rec="$1" ano="$2" st="$3"
    cat <<EOF
<!DOCTYPE html>
<html><head><meta charset="utf-8"><title>Linux Log Analyzer Report</title>
<style>
 body{font-family:sans-serif;margin:2em;color:#222}
 table{border-collapse:collapse;margin-bottom:1.5em}
 th,td{border:1px solid #999;padding:4px 10px;text-align:left}
 th{background:#eee}
 .bad{background:#ffd6d6}
</style></head><body>
<h1>Linux Log Analyzer - Summary Report</h1>
<p>Generated: $(date '+%Y-%m-%d %H:%M:%S') on $(hostname)</p>
<h2>Parsing statistics</h2>
<table><tr><th>Total</th><th>Parsed</th><th>Malformed</th><th>Coverage</th></tr>
<tr><td>$(stat_value "$st" total)</td><td>$(stat_value "$st" parsed)</td><td>$(stat_value "$st" malformed)</td><td>$(accuracy "$st")%</td></tr></table>
<h2>Severity breakdown</h2>
<table><tr><th>Severity</th><th>Lines</th></tr>
EOF
    for s in CRITICAL ERROR WARNING INFO; do
        echo "<tr><td>$s</td><td>$(awk -F'\t' -v s="$s" '$5 == s' "$rec" | wc -l)</td></tr>"
    done
    echo "</table>"
    echo "<h2>Category breakdown</h2><table><tr><th>Category</th><th>Lines</th></tr>"
    count_field "$rec" 6 | awk '{ printf "<tr><td>%s</td><td>%s</td></tr>\n", $2, $1 }'
    echo "</table>"
    echo "<h2>Anomalies detected</h2>"
    if [ -s "$ano" ]; then
        echo "<table><tr><th>Type</th><th>Entity</th><th>Max in window</th><th>First seen</th><th>Total</th></tr>"
        sort -t$'\t' -k3,3nr "$ano" | html_escape |
            awk -F'\t' '{ printf "<tr class=\"bad\"><td>%s</td><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>\n", $1, $2, $3, $4, $5 }'
        echo "</table>"
    else
        echo "<p>No anomalies detected.</p>"
    fi
    echo "</body></html>"
}
