# Linux Log Analyzer
**Automated Parsing, Monitoring and Anomaly Detection of System Logs using Shell Scripting**
Course: Linux & Shell Programming (CSET-213) | Bennett University

Team: Aarnav Bajaj (Lead, S25CSEU1716), Harshvardhan (S25CSEU1718), Abhishek Tyagi (S25CSEU1721)
Supervisor: Dr. Vimal Kumar

## What it does
A pure Bash pipeline (no external dependencies) that collects logs, classifies each line
(INFO / WARNING / ERROR / CRITICAL), detects anomalies with threshold rules, writes text / CSV /
HTML reports and raises console / e-mail alerts. It can run on a cron schedule.

```
collect.sh  ->  parse.sh  ->  detect.sh  ->  report.sh  ->  alert.sh
(read logs)    (classify)    (thresholds)   (txt/csv/html)  (console/mail)
```

## Project layout
| Path | Purpose |
| --- | --- |
| `loganalyzer.sh` | Main CLI (getopts, traps, watch mode) |
| `lib/collect.sh` | Stage 1: reads log files / journalctl, checks permissions |
| `lib/parse.sh` | Stage 2: parses syslog lines, assigns severity + category, extracts IP/user |
| `lib/detect.sh` | Stage 3: sliding-window threshold rules |
| `lib/report.sh` | Stage 4: text, CSV, HTML reports |
| `lib/alert.sh` | Stage 5: console alert, `alerts.log`, optional `mail` |
| `config/analyzer.conf` | All thresholds, window, default sources, mail address |
| `scripts/gen_sample_logs.sh` | Creates demo logs with injected attacks |
| `scripts/install_cron.sh` | Installs / prints / removes the cron job |
| `tests/run_tests.sh` | Checks the three project objectives |

## Quick start
```bash
chmod +x loganalyzer.sh scripts/*.sh tests/*.sh
./scripts/gen_sample_logs.sh                       # demo logs in sample_logs/
./loganalyzer.sh -f sample_logs/auth.log -f sample_logs/syslog -f sample_logs/app.log
./loganalyzer.sh -f /var/log/auth.log -t html      # real logs (may need sudo)
./loganalyzer.sh -w 60 -f /var/log/auth.log        # watch mode, every 60 s
./scripts/install_cron.sh -i 30 -m you@example.com # run every 30 minutes
./tests/run_tests.sh                               # verify the objectives
```
Options: `-f FILE` `-j` (journalctl) `-c CONF` `-o DIR` `-t text|csv|html|all` `-m EMAIL` `-w SECONDS` `-q` `-T` (test alert) `-h`

## Detection rules (config/analyzer.conf)
| Anomaly | Default rule |
| --- | --- |
| BRUTE_FORCE_SSH | more than 5 failed SSH logins from one IP in 10 min |
| SUDO_FAILURES | more than 3 failed sudo attempts by one user in 10 min |
| SERVICE_RESTART_LOOP | more than 3 crash/restart events of one service in 10 min |
| ERROR_SPIKE | more than 20 ERROR/CRITICAL lines per host in 60 min |
| CRITICAL_EVENT | any CRITICAL line (out of memory, no space left, kernel panic ...) |

## Objectives vs. results (tests/run_tests.sh)
| Objective | Target | Result |
| --- | --- | --- |
| Parse >= 3 sources, 4 severity levels | >= 95% on well-formed lines | 99.94% on the sample set |
| Anomaly detection + report | < 10 s for 100,000 lines | about 1 s |
| Automation | cron + console/email alerts, top 3 anomaly types | implemented and tested |

## Running it in practice (recommended setup)
The analyzer does nothing until it is run. For unattended protection schedule it with cron:
```bash
sudo ./scripts/install_cron.sh -i 10 -m you@example.com   # every 10 minutes, as root
./loganalyzer.sh -T -m you@example.com                    # confirm that the alert e-mail arrives
```
* **Run as root** (or add the user to the `adm` group) so `/var/log/auth.log` is readable. The installer warns if a log file is not readable.
* **Permissions:** the installer sets scripts to 755 and lib/config to 644 and removes group/other write access, so nobody else can edit a script that runs as root.
* **No repeated alerts:** each run re-reads the whole log, so `reports/.alerted` remembers what was already reported (one alert per anomaly type, source and day). Reports still show everything. Delete `.alerted` to reset.
* **Retention:** `REPORT_KEEP_DAYS` (default 30) removes old `report_*` files. `alerts.log` is never deleted.
* **Tune thresholds** in `config/analyzer.conf` after a few days on real logs.
* This tool detects and alerts; it does not block attackers. Pair it with SSH key login, no direct root login and a firewall.

## Syllabus mapping
| Module | Topics used in this project |
| --- | --- |
| I Linux Fundamentals | cat, grep, sort, uniq, cut, wc, head, tail, date, hostname, mkdir, rm, chmod (file permissions), vi/VS Code, cron/crontab, mail, text processing utilities |
| II Shell Programming | Bash functions, variables, command substitution, `case`/`if`/`for`/`while`, here-documents, quoting, pipes, `tee`, redirection (`>`, `>>`, `2>`), standard streams, getopts, sed, grep, awk |
| III System Files & Processes | file tests (`-r`, `-s`, `-t`), exit status, signals (`trap` on INT/TERM/EXIT), job scheduling with cron, reading `/var/log` files |
| IV Threat Analysis Tools | scanning log files, detecting SSH brute force and sudo abuse, shell scripting for security and DevOps/SRE style monitoring |

## Known limits (by design, as in the Project Scope)
* Single host only; no distributed log aggregation.
* Syslog style timestamps have no year, so windows are computed within one year of logs.
* Reading `/var/log/auth.log` normally requires root or membership of the `adm` group.
