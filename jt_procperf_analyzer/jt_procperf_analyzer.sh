#!/bin/bash

################################################################################
# JT Process Performance Analyzer for Linux
################################################################################
#
# Name:     JT Process Performance Analyzer (Linux Version)
# Version:  1.1.1
# Author:   Jason Cheng (Jason Tools)
# Date:     2026-12-27
# Purpose:  Linux Process performance monitoring and analysis tool
#
# Description:
#   This tool collects Linux process performance metrics including CPU,
#   memory, I/O, threads, file descriptors, and provides memory leak detection.
#
# Compatibility:
#   - Uses /proc filesystem, compatible with all Linux distributions
#   - Requires Bash 4.2+
#   - Recommended to run as root for complete information
#
# Differences from Windows version:
#   - Field mapping: HandleCount -> FdCount, PriorityClass -> Nice
#   - Windows-specific fields filled with N/A: PagedMemoryMB, CompanyName, etc.
#   - Linux-specific fields: Nice, State, RssFileMB, SwapUsageMB, etc.
#
################################################################################

# Version information
readonly VERSION="1.1.1"
readonly VERSION_NOTE="JSON and TSV output, --min-cpu, --min-memory and --group-by-name now work"
readonly VERSION_DATE="2026-12-27"
readonly AUTHOR="Jason Cheng (Jason Tools)"

# Color definitions
readonly COLOR_RESET="\033[0m"
readonly COLOR_RED="\033[31m"
readonly COLOR_GREEN="\033[32m"
readonly COLOR_YELLOW="\033[33m"
readonly COLOR_BLUE="\033[34m"
readonly COLOR_GRAY="\033[90m"

# Global variables
DURATION_MINUTES=60
INTERVAL_SECONDS=60
OUTPUT_FORMAT="CSV"
OUTPUT_PATH=""
OUTPUT_FILENAME=""
INCLUDE_PROCESSES=()
EXCLUDE_PROCESSES=()
MATCH_MODE="wildcard"
MINIMUM_CPU=0
MINIMUM_MEMORY_MB=0
QUIET_MODE=false
DEBUG_MODE=false
GROUP_BY_NAME=false
PER_CORE=false

# Previous sample of every process: "starttime uptime_ms jiffies read_bytes write_bytes syscr syscw rss_x100 fds"
declare -A LAST_SAMPLE
declare -A LAST_SEEN           # pid -> iteration, to forget processes that have ended

# Per-core data (--per-core)
declare -A LAST_CORE_TOTAL
declare -A LAST_CORE_IDLE
declare -A THREAD_MAX          # pid -> busiest thread since last sample (one core = 100%)
CORE_PENDING=""                # this sample's per-core string, written on its first row only
THREAD_STATE=""                # thread baselines of the previous sample

# Cache for values that do not change while a process lives
declare -A USERNAME_CACHE      # uid -> name
declare -A PATH_CACHE          # pid -> "starttime:comm|path" (exec keeps the start time but changes comm)
declare -A START_CACHE         # pid -> "starttime|YYYY-mm-dd HH:MM:SS"
declare -a STATUS_LINES        # number of lines in /proc/<pid>/status -> line numbers we need
BOOT_TIME=0
NUM_PROCESSORS=1
CLOCK_TICKS=100

# Functions return through this variable: $(...) would fork a subshell for every value
RETURN_VALUE=""
OUTPUT_BUFFER=""
SAMPLE_TIMESTAMP=""

# Statistics
TOTAL_ITERATIONS=0
CURRENT_ITERATION=0
START_TIME=""
ERROR_COUNT=0

################################################################################
# Helper Functions
################################################################################

# Print colored messages
print_message() {
    local type="$1"
    local message="$2"
    local timestamp=$(date '+%H:%M:%S.%3N')

    case "$type" in
        "info")
            echo -e "${COLOR_GRAY}[$timestamp]${COLOR_RESET} ${COLOR_BLUE}[INFO]${COLOR_RESET} $message"
            ;;
        "success")
            echo -e "${COLOR_GRAY}[$timestamp]${COLOR_RESET} ${COLOR_GREEN}[OK]${COLOR_RESET} $message"
            ;;
        "warning")
            echo -e "${COLOR_GRAY}[$timestamp]${COLOR_RESET} ${COLOR_YELLOW}[WARN]${COLOR_RESET} $message"
            ;;
        "error")
            echo -e "${COLOR_GRAY}[$timestamp]${COLOR_RESET} ${COLOR_RED}[ERROR]${COLOR_RESET} $message" >&2
            ;;
        "debug")
            [[ "$DEBUG_MODE" == true ]] && echo -e "${COLOR_GRAY}[$timestamp] [DEBUG] $message${COLOR_RESET}"
            ;;
    esac
}

# Show help
show_help() {
    cat << 'EOF'
================================================================================
  JT Process Performance Analyzer (Linux) v1.1.1
  Author: Jason Cheng (Jason Tools)
================================================================================

Purpose:
  Linux process performance monitoring and analysis tool supporting CPU,
  memory, I/O, and memory leak detection

Usage:
  ./jt_procperf_analyzer.sh [options...]

Common Options:
  -d, --duration <minutes>     Monitoring duration (default: 60)
  -i, --interval <seconds>     Sampling interval (default: 60)
  -f, --format <format>        Output format: csv, json, tsv (default: csv)
  -o, --output <path>          Output directory (default: script directory)

  --include <name>             Include process (can be repeated)
  --exclude <name>             Exclude process (can be repeated)
  --match-mode <mode>          Match mode: exact, wildcard, regex (default: wildcard)

  --min-cpu <percent>          Only collect processes using at least N% CPU (default: all).
                               The first two samples are never filtered by CPU.
  --min-memory <MB>            Only collect processes using at least N MB (default: all)

  --group-by-name              Merge processes with the same name into one row
                               (sums usage; MaxThreadCPUPercent keeps the highest)
  --per-core                   Also collect usage of every CPU core, and the busiest
                               thread of every process (see "Per-core fields")
  --quiet                      Quiet mode (no progress output)
  --debug                      Debug mode (verbose output)
  -h, --help                   Show this help

Examples:
  # Basic usage (monitor 60 minutes, sample every 60 seconds)
  ./jt_procperf_analyzer.sh

  # Monitor specific process (nginx) for 30 minutes
  ./jt_procperf_analyzer.sh -d 30 -i 10 --include nginx

  # Exclude system processes, output JSON format
  ./jt_procperf_analyzer.sh --exclude "systemd" --exclude "kworker*" -f json

  # Find a process that saturates a single core
  ./jt_procperf_analyzer.sh -d 30 -i 15 --per-core

  # Only monitor high CPU processes (5% or more)
  ./jt_procperf_analyzer.sh --min-cpu 5 -d 120

Field Description:
  Common fields (compatible with Windows version):
    CPU: CPUPercent, CPUTimeTotalSec, UserTimeSec, PrivilegedTimeSec
    Memory: WorkingSetMB, PrivateMemoryMB, VirtualMemoryMB, PeakWorkingSetMB
    I/O: IOReadKBSec, IOWriteKBSec, IOReadOpsSec, IOWriteOpsSec
    Other: ThreadCount, HandleCount(FD), Owner, SessionID

  Per-core fields:
    LogicalProcessors: CPU count that CPUPercent is divided by (always present)
    MaxThreadCPUPercent: busiest single thread, one core = 100% (--per-core)
    CoreCPUPercents: "core=percent;..." for the whole host, written only on the
                     first row of each sample (--per-core)
    Usage of one process on each core is NOT available from /proc.

  Linux-specific fields:
    Nice: Scheduling priority (-20 to 19)
    State: Process state (R/S/D/Z/T)
    RssFileMB: File-backed RSS
    RssShmemMB: Shared memory RSS
    SwapUsageMB: Swap usage
    VoluntaryCtxtSwitches: Voluntary context switches
    NonvoluntaryCtxtSwitches: Involuntary context switches

Notes:
  - Recommended to run as root for complete process information
  - Requires Bash 4.2+
  - Output file is created immediately and written in real-time

================================================================================
EOF
}

# Check environment
check_environment() {
    print_message "info" "Checking environment..."

    # Check Bash version
    if (( BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] < 402 )); then
        print_message "error" "Bash 4.2 or newer required (current: $BASH_VERSION)"
        exit 1
    fi

    # Check /proc filesystem
    if [[ ! -d /proc ]]; then
        print_message "error" "/proc filesystem not found"
        exit 1
    fi

    # Check required tools (only POSIX standard tools)
    local required_tools=("awk" "date")
    for tool in "${required_tools[@]}"; do
        if ! command -v "$tool" &> /dev/null; then
            print_message "error" "Missing required tool: $tool"
            exit 1
        fi
    done

    # Check permissions
    if [[ $EUID -ne 0 ]]; then
        print_message "warning" "Not running as root, some process info may be unavailable"
    fi

    # Check output directory
    if [[ -z "$OUTPUT_PATH" ]]; then
        OUTPUT_PATH="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
    fi

    if [[ ! -d "$OUTPUT_PATH" ]]; then
        mkdir -p "$OUTPUT_PATH" 2>/dev/null || {
            print_message "error" "Cannot create output directory: $OUTPUT_PATH"
            exit 1
        }
        print_message "success" "Created output directory: $OUTPUT_PATH"
    fi

    if [[ ! -w "$OUTPUT_PATH" ]]; then
        print_message "error" "Output directory not writable: $OUTPUT_PATH"
        exit 1
    fi

    # Check disk space (at least 100MB)
    local available_mb=$(df -BM "$OUTPUT_PATH" | awk 'NR==2 {print $4}' | sed 's/M//')
    if [[ $available_mb -lt 100 ]]; then
        print_message "warning" "Low disk space: ${available_mb}MB available"
    fi

    print_message "success" "Environment check completed"
}

# Get output file path
get_output_filepath() {
    local extension
    case "${OUTPUT_FORMAT,,}" in
        json) extension="json" ;;
        tsv)  extension="tsv" ;;
        *)    extension="csv" ;;
    esac

    if [[ -n "$OUTPUT_FILENAME" ]]; then
        echo "${OUTPUT_PATH}/${OUTPUT_FILENAME}.${extension}"
    else
        local timestamp=$(date '+%Y%m%d_%H%M%S')
        echo "${OUTPUT_PATH}/process_metrics_${timestamp}.${extension}"
    fi
}

################################################################################
# Process Information Reading Functions
################################################################################

# Values are separated by \037 in OUTPUT_BUFFER, one process per line,
# so names and command lines must not contain line breaks or \037
one_line() {
    RETURN_VALUE="$1"
    if [[ "$1" == *[$'\n\r\037']* ]]; then
        RETURN_VALUE="${RETURN_VALUE//$'\n'/ }"
        RETURN_VALUE="${RETURN_VALUE//$'\r'/ }"
        RETURN_VALUE="${RETURN_VALUE//$'\037'/ }"
    fi
}

# Usage of every core since the previous call -> CORE_PENDING ("0=12.5;1=100.0")
# idle and iowait both count as not busy. The first call only sets the baseline.
collect_core_usage() {
    CORE_PENDING=""
    local name user nice system idle iowait irq softirq steal rest
    while read -r name user nice system idle iowait irq softirq steal rest; do
        [[ "$name" == cpu[0-9]* ]] || continue
        local core="${name#cpu}"
        local not_busy=$((idle + ${iowait:-0}))
        # guest time is already included in user/nice
        local total=$((user + nice + system + not_busy + ${irq:-0} + ${softirq:-0} + ${steal:-0}))
        if [[ -n "${LAST_CORE_TOTAL[$core]}" ]]; then
            local dt=$((total - LAST_CORE_TOTAL[$core]))
            local di=$((not_busy - LAST_CORE_IDLE[$core]))
            if [[ $dt -gt 0 ]]; then
                # iowait may go backwards on some kernels
                [[ $di -lt 0 ]] && di=0
                [[ $di -gt $dt ]] && di=$dt
                local pct
                fixed pct $(((dt - di) * 1000 / dt)) 1
                CORE_PENDING+="${CORE_PENDING:+;}${core}=$pct"
            fi
        fi
        LAST_CORE_TOTAL[$core]=$total
        LAST_CORE_IDLE[$core]=$not_busy
    done < /proc/stat
}

# Busiest thread of every process since the previous call -> THREAD_MAX[pid]
# One pass over all threads in awk; reading them in bash would take seconds.
collect_thread_max() {
    THREAD_MAX=()
    local now hz="$CLOCK_TICKS"
    read -r now _ < /proc/uptime

    local tag a b c new_state="T $now"$'\n'
    while read -r tag a b c; do
        case "$tag" in
            M) THREAD_MAX[$a]="$b" ;;
            S) new_state+="S $a $b $c"$'\n' ;;
        esac
    done < <(
        {
            printf '%s' "$THREAD_STATE"
            printf '%s\0' /proc/[0-9]*/task/[0-9]*/stat | xargs -0 grep -H "" 2>/dev/null
        } | awk -v now="$now" -v hz="$hz" '
            $1 == "T" { before = $2; next }
            $1 == "S" { last[$2] = $3; seen[$4] = 1; next }
            {
                split($1, p, "/"); pid = p[3]; key = pid "/" p[5]
                # The thread name may contain spaces and parentheses: cut at the last ") "
                line = $0; while ((i = index(line, ") ")) > 0) line = substr(line, i + 2)
                split(line, f, " "); ticks = f[12] + f[13]
                print "S", key, ticks, pid
                # A process first seen now has no baseline: leave it out instead of reporting 0.
                # A new thread of a known process started after the baseline, so all its time counts.
                if (!(pid in seen) || now <= before) next
                d = ticks - ((key in last) ? last[key] : 0)
                if (d < 0) d = 0
                if (!(pid in max) || d > max[pid]) max[pid] = d
            }
            END {
                for (pid in max) {
                    v = max[pid] / hz / (now - before) * 100
                    # A thread cannot exceed one core; anything above is clock-tick rounding
                    printf "M %s %.1f\n", pid, (v > 100 ? 100 : v)
                }
            }'
    )
    THREAD_STATE="$new_state"
}

################################################################################
# Process Filtering Functions
################################################################################

# Check if process should be included
should_include_process() {
    local process_name="$1"

    # If include list exists, must match
    if [[ ${#INCLUDE_PROCESSES[@]} -gt 0 ]]; then
        local matched=false
        for pattern in "${INCLUDE_PROCESSES[@]}"; do
            if match_pattern "$process_name" "$pattern"; then
                matched=true
                break
            fi
        done
        [[ "$matched" == false ]] && return 1
    fi

    # Check exclude list
    for pattern in "${EXCLUDE_PROCESSES[@]}"; do
        if match_pattern "$process_name" "$pattern"; then
            return 1
        fi
    done

    return 0
}

# Pattern matching
match_pattern() {
    local text="$1"
    local pattern="$2"

    case "$MATCH_MODE" in
        "exact")
            [[ "$text" == "$pattern" ]]
            ;;
        "wildcard")
            # Bash pattern matching
            [[ "$text" == $pattern ]]
            ;;
        "regex")
            [[ "$text" =~ $pattern ]]
            ;;
        *)
            [[ "$text" == $pattern ]]
            ;;
    esac
}

################################################################################
# Main Collection Function
################################################################################

# Fixed-point output without awk/bc: fixed <variable> <integer> <decimals>
#   fixed x 1234 2  ->  x=12.34      fixed x -5 1  ->  x=-0.5
fixed() {
    local v="$2" sign=""
    if (( v < 0 )); then sign="-"; v=$((-v)); fi
    if [[ "$3" == 1 ]]; then
        printf -v "$1" '%s%d.%01d' "$sign" $((v / 10)) $((v % 10))
    else
        printf -v "$1" '%s%d.%02d' "$sign" $((v / 100)) $((v % 100))
    fi
}

# Milliseconds since boot
read_uptime_ms() {
    local up
    read -r up _ < /proc/uptime
    RETURN_VALUE=$((10#${up/./} * 10))
}

lookup_username() {
    local uid="$1"
    if [[ -z "${USERNAME_CACHE[$uid]}" ]]; then
        local entry
        entry=$(getent passwd "$uid" 2>/dev/null)
        USERNAME_CACHE[$uid]="${entry%%:*}"
        [[ -z "${USERNAME_CACHE[$uid]}" ]] && USERNAME_CACHE[$uid]="uid:$uid"
    fi
    RETURN_VALUE="${USERNAME_CACHE[$uid]}"
}

# Collect one process and append its row to OUTPUT_BUFFER.
# Everything here is a bash builtin. The only external programs are readlink and getent,
# once per new process or user.
# mapfile reads a whole file in one go; "read" in a loop would re-read /proc files many times.
collect_process_metrics() {
    local pid="$1" is_warmup="$2"
    local lines

    # Time and CPU counters are read back to back, so CPU% is not distorted by how long a sample takes
    read_uptime_ms
    local now_ms="$RETURN_VALUE"
    mapfile -t lines 2>/dev/null < "/proc/$pid/stat"
    # The name may contain spaces, parentheses or even line breaks: cut at the first "(" and the last ")"
    local IFS=$' \t\n'
    local stat_line="${lines[*]}"
    [[ -n "$stat_line" ]] || return 1
    local comm="${stat_line#*(}"
    comm="${comm%)*}"

    should_include_process "$comm" || return 1

    # state ppid pgrp session tty tpgid flags minflt cminflt majflt cmajflt utime stime cutime cstime
    # priority nice num_threads itrealvalue starttime
    local f=(${stat_line##*) })
    local state="${f[0]}" ppid="${f[1]}" session="${f[3]}" utime="${f[11]}" stime="${f[12]}"
    local priority="${f[15]}" nice="${f[16]}" num_threads="${f[17]}" starttime="${f[19]}"
    local jiffies=$((utime + stime))

    local uid=0 vmsize=0 vmrss=0 vmhwm=0 vmswap=0 rssanon=0 rssfile=0 rssshmem=0 vol_cs=0 nonvol_cs=0
    local line value
    mapfile -t lines 2>/dev/null < "/proc/$pid/status"
    # Every process with the same number of lines has them in the same order, so the
    # wanted line numbers are looked up once instead of scanning ~55 lines per process
    local count=${#lines[@]} k
    if [[ -z "${STATUS_LINES[$count]}" ]]; then
        for k in "${!lines[@]}"; do
            case "${lines[$k]}" in
                Uid:*|VmSize:*|VmRSS:*|VmHWM:*|VmSwap:*|Rss*|voluntary_*|nonvoluntary_*) STATUS_LINES[$count]+="$k " ;;
            esac
        done
    fi
    for k in ${STATUS_LINES[$count]}; do
        line="${lines[$k]}"
        case "$line" in
            Uid:*) value="${line#Uid:$'\t'}"; uid="${value%%$'\t'*}" ;;
            VmSize:*) value="${line#*:}"; vmsize=$((${value% kB})) ;;
            VmRSS:*) value="${line#*:}"; vmrss=$((${value% kB})) ;;
            VmHWM:*) value="${line#*:}"; vmhwm=$((${value% kB})) ;;
            VmSwap:*) value="${line#*:}"; vmswap=$((${value% kB})) ;;
            RssAnon:*) value="${line#*:}"; rssanon=$((${value% kB})) ;;
            RssFile:*) value="${line#*:}"; rssfile=$((${value% kB})) ;;
            RssShmem:*) value="${line#*:}"; rssshmem=$((${value% kB})) ;;
            voluntary_ctxt_switches:*) vol_cs="${line#*$'\t'}" ;;
            nonvoluntary_ctxt_switches:*) nonvol_cs="${line#*$'\t'}" ;;
        esac
    done

    local read_bytes=0 write_bytes=0 syscr=0 syscw=0
    mapfile -t lines 2>/dev/null < "/proc/$pid/io"
    for line in "${lines[@]}"; do
        case "$line" in
            syscr:*) syscr="${line#*: }" ;;
            syscw:*) syscw="${line#*: }" ;;
            read_bytes:*) read_bytes="${line#*: }" ;;
            write_bytes:*) write_bytes="${line#*: }" ;;
        esac
    done

    # Kernel threads have no command line, no executable and no open files
    local cmdline="" process_path="" fd_count=0
    if (( vmsize > 0 )); then
        local args=() arg
        if (( BASH_VERSINFO[0] * 100 + BASH_VERSINFO[1] >= 404 )); then
            mapfile -d '' -t args 2>/dev/null < "/proc/$pid/cmdline"
        else
            while IFS= read -r -d '' arg; do args+=("$arg"); done 2>/dev/null < "/proc/$pid/cmdline"
        fi
        cmdline="${args[*]}"
        # Programs that rewrite their title leave long runs of blanks at the end
        local blanks="                                                                "
        while [[ "$cmdline" == *"$blanks" ]]; do cmdline="${cmdline%"$blanks"}"; done
        while [[ "$cmdline" == *" " ]]; do cmdline="${cmdline%" "}"; done

        local cached="${PATH_CACHE[$pid]}"
        if [[ "$cached" == "$starttime:$comm|"* ]]; then
            process_path="${cached#"$starttime:$comm|"}"
        else
            process_path=$(readlink "/proc/$pid/exe" 2>/dev/null)
            PATH_CACHE[$pid]="$starttime:$comm|$process_path"
        fi

        local fds=("/proc/$pid/fd"/*)
        [[ -e "${fds[0]}" || -L "${fds[0]}" ]] && fd_count=${#fds[@]}
    fi

    lookup_username "$uid"
    local username="$RETURN_VALUE"

    local parent_name=""
    (( ppid > 0 )) && read -r parent_name 2>/dev/null < "/proc/$ppid/comm"

    # Start time: seconds since the epoch, formatted once per process
    local start_epoch=$((BOOT_TIME + starttime / CLOCK_TICKS))
    local start_time="${START_CACHE[$pid]}"
    if [[ "$start_time" == "$starttime|"* ]]; then
        start_time="${start_time#*|}"
    else
        printf -v start_time '%(%Y-%m-%d %H:%M:%S)T' "$start_epoch"
        START_CACHE[$pid]="$starttime|$start_time"
    fi

    # Rates since the previous sample. A different start time means the PID was reused.
    local rss_x100=$((vmrss * 100 / 1024))
    local cpu=0 read_kb=0 write_kb=0 read_ops=0 write_ops=0 mem_growth=0 fd_growth=0 leak=false
    local last=(${LAST_SAMPLE[$pid]})
    if [[ "${last[0]}" == "$starttime" ]] && (( now_ms > last[1] )); then
        local dt=$((now_ms - last[1])) d
        d=$((jiffies - last[2]));     (( d > 0 )) && cpu=$((d * 10000000 / (CLOCK_TICKS * NUM_PROCESSORS * dt)))
        d=$((read_bytes - last[3]));  (( d > 0 )) && read_kb=$((d * 10000 / (1024 * dt)))
        d=$((write_bytes - last[4])); (( d > 0 )) && write_kb=$((d * 10000 / (1024 * dt)))
        d=$((syscr - last[5]));       (( d > 0 )) && read_ops=$((d * 10000 / dt))
        d=$((syscw - last[6]));       (( d > 0 )) && write_ops=$((d * 10000 / dt))
        mem_growth=$(((rss_x100 - last[7]) * 60000 / dt))
        fd_growth=$(((fd_count - last[8]) * 6000000 / dt))
        # More than 5 MB or 10 descriptors per minute (whole numbers)
        (( mem_growth >= 600 || fd_growth >= 1100 )) && leak=true
    fi
    LAST_SAMPLE[$pid]="$starttime $now_ms $jiffies $read_bytes $write_bytes $syscr $syscw $rss_x100 $fd_count"
    LAST_SEEN[$pid]=$CURRENT_ITERATION

    # Thresholds. The first two samples have no reliable CPU% yet, so they are kept (same as Windows).
    (( vmrss * 100 < MINIMUM_MEMORY_X100 * 1024 )) && return 1
    (( CURRENT_ITERATION > 2 && cpu < MINIMUM_CPU_X100 )) && return 1

    # Growth is the only value that can be negative
    local o_mg=0.00 o_fg=0.00
    (( mem_growth )) && fixed o_mg "$mem_growth" 2
    (( fd_growth )) && fixed o_fg "$fd_growth" 2

    one_line "$comm"; comm="$RETURN_VALUE"
    one_line "$parent_name"; parent_name="$RETURN_VALUE"
    one_line "$process_path"; process_path="$RETURN_VALUE"
    one_line "$cmdline"; cmdline="$RETURN_VALUE"

    # All 50 fields, formatted by one printf: calling it once per value was a third of the run time.
    # Values are integers scaled by 100 or 10. PageFaultsSec is not implemented on Linux and stays 0.
    local data_kb=$((read_kb + write_kb)) up=$(((now_ms - starttime * 1000 / CLOCK_TICKS) / 36000))
    local total=$((jiffies * 100 / CLOCK_TICKS)) user=$((utime * 100 / CLOCK_TICKS)) kernel=$((stime * 100 / CLOCK_TICKS))
    rssanon=$((rssanon * 100 / 1024)) vmsize=$((vmsize * 100 / 1024)) vmhwm=$((vmhwm * 100 / 1024))
    rssfile=$((rssfile * 100 / 1024)) rssshmem=$((rssshmem * 100 / 1024)) vmswap=$((vmswap * 100 / 1024))
    local row
    printf -v row '%s\037%s\037%s\037%s\037%s\037%s\037%s\037%s\037%d.%02d\037%d.%02d\037%d.%02d\037%d.%02d\037%s\037%s\037%d.%02d\037%d.%02d\037%d.%02d\037N/A\037N/A\037%d.%02d\0370\037%s\037%s\037%s\037%d.%d\037%d.%d\0370\037%d.%d\037%d.%d\037%d.%d\037%s\037%s\037%s\037%d.%02d\037%s\037%s\037%s\037N/A\037N/A\037N/A\037%s\037%s\037%d.%02d\037%d.%02d\037%d.%02d\037%s\037%s\037%s\037%s\037%s' \
        "$SAMPLE_TIMESTAMP" "$comm" "$pid" "$ppid" "$parent_name" "$process_path" "$cmdline" "$is_warmup" \
        $((cpu / 100)) $((cpu % 100)) $((total / 100)) $((total % 100)) $((user / 100)) $((user % 100)) $((kernel / 100)) $((kernel % 100)) \
        "$nice" "$priority" \
        $((rss_x100 / 100)) $((rss_x100 % 100)) $((rssanon / 100)) $((rssanon % 100)) $((vmsize / 100)) $((vmsize % 100)) \
        $((vmhwm / 100)) $((vmhwm % 100)) "$o_mg" "$o_fg" "$leak" \
        $((read_kb / 10)) $((read_kb % 10)) $((write_kb / 10)) $((write_kb % 10)) \
        $((read_ops / 10)) $((read_ops % 10)) $((write_ops / 10)) $((write_ops % 10)) $((data_kb / 10)) $((data_kb % 10)) \
        "$num_threads" "$fd_count" "$start_time" $((up / 100)) $((up % 100)) "$state" "$session" "$username" "$nice" "$state" \
        $((rssfile / 100)) $((rssfile % 100)) $((rssshmem / 100)) $((rssshmem % 100)) $((vmswap / 100)) $((vmswap % 100)) \
        "$vol_cs" "$nonvol_cs" "$NUM_PROCESSORS" "${THREAD_MAX[$pid]}" "$CORE_PENDING"
    OUTPUT_BUFFER+="$row"$'\n'
    CORE_PENDING=""
    return 0
}

################################################################################
# Output Functions
################################################################################

readonly FIELD_NAMES="Timestamp,ProcessName,ProcessID,ParentProcessID,ParentProcessName,ProcessPath,CommandLine,IsWarmup,CPUPercent,CPUTimeTotalSec,UserTimeSec,PrivilegedTimeSec,PriorityClass,BasePriority,WorkingSetMB,PrivateMemoryMB,VirtualMemoryMB,PagedMemoryMB,NonPagedMemoryMB,PeakWorkingSetMB,PageFaultsSec,MemoryGrowthMBPerMin,HandleGrowthPerMin,PossibleMemoryLeak,IOReadKBSec,IOWriteKBSec,IOOtherKBSec,IOReadOpsSec,IOWriteOpsSec,IODataKBSec,ThreadCount,HandleCount,StartTime,UptimeHours,Responding,SessionID,Owner,CompanyName,ProductVersion,ServiceNames,Nice,State,RssFileMB,RssShmemMB,SwapUsageMB,VoluntaryCtxtSwitches,NonvoluntaryCtxtSwitches,LogicalProcessors,MaxThreadCPUPercent,CoreCPUPercents"

# Write CSV header
write_csv_header() {
    printf '%s\n' "$FIELD_NAMES" > "$1"
}

# Write TSV header
write_tsv_header() {
    printf '%s\n' "${FIELD_NAMES//,/$'\t'}" > "$1"
}

# Turn OUTPUT_BUFFER into CSV, TSV or JSON Lines, merging by process name when asked.
# One awk per sample. Plain POSIX awk: gawk, mawk and busybox all work.
format_rows() {
    printf '%s' "$OUTPUT_BUFFER" | LC_ALL=C awk -v format="$OUTPUT_FORMAT" -v group="$GROUP_BY_NAME" -v names="$FIELD_NAMES" '
        function csv(v) {
            if (v ~ /[,"]/) { gsub(/"/, "\"\"", v); return "\"" v "\"" }
            return v
        }
        function json(v,    i, c, out) {
            if (v ~ /[\001-\037\177"\\]/) {
                out = ""
                for (i = 1; i <= length(v); i++) {
                    c = substr(v, i, 1)
                    if (c == "\"" || c == "\\") out = out "\\" c
                    else if (c in control) out = out control[c]
                    else out = out c
                }
                v = out
            }
            return "\"" v "\""
        }
        function emit(    i, v, line) {
            line = ""
            for (i = 1; i <= count; i++) {
                v = value[i]
                if (format == "JSON") {
                    if (i in text || v !~ /^(-?[0-9]+(\.[0-9]+)?|true|false)$/) v = json(v)
                    v = json(name[i]) ":" v
                }
                else if (format == "TSV") gsub(/\t/, " ", v)
                else v = csv(v)
                line = line (i > 1 ? (format == "TSV" ? "\t" : ",") : "") v
            }
            print (format == "JSON" ? "{" line "}" : line)
        }
        BEGIN {
            FS = "\037"
            count = split(names, name, ",")
            for (i = 1; i <= count; i++) at[name[i]] = i
            # Always text in JSON, even when a process is called "123"
            n = split("Timestamp,ProcessName,ParentProcessName,ProcessPath,CommandLine,StartTime,Responding,Owner,State", t, ",")
            for (i = 1; i <= n; i++) text[at[t[i]]] = 1
            for (i = 1; i < 32; i++) control[sprintf("%c", i)] = sprintf("\\u%04x", i)
            control[sprintf("%c", 127)] = "\\u007f"
            n = split("CPUPercent,CPUTimeTotalSec,UserTimeSec,PrivilegedTimeSec,WorkingSetMB,PrivateMemoryMB,VirtualMemoryMB,PeakWorkingSetMB,MemoryGrowthMBPerMin,HandleGrowthPerMin,RssFileMB,RssShmemMB,SwapUsageMB", t, ",")
            for (i = 1; i <= n; i++) sum[at[t[i]]] = "%.2f"
            n = split("IOReadKBSec,IOWriteKBSec,IOReadOpsSec,IOWriteOpsSec,IODataKBSec", t, ",")
            for (i = 1; i <= n; i++) sum[at[t[i]]] = "%.1f"
            n = split("ThreadCount,HandleCount,VoluntaryCtxtSwitches,NonvoluntaryCtxtSwitches", t, ",")
            for (i = 1; i <= n; i++) sum[at[t[i]]] = "%.0f"
            pn = at["ProcessName"]; thread = at["MaxThreadCPUPercent"]; owner = at["Owner"]
            leak = at["PossibleMemoryLeak"]; start = at["StartTime"]; uptime = at["UptimeHours"]
        }
        group != "true" { for (i = 1; i <= count; i++) value[i] = $i; emit(); next }
        !($pn in size) {
            order[++groups] = $pn; size[$pn] = 1; owners[$pn] = "; " $owner "; "
            for (i = 1; i <= count; i++) merged[$pn, i] = $i
            next
        }
        {
            k = $pn; size[k]++
            for (i in sum) merged[k, i] += $i
            merged[k, uptime] += $uptime
            if ($thread != "" && (merged[k, thread] == "" || $thread + 0 > merged[k, thread] + 0)) merged[k, thread] = $thread
            if ($leak == "true") merged[k, leak] = "true"
            if ($start < merged[k, start]) merged[k, start] = $start
            if (index(owners[k], "; " $owner "; ") == 0) {
                owners[k] = owners[k] $owner "; "; merged[k, owner] = merged[k, owner] "; " $owner
            }
        }
        END {
            for (g = 1; g <= groups; g++) {
                k = order[g]
                for (i = 1; i <= count; i++) value[i] = merged[k, i]
                if (size[k] > 1) {
                    for (i in sum) value[i] = sprintf(sum[i], value[i])
                    value[uptime] = sprintf("%.2f", value[uptime] / size[k])
                    value[at["ProcessID"]] = "Multiple (" size[k] ")"
                    value[at["ParentProcessID"]] = "Various"
                    value[at["ParentProcessName"]] = "Various"
                    value[at["CommandLine"]] = "Multiple instances"
                }
                emit()
            }
        }'
}

# Write JSON metadata
write_json_metadata() {
    local filepath="$1"

    # One line: readers skip lines that start with "#", and every other line is one JSON object
    printf '# METADATA: {"CollectionStart":"%s","DurationMinutes":%d,"IntervalSeconds":%d,"Version":"%s","Platform":"Linux","Hostname":"%s","KernelVersion":"%s"}\n' \
        "$START_TIME" "$DURATION_MINUTES" "$INTERVAL_SECONDS" "$VERSION" "$(uname -n)" "$(uname -r)" > "$filepath"
}

################################################################################
# Main Execution Flow
################################################################################

# "5" -> 500, "0.25" -> 25; fails when it is not a plain number
to_x100() {
    [[ "$1" =~ ^([0-9]+)(\.([0-9]+))?$ ]] || return 1
    local decimals="${BASH_REMATCH[3]}00"
    RETURN_VALUE=$((10#${BASH_REMATCH[1]} * 100 + 10#${decimals:0:2}))
}

# Parse arguments
parse_arguments() {
    while [[ $# -gt 0 ]]; do
        case "$1" in
            -d|--duration|-i|--interval|-f|--format|-o|--output|--include|--exclude|--match-mode|--min-cpu|--min-memory)
                if [[ $# -lt 2 ]]; then
                    print_message "error" "Option $1 needs a value"
                    exit 1
                fi
                ;;
        esac
        case "$1" in
            -h|--help)
                show_help
                exit 0
                ;;
            -d|--duration)
                DURATION_MINUTES="$2"
                shift 2
                ;;
            -i|--interval)
                INTERVAL_SECONDS="$2"
                shift 2
                ;;
            -f|--format)
                OUTPUT_FORMAT="${2^^}"
                shift 2
                ;;
            -o|--output)
                OUTPUT_PATH="$2"
                shift 2
                ;;
            --include)
                INCLUDE_PROCESSES+=("$2")
                shift 2
                ;;
            --exclude)
                EXCLUDE_PROCESSES+=("$2")
                shift 2
                ;;
            --match-mode)
                MATCH_MODE="$2"
                shift 2
                ;;
            --min-cpu)
                MINIMUM_CPU="$2"
                shift 2
                ;;
            --min-memory)
                MINIMUM_MEMORY_MB="$2"
                shift 2
                ;;
            --group-by-name)
                GROUP_BY_NAME=true
                shift
                ;;
            --per-core)
                PER_CORE=true
                shift
                ;;
            --quiet)
                QUIET_MODE=true
                shift
                ;;
            --debug)
                DEBUG_MODE=true
                shift
                ;;
            *)
                print_message "error" "Unknown option: $1"
                echo "Use --help for usage information"
                exit 1
                ;;
        esac
    done

    # Validate parameters
    if [[ $DURATION_MINUTES -lt 1 ]] || [[ $DURATION_MINUTES -gt 1440 ]]; then
        print_message "error" "Duration must be between 1-1440 minutes"
        exit 1
    fi

    if [[ $INTERVAL_SECONDS -lt 1 ]] || [[ $INTERVAL_SECONDS -gt 3600 ]]; then
        print_message "error" "Interval must be between 1-3600 seconds"
        exit 1
    fi

    # Thresholds are compared as integers scaled by 100
    to_x100 "$MINIMUM_CPU" || { print_message "error" "--min-cpu must be a number, such as 5 or 0.5"; exit 1; }
    MINIMUM_CPU_X100="$RETURN_VALUE"
    to_x100 "$MINIMUM_MEMORY_MB" || { print_message "error" "--min-memory must be a number of MB, such as 50"; exit 1; }
    MINIMUM_MEMORY_X100="$RETURN_VALUE"

    case "${OUTPUT_FORMAT^^}" in
        CSV|JSON|TSV) ;;
        *)
            print_message "error" "Output format must be CSV, JSON, or TSV"
            exit 1
            ;;
    esac
}

# Main collection loop
main_collection_loop() {
    local output_filepath=$(get_output_filepath)
    TOTAL_ITERATIONS=$((DURATION_MINUTES * 60 / INTERVAL_SECONDS))
    START_TIME=$(date '+%Y-%m-%d %H:%M:%S')

    print_message "info" "Starting performance data collection (real-time write mode)..."
    print_message "info" "Output file: $output_filepath"

    # Write header
    case "${OUTPUT_FORMAT^^}" in
        CSV)
            write_csv_header "$output_filepath"
            ;;
        TSV)
            write_tsv_header "$output_filepath"
            ;;
        JSON)
            write_json_metadata "$output_filepath"
            ;;
    esac

    # Byte-wise string matching is faster; file contents are copied through unchanged
    local LC_ALL=C
    NUM_PROCESSORS=$(nproc)
    CLOCK_TICKS=$(getconf CLK_TCK 2>/dev/null || echo 100)
    BOOT_TIME=$(awk '/^btime/ {print $2}' /proc/stat)
    if [[ "$PER_CORE" == true ]]; then
        print_message "info" "Per-core collection enabled ($NUM_PROCESSORS logical processors)"
    fi

    # Main loop
    for ((i=1; i<=TOTAL_ITERATIONS; i++)); do
        CURRENT_ITERATION=$i
        local interval_start=$(date +%s.%N)
        local is_warmup=false
        [[ $i -le 2 ]] && is_warmup=true

        # One timestamp for every process of this sample
        printf -v SAMPLE_TIMESTAMP '%(%Y-%m-%d %H:%M:%S)T' -1

        if [[ "$PER_CORE" == true ]]; then
            collect_core_usage
            collect_thread_max
        fi

        # Collect all processes, then write the whole sample at once
        local collected_count=0 pid_dir pid
        OUTPUT_BUFFER=""
        for pid_dir in /proc/[0-9]*; do
            if collect_process_metrics "${pid_dir##*/}" "$is_warmup"; then
                collected_count=$((collected_count + 1))
            fi
        done
        [[ -n "$OUTPUT_BUFFER" ]] && format_rows >> "$output_filepath"

        # Forget processes that have ended, so memory does not grow on long runs
        for pid in "${!LAST_SAMPLE[@]}"; do
            if [[ "${LAST_SEEN[$pid]}" != "$i" ]]; then
                unset "LAST_SAMPLE[$pid]" "LAST_SEEN[$pid]" "PATH_CACHE[$pid]" "START_CACHE[$pid]"
            fi
        done

        # Calculate elapsed time for this interval (using awk instead of bc)
        local interval_end=$(date +%s.%N)
        local elapsed=$(awk "BEGIN {printf \"%.2f\", $interval_end - $interval_start}")
        local elapsed_int=$(printf "%.0f" "$elapsed")

        # Show progress
        if [[ "$QUIET_MODE" == false ]]; then
            local progress=$((i * 100 / TOTAL_ITERATIONS))
            local timestamp=$(date '+%H:%M:%S')
            print_message "info" "[$timestamp] Progress: $i/$TOTAL_ITERATIONS ($progress%) - Collected $collected_count processes (${elapsed_int}s)"
        fi

        # Wait for next interval with dynamic sleep adjustment (using awk for float operations)
        if [[ $i -lt $TOTAL_ITERATIONS ]]; then
            local sleep_time=$(awk "BEGIN {printf \"%.2f\", $INTERVAL_SECONDS - $elapsed}")

            if [[ $(awk "BEGIN {print ($sleep_time > 0.1)}") -eq 1 ]]; then
                sleep "$sleep_time"
            elif [[ $(awk "BEGIN {print ($elapsed > $INTERVAL_SECONDS)}") -eq 1 ]]; then
                print_message "warning" "Collection took ${elapsed_int}s (exceeds ${INTERVAL_SECONDS}s interval)"
                # No sleep, continue immediately to next iteration
            fi
        fi
    done

    print_message "success" "Collection completed! Output file: $output_filepath"
}

################################################################################
# Program Entry Point
################################################################################

main() {
    # Parse arguments
    parse_arguments "$@"

    # Check environment
    check_environment

    # Show configuration
    echo ""
    echo "========================================"
    echo "  JT Process Performance Analyzer"
    echo "  Version: $VERSION (Linux)"
    echo "========================================"
    echo ""
    echo "  Duration:         $DURATION_MINUTES minutes"
    echo "  Interval:         $INTERVAL_SECONDS seconds"
    echo "  Total iterations: $((DURATION_MINUTES * 60 / INTERVAL_SECONDS))"
    echo "  Output format:    $OUTPUT_FORMAT"
    echo "  Output path:      $OUTPUT_PATH"
    echo ""
    echo "========================================"
    echo ""

    # Start collection
    main_collection_loop

    # Show summary
    echo ""
    echo "========================================"
    echo "  Execution Summary"
    echo "========================================"
    echo ""
    echo "  Completed at:     $(date '+%Y-%m-%d %H:%M:%S')"
    echo "  Error count:      $ERROR_COUNT"
    echo ""
    echo "========================================"
}

# Execute main program
main "$@"
