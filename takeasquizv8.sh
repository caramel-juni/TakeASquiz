#!/usr/bin/env bash
#
# take-a-squizv8.sh — Multi-stage external recon & network pentest pipeline
#                       ♡ pink/purple "hack the planet" edition ♡
#
# Pipeline (stage numbers are stable, new tools live INSIDE the stages):
#   1) Discovery      subfinder · assetfinder · crt.sh · amass(opt) · shuffledns · puredns · recursive
#   2) Permutations   alterx (capped)
#   3) Resolution     dnsx · wildcard detection · DNS posture (NS/MX/SPF/DMARC/AXFR) · dangling-CNAME sweep
#   4) Ports          naabu · nmap -sV/-sC (+UDP opt) · tlsx (certs, SAN feedback) · PTR
#   5) HTTP           httpx · katana · gowitness · ffuf(opt)
#   6) Vuln scan      nuclei (web + non-HTTP network templates + subdomain takeover)
#   7) Archive        waymore · gau
#   8) Report         single-file HTML, filterable PER HOST  (+ hosts_summary.csv / findings.csv)
#
# Controls while an external tool is running:
#   s        Skip ONLY the current tool/chunk and continue the pipeline
#   S        Skip the current tool AND the rest of this stage
#   Ctrl-C   Abort the ENTIRE pipeline (resume hint is printed on exit)
#
# What changed in v8 (anti-hang + coverage rewrite of v6):
#   * Every long-running tool now runs in CHUNKS (nuclei, httpx, naabu, nmap,
#     tlsx, katana, gowitness, dnsx). A chunk that hangs costs one chunk-timeout,
#     not the whole stage, and finished chunks are checkpointed, so --resume
#     continues mid-stage instead of restarting it. Unfinished targets are
#     written to unscanned_*.txt.
#   * Fixed: `read -t 0.05` is rejected by macOS Bash 3.2, so keypresses (s/S)
#     were never read and the wait loop busy-spun. Now version-aware.
#   * Fixed: no `setsid` on macOS => the tool's children were never killed.
#     Now perl-setsid fallback + recursive process-tree kill.
#   * Fixed: stall detection was blind to tools that print periodic -stats
#     lines (nuclei/httpx/naabu/nmap). Stats lines are now ignored when judging
#     "is this still making progress".
#   * httpx -ss (headless Chrome inside httpx) removed: it is the #1 source of
#     httpx hangs and gowitness already does screenshots. PD update checks (-duc)
#     and nuclei interactsh are disabled so offline/filtered networks don't stall.
#   * Capability probing: optional flags are only passed if the installed tool
#     version advertises them, so version drift can't abort a stage.
#   * puredns output goes to -w (was scraping its stderr), gau runs per apex
#     domain (was per host with --subs), targets themselves are always resolved,
#     results are scope-filtered, `set -u` dropped (an unbound var mid-pipeline
#     must not kill a 3-hour run).
#   * New: crt.sh, DNS posture + AXFR, dangling-CNAME/takeover sweep, nmap
#     service/version, tlsx + SAN feedback, PTR, optional ffuf/amass/UDP.
#   * Report: per-HOST model with sidebar, search, severity/port/tech filters,
#     host detail pages, cross-host findings table, DNS posture view.
#
# Designed to work with the Bash shipped with macOS (Bash 3.2). Needs python3
# (stdlib only) for JSON handling and the report.
#
set -o pipefail
IFS=$'\n\t'
# Captured before the arg-parsing loop consumes "$@" -- needed to re-exec this
# script as the two tmux panes when --tui is used.
ORIGINAL_ARGS=("$@")

# ───────────────────────────── Globals / UI ─────────────────────────────────
SCRIPT_NAME="take-a-squizv8.sh"
TS="$(date +%Y%m%d_%H%M%S)"
BASE_OUT=""
RUN_DIR=""
LOG_FILE=""
ASSUME_YES=0
NON_INTERACTIVE=0
COMMAND_TIMEOUT=7200
AUTO_MODULES=0
MODULES_CSV=""
RUN_START_TS="$(date +%s)"
CHECK_TOOLS_ONLY=0

# ───────────────────────── Hang / stall handling ─────────────────────────────
# All *_TIMEOUT values below are PER CHUNK / PER INVOCATION, not per stage.
STALL_WARN=120
STALL_KILL=900
HEARTBEAT_SECS=30

SUBFINDER_TIMEOUT=1800
AMASS_TIMEOUT=900
CRTSH_TIMEOUT=120
SHUFFLEDNS_TIMEOUT=3600
PUREDNS_TIMEOUT=3600
DNSX_TIMEOUT=1800
DNSX_CHUNK=20000
DNSX_RESOLVERS="1.1.1.1,8.8.8.8,9.9.9.9,8.8.4.4"
ALTERX_LIMIT=200000
ALTERX_MAX_INPUT=1500

NAABU_TIMEOUT=1800
NAABU_CHUNK=64
NAABU_EXCLUDE_CDN=1
NMAP_TIMEOUT=1800
NMAP_CHUNK=16
NMAP_SCRIPTS=1
NMAP_UDP=0
TLSX_TIMEOUT=900
TLSX_CHUNK=300

HTTPX_TIMEOUT=1200
HTTPX_CHUNK=250
HTTPX_RATE=150
HTTPX_THREADS=50
KATANA_TIMEOUT=1800
KATANA_CHUNK=20
SCREENSHOT_TIMEOUT=900
SCREENSHOT_CHUNK=60
SCREENSHOT_THREADS=8
SKIP_SCREENSHOTS=0
FFUF_TIMEOUT=300
FFUF_MAX_URLS=40
FFUF_WORDLIST_DEFAULT="/Users/kupteraz/Documents/hax0ring/WORDLISTS/SecLists/Discovery/Web-Content/common.txt"

NUCLEI_TIMEOUT=1500
NUCLEI_CHUNK=40
NUCLEI_BUDGET=7200
NUCLEI_RATE=150
NUCLEI_MODE="standard"          # standard | auto | full
NUCLEI_SEVERITY="low,medium,high,critical"
NUCLEI_OOB=0
NUCLEI_UPDATE=0
NUCLEI_EXTRA_ARGS=""

WAYMORE_TIMEOUT=900
GAU_TIMEOUT=600
NOISE_MODE="ask"               # ask | keep | drop | sample
NOISE_THRESHOLD=40
NOISE_SAMPLE=3
ARCHIVE_MAX_HOSTS=50            # now caps APEX domains handed to waymore/gau

# ───────────────────────────── TUI mode ──────────────────────────────────────
TUI_REQUESTED=0
TUI_MODE=0
TUI_INNER_RUN_DIR=""
TUI_EDITOR_RUN_DIR=""
# ───────────────────────────── Resume ────────────────────────────────────────
RESUME_DIR=""
RESUME_LATEST=0
WORDLIST_DEFAULT="/Users/kupteraz/Documents/hax0ring/WORDLISTS/SecLists/Discovery/DNS/subdomains-top1million-5000.txt"
RESOLVERS_DEFAULT="/Users/kupteraz/Documents/hax0ring/WORDLISTS/SecLists/resolvers.txt"
PORT_SCOPE_DEFAULT="top1000"
EXTRA_PORTS_DEFAULT="8080,8000,8008,8081,8888,3000,5000,5001,8009,9000,9090,9443,10443,10000"
EXTRA_PORTS_ENABLED=1
NAABU_SCAN_TYPE=""
NAABU_RATE=""
NAABU_RETRIES=""
WILDCARD_FILTER=1
PROBE_WILDCARDS=1
PROBE_WILDCARDS_SET=0
NAABU_ADD_WILDCARD_IPS=""   # ""=ask, 1=always add, 0=never add
WAYMORE_CONFIG=""
TARGET_INPUT=""

# ───────────────────────────── Theme (pink/purple) ───────────────────────────
C_RESET="\033[0m"
C_BOLD="\033[1m"
C_DIM="\033[2m"
C_PINK="\033[38;5;213m"
C_HOT="\033[38;5;198m"
C_PURPLE="\033[38;5;141m"
C_VIOLET="\033[38;5;99m"
C_LILAC="\033[38;5;183m"
C_MINT="\033[38;5;121m"
C_ROSE="\033[38;5;204m"
C_CREAM="\033[38;5;224m"

banner() {
  local -a art=(
'  ______      __        ___   _____             _'
' /_  __/___ _/ /_____  /   | / ___/____ ___  __(_)___'
'  / / / __ `/ //_/ _ \/ /| | \__ \/ __ `/ / / / /_  /'
' / / / /_/ / ,< /  __/ ___ |___/ / /_/ / /_/ / / / /_'
'/_/  \__,_/_/|_|\___/_/  |_/____/\__, /\__,_/_/ /___/'
'                                   /_/'
  )
  local -a grad=("$C_HOT" "$C_PINK" "$C_LILAC" "$C_PURPLE" "$C_VIOLET" "$C_PURPLE")
  local i=0 line
  echo -e "${C_PINK}  ･ ｡ﾟ☆: *.☽ .* ✧ ･ﾟ*☆ ｡･ ✧ .* ☾.* :☆ﾟ･ ｡${C_RESET}"
  for line in "${art[@]}"; do
    echo -e "${grad[$i]}${C_BOLD}${line}${C_RESET}"
    i=$(( (i + 1) % ${#grad[@]} ))
  done
  echo -e "${C_LILAC}     ♡ hack the planet ♡  ${C_DIM}v7 — pink & purple edition${C_RESET}"
  echo -e "${C_DIM}   discovery ${C_PINK}→${C_DIM} permutations ${C_PINK}→${C_DIM} resolution ${C_PINK}→${C_DIM} ports/services/tls ${C_PINK}→${C_DIM} http ${C_PINK}→${C_DIM} nuclei ${C_PINK}→${C_DIM} archive ${C_PINK}→${C_DIM} report${C_RESET}"
  echo
}
log() {
  [[ -n "$LOG_FILE" ]] || return 0
  printf '%s %b\n' "$(date '+%H:%M:%S')" "$*" >> "$LOG_FILE" 2>/dev/null || true
}
info() { echo -e "${C_PURPLE}[*]${C_RESET} $*"; log "[INFO] $*"; }
ok()   { echo -e "${C_MINT}[♡]${C_RESET} $*"; log "[OK] $*"; }
warn() { echo -e "${C_PINK}[!]${C_RESET} $*"; log "[WARN] $*"; }
err()  { echo -e "${C_ROSE}[✗]${C_RESET} $*"; log "[ERR] $*"; }
section() {
  echo -e "\n${C_HOT}${C_BOLD}✧ ── $* ── ✧${C_RESET}"
  log "==== $* ===="
  if [[ "$TUI_MODE" -eq 1 && -n "$RUN_DIR" ]]; then
    printf '%s\n' "$*" > "$RUN_DIR/.status" 2>/dev/null || true
  fi
}

# ───────────────────────────── Duration helpers ──────────────────────────────
fmt_dur() {
  local s="${1:-0}"
  [[ "$s" =~ ^[0-9]+$ ]] || s=0
  if [[ "$s" -lt 60 ]]; then printf '%ds' "$s"
  elif [[ "$s" -lt 3600 ]]; then printf '%dm%02ds' $((s / 60)) $((s % 60))
  else printf '%dh%02dm' $((s / 3600)) $(((s % 3600) / 60)); fi
}

# ─────────────────────── Timing cache (for ETA estimates) ────────────────────
TIMINGS_FILE=""
timing_key() {
  echo "$1" | tr '[:upper:]' '[:lower:]' | sed -E 's/\([^)]*\)//g; s/[^a-z0-9]+/_/g; s/^_+//; s/_+$//'
}
timing_lookup() {
  local k v
  [[ -n "$TIMINGS_FILE" && -f "$TIMINGS_FILE" ]] || return 1
  k="$(timing_key "$1")"
  [[ -n "$k" ]] || return 1
  v="$(grep -E "^${k}=" "$TIMINGS_FILE" 2>/dev/null | tail -n 1 | cut -d= -f2)"
  [[ "$v" =~ ^[0-9]+$ ]] || return 1
  echo "$v"
}
timing_record() {
  local k="" v="$2" tmp
  [[ -n "$TIMINGS_FILE" ]] || return 0
  k="$(timing_key "$1")"
  [[ -n "$k" ]] || return 0
  tmp="$(mktemp)"
  grep -vE "^${k}=" "$TIMINGS_FILE" 2>/dev/null > "$tmp" || true
  echo "${k}=${v}" >> "$tmp"
  mv "$tmp" "$TIMINGS_FILE" 2>/dev/null || rm -f "$tmp"
}
record_stage_time() {
  [[ -n "$RUN_DIR" ]] || return 0
  printf '%s|%s|%s\n' "$1" "$2" "$3" >> "$RUN_DIR/.stage_times"
}

# ───────────────────────── Module selection ──────────────────────────────────
# Optional modules only run when named explicitly (-m ffuf), never via a stage
# alias or "all", because they are slow/noisy.
OPTIONAL_MODULES=" amass ffuf "
module_stage() {
  case "$1" in
    subfinder|assetfinder|crtsh|amass|shuffledns|puredns|recursive-dns) echo 1 ;;
    alterx) echo 2 ;;
    dnsx|dnsposture) echo 3 ;;
    naabu|nmap|tlsx) echo 4 ;;
    httpx|katana|gowitness|ffuf) echo 5 ;;
    nuclei) echo 6 ;;
    waymore|gau) echo 7 ;;
    report) echo 8 ;;
    *) echo "" ;;
  esac
}
alias_to_stage() {
  case "$1" in
    1|discovery) echo 1 ;; 2|permutations) echo 2 ;; 3|resolution) echo 3 ;;
    4|ports) echo 4 ;; 5|http) echo 5 ;; 6|nuclei) echo 6 ;;
    7|archive) echo 7 ;; 8|report) echo 8 ;; *) echo "" ;;
  esac
}
stage_modules() {
  case "$1" in
    discovery) printf '%s\n' subfinder assetfinder crtsh amass shuffledns puredns recursive-dns ;;
    permutations) printf '%s\n' alterx ;;
    resolution) printf '%s\n' dnsx dnsposture ;;
    ports) printf '%s\n' naabu nmap tlsx ;;
    http) printf '%s\n' httpx katana gowitness ffuf ;;
    nuclei) printf '%s\n' nuclei ;;
    archive) printf '%s\n' waymore gau ;;
    report) printf '%s\n' report ;;
  esac
}
module_enabled() {
  local name="$1" item st mst
  [[ "$AUTO_MODULES" -eq 0 ]] && return 0
  mst="$(module_stage "$name")"
  local old_ifs="$IFS"
  IFS=','
  local -a req=()
  read -r -a req <<< "$MODULES_CSV"
  IFS="$old_ifs"
  for item in "${req[@]}"; do
    item="$(echo "$item" | tr '[:upper:]' '[:lower:]' | xargs)"
    [[ -z "$item" ]] && continue
    [[ "$item" == "$name" ]] && return 0
    [[ "$OPTIONAL_MODULES" == *" $name "* ]] && continue
    [[ "$item" == "all" ]] && return 0
    st="$(alias_to_stage "$item")"
    [[ -n "$st" && "$st" == "$mst" ]] && return 0
  done
  return 1
}
stage_selected() {
  local m
  [[ "$AUTO_MODULES" -eq 0 ]] && return 0
  for m in $(stage_modules "$1"); do
    module_enabled "$m" && return 0
  done
  return 1
}

# ───────────────────────────── Prompt helpers ────────────────────────────────
# prompt_choice sets PROMPT_CHOICE_RESULT to yes|no|back. It is a plain function
# call (never $(...)) so that 'a' (yes-to-all) really mutates ASSUME_YES.
PROMPT_CHOICE_RESULT=""
prompt_choice() {
  local prompt="$1" default="${2:-y}" allow_back="${3:-0}"
  if [[ "$ASSUME_YES" -eq 1 || "$NON_INTERACTIVE" -eq 1 ]]; then
    if [[ "$default" == "y" ]]; then PROMPT_CHOICE_RESULT="yes"; else PROMPT_CHOICE_RESULT="no"; fi
    return
  fi
  local hint ans
  if [[ "$allow_back" -eq 1 ]]; then
    hint="[Y/n/a/b]"; [[ "$default" == "n" ]] && hint="[y/N/a/b]"
  else
    hint="[Y/n/a]"; [[ "$default" == "n" ]] && hint="[y/N/a]"
  fi
  read -e -r -p "$(echo -e "${C_PINK}♡?${C_RESET} ${prompt} ${C_DIM}${hint}${C_RESET} ")" ans
  ans="${ans:-$default}"
  case "$ans" in
    [Aa]) ASSUME_YES=1; info "Saying yes to everything else for this run."; PROMPT_CHOICE_RESULT="yes" ;;
    [Bb]) if [[ "$allow_back" -eq 1 ]]; then PROMPT_CHOICE_RESULT="back"; else PROMPT_CHOICE_RESULT="no"; fi ;;
    [Yy]) PROMPT_CHOICE_RESULT="yes" ;;
    *) PROMPT_CHOICE_RESULT="no" ;;
  esac
}
confirm() {
  prompt_choice "$1" "${2:-y}" 0
  [[ "$PROMPT_CHOICE_RESULT" == "yes" ]]
}
# True only when there is a human to answer. -m/-y/-n all mean "unattended".
can_ask() {
  [[ "$AUTO_MODULES" -eq 0 && "$ASSUME_YES" -eq 0 && "$NON_INTERACTIVE" -eq 0 ]]
}
module_confirm() {
  local module="$1" prompt="$2" default="${3:-y}"
  if [[ "$AUTO_MODULES" -eq 1 ]]; then
    module_enabled "$module"
    return $?
  fi
  confirm "$prompt" "$default"
}
ask() {
  local prompt="$1" default="${2:-}" ans
  if [[ "$NON_INTERACTIVE" -eq 1 || "$ASSUME_YES" -eq 1 || "$AUTO_MODULES" -eq 1 ]]; then
    echo "$default"
    return
  fi
  read -e -r -p "$(echo -e "${C_PINK}♡?${C_RESET} ${prompt}${default:+ ${C_DIM}[$default]${C_RESET}}: ")" ans
  echo "${ans:-$default}"
}

# ───────────────────────────── Tool helpers ──────────────────────────────────
init_tool_path() {
  local d pybin
  for d in "$HOME/.pdtm/go/bin" "$HOME/go/bin" "$HOME/.local/bin" "/opt/homebrew/bin" \
           "/usr/local/bin" "/usr/local/sbin" "/opt/local/bin"; do
    [[ -d "$d" ]] && PATH="$d:$PATH"
  done
  if command -v python3 >/dev/null 2>&1; then
    pybin="$(python3 -c 'import site; print(site.getuserbase()+"/bin")' 2>/dev/null || true)"
    [[ -d "$pybin" ]] && PATH="$pybin:$PATH"
  fi
  export PATH
}
tool_path() { command -v "$1" 2>/dev/null || return 1; }
have() { tool_path "$1" >/dev/null 2>&1; }
count_lines() {
  if [[ -f "$1" ]]; then wc -l < "$1" | tr -d ' '; else echo 0; fi
}
# Portable ANSI-escape stripper (BSD sed has no \x1b; match a real ESC byte).
ESC_CHAR="$(printf '\033')"
strip_ansi() { sed -E "s/${ESC_CHAR}\[[0-9;]*[a-zA-Z]//g" "$@"; }

sha256_of() {
  if have shasum; then shasum -a 256 "$1" 2>/dev/null | awk '{print $1}'
  elif have sha256sum; then sha256sum "$1" 2>/dev/null | awk '{print $1}'
  else cksum < "$1" | awk '{print $1}'; fi
}

# Run a short helper command with a hard wall-clock limit (macOS has no
# `timeout`). stdout/stderr of the command pass through to the caller.
quick_timeout() {
  local secs="$1" p w rc
  shift
  "$@" </dev/null &
  p=$!
  ( sleep "$secs"; kill -TERM "$p" 2>/dev/null; sleep 2; kill -KILL "$p" 2>/dev/null ) >/dev/null 2>&1 &
  w=$!
  wait "$p" 2>/dev/null
  rc=$?
  kill "$w" 2>/dev/null
  wait "$w" 2>/dev/null
  return $rc
}

# ── Capability probing ───────────────────────────────────────────────────────
# Optional flags are only passed when the installed version's -h advertises
# them, so a renamed/removed flag degrades a feature instead of failing a stage.
HELP_DIR="${TMPDIR:-/tmp}/squiz_help_$$"
has_flag() {
  local bin="$1" flag="$2" f
  f="$HELP_DIR/${bin}.help"
  if [[ ! -s "$f" ]]; then
    mkdir -p "$HELP_DIR"
    quick_timeout 15 "$bin" -h > "$f" 2>&1 || true
    [[ -s "$f" ]] || quick_timeout 15 "$bin" --help > "$f" 2>&1 || true
  fi
  grep -Eq -e "(^|[[:space:],])${flag}([[:space:],=]|\$)" "$f" 2>/dev/null
}
# fa BIN FLAG [VALUE...] -> prints the flag (+values), one per line, iff supported.
# Use as:  args+=( $(fa httpx -duc) )   (IFS is newline-only, so this is safe)
fa() {
  local bin="$1" flag="$2"
  shift 2
  has_flag "$bin" "$flag" || return 0
  printf '%s\n' "$flag" "$@"
}

# ───────────────────────────── Tool inventory ────────────────────────────────
TOOL_FOR_STAGE_1="subfinder assetfinder shuffledns puredns dnsx"
TOOL_FOR_STAGE_2="alterx"
TOOL_FOR_STAGE_3="dnsx dig"
TOOL_FOR_STAGE_4="naabu nmap tlsx"
TOOL_FOR_STAGE_5="httpx katana gowitness"
TOOL_FOR_STAGE_6="nuclei"
TOOL_FOR_STAGE_7="waymore gau"
TOOL_FOR_STAGE_8="python3"
stage_tools() {
  case "$1" in
    1) echo "$TOOL_FOR_STAGE_1" ;; 2) echo "$TOOL_FOR_STAGE_2" ;; 3) echo "$TOOL_FOR_STAGE_3" ;;
    4) echo "$TOOL_FOR_STAGE_4" ;; 5) echo "$TOOL_FOR_STAGE_5" ;; 6) echo "$TOOL_FOR_STAGE_6" ;;
    7) echo "$TOOL_FOR_STAGE_7" ;; 8) echo "$TOOL_FOR_STAGE_8" ;; *) echo "" ;;
  esac
}
MISSING_TOOLS=()
check_tools() {
  section "Checking installed tools"
  local -a core=(subfinder assetfinder shuffledns puredns dnsx alterx waymore gau naabu httpx katana nuclei python3)
  local -a extra=(nmap tlsx gowitness dig curl amass ffuf massdns)
  local t
  for t in "${core[@]}"; do
    if have "$t"; then
      printf "  ${C_MINT}✓${C_RESET} %-16s ${C_DIM}%s${C_RESET}\n" "$t" "$(tool_path "$t")"
    else
      printf "  ${C_ROSE}✗${C_RESET} %-16s not found\n" "$t"
      MISSING_TOOLS+=("$t")
    fi
  done
  for t in "${extra[@]}"; do
    if have "$t"; then
      printf "  ${C_MINT}✓${C_RESET} %-16s ${C_DIM}%s${C_RESET}\n" "$t" "$(tool_path "$t")"
    else
      printf "  ${C_PINK}·${C_RESET} %-16s optional/not found\n" "$t"
    fi
  done
  printf "  ${C_DIM}bash %s · PATH:${C_RESET} %s\n" "${BASH_VERSION}" "$PATH"
  echo
  if [[ "${#MISSING_TOOLS[@]}" -gt 0 ]]; then
    warn "Missing: ${MISSING_TOOLS[*]}"
    warn "Stages/sub-tools needing missing dependencies will be skipped."
    echo -e "${C_DIM}    go install github.com/projectdiscovery/{subfinder/v2/cmd/subfinder,shuffledns/cmd/shuffledns,dnsx/cmd/dnsx,naabu/v2/cmd/naabu,httpx/cmd/httpx,katana/cmd/katana,nuclei/v3/cmd/nuclei,alterx/cmd/alterx,tlsx/cmd/tlsx}@latest${C_RESET}"
    echo -e "${C_DIM}    go install github.com/tomnomnom/assetfinder@latest · github.com/d3mondev/puredns/v2@latest · github.com/lc/gau/v2/cmd/gau@latest${C_RESET}"
    echo -e "${C_DIM}    go install github.com/sensepost/gowitness@latest · github.com/ffuf/ffuf/v2@latest   pip install waymore   brew install nmap massdns${C_RESET}"
  fi
  if ! have nmap; then warn "nmap not found — no service/version detection (stage 4 will only list open ports)."; fi
  if ! have tlsx; then warn "tlsx not found — no certificate/TLS analysis or SAN-based host discovery."; fi
  if ! have dig; then warn "dig not found — DNS posture checks (SPF/DMARC/AXFR) will be skipped."; fi
}
stage_available() {
  local stage="$1" missing=0 t tools old_ifs="$IFS"
  tools="$(stage_tools "$stage")"
  IFS=' '
  for t in $tools; do have "$t" || missing=1; done
  IFS="$old_ifs"
  return "$missing"
}

# ───────────────────────────── Resume state ──────────────────────────────────
RESUMED_COMPLETED_STAGES=""
mark_stage_complete() {
  [[ -n "$RUN_DIR" ]] || return 0
  echo "$1" >> "$RUN_DIR/.completed_stages"
}
stage_was_already_complete() { [[ "$RESUMED_COMPLETED_STAGES" == *" $1 "* ]]; }

# Settings persisted to run_manifest.txt and restored by --resume.
# key:VARIABLE:type   (i=integer or empty, b=0/1 or empty, s=string)
MANIFEST_MAP="modules:MODULES_CSV:s
wordlist:WORDLIST_DEFAULT:s
resolvers:RESOLVERS_DEFAULT:s
port_scope:PORT_SCOPE_DEFAULT:s
extra_ports:EXTRA_PORTS_DEFAULT:s
extra_ports_enabled:EXTRA_PORTS_ENABLED:b
naabu_scan_type:NAABU_SCAN_TYPE:s
naabu_rate:NAABU_RATE:i
naabu_retries:NAABU_RETRIES:i
naabu_exclude_cdn:NAABU_EXCLUDE_CDN:b
wildcard_filter:WILDCARD_FILTER:b
probe_wildcards:PROBE_WILDCARDS:b
probe_wildcards_set:PROBE_WILDCARDS_SET:b
naabu_add_wildcard_ips:NAABU_ADD_WILDCARD_IPS:b
archive_max_hosts:ARCHIVE_MAX_HOSTS:i
stall_warn:STALL_WARN:i
stall_kill:STALL_KILL:i
command_timeout:COMMAND_TIMEOUT:i
nuclei_mode:NUCLEI_MODE:s
nuclei_severity:NUCLEI_SEVERITY:s
nuclei_oob:NUCLEI_OOB:b
nuclei_update:NUCLEI_UPDATE:b
nuclei_extra_args:NUCLEI_EXTRA_ARGS:s
nmap_scripts:NMAP_SCRIPTS:b
nmap_udp:NMAP_UDP:b
dnsx_resolvers:DNSX_RESOLVERS:s
noise_mode:NOISE_MODE:s
noise_threshold:NOISE_THRESHOLD:i
noise_sample:NOISE_SAMPLE:i
ffuf_wordlist:FFUF_WORDLIST_DEFAULT:s
no_screenshots:SKIP_SCREENSHOTS:b
"
write_manifest() {
  local entry mk mv mt
  {
    echo "run_timestamp=$TS"
    echo "target_input=$TARGET_INPUT"
    for entry in $MANIFEST_MAP; do
      IFS=: read -r mk mv mt <<< "$entry"
      printf '%s=%s\n' "$mk" "${!mv}"
    done
    echo "tui=$TUI_REQUESTED"
    echo "script=$SCRIPT_NAME"
  } > "$RUN_DIR/run_manifest.txt"
}
update_manifest() {
  local key="$1" val="$2" manifest tmp
  [[ -n "$RUN_DIR" ]] || return 0
  manifest="$RUN_DIR/run_manifest.txt"
  [[ -f "$manifest" ]] || return 0
  tmp="$(mktemp)"
  grep -vE "^${key}=" "$manifest" 2>/dev/null > "$tmp" || true
  echo "${key}=${val}" >> "$tmp"
  mv "$tmp" "$manifest" 2>/dev/null || rm -f "$tmp"
}
# A flag given on THIS command line must beat the stored manifest value.
CLI_SET=""
cli_set() { CLI_SET="${CLI_SET} $1 "; }
cli_was_set() { [[ "$CLI_SET" == *" $1 "* ]]; }

load_resume_manifest() {
  local dir="${1%/}" key val entry mk mv mt
  if [[ ! -d "$dir" ]]; then err "Resume directory not found: $dir"; exit 1; fi
  if [[ ! -f "$dir/run_manifest.txt" ]]; then
    err "$dir has no run_manifest.txt — can't resume it."
    exit 1
  fi
  while IFS='=' read -r key val; do
    [[ -z "$key" ]] && continue
    if [[ "$key" == "target_input" ]]; then cli_was_set target_input || TARGET_INPUT="$val"; continue; fi
    [[ "$key" == "probe_wildcards_set" ]] && cli_was_set probe_wildcards && continue
    cli_was_set "$key" && continue
    for entry in $MANIFEST_MAP; do
      IFS=: read -r mk mv mt <<< "$entry"
      [[ "$mk" == "$key" ]] || continue
      case "$val" in interactive|ask|default/prompt) val="" ;; esac
      case "$mt" in
        i) [[ "$val" =~ ^[0-9]*$ ]] || continue 2 ;;
        b) [[ "$val" =~ ^[01]?$ ]] || continue 2 ;;
      esac
      printf -v "$mv" '%s' "$val"
      break
    done
  done < "$dir/run_manifest.txt"
  [[ -n "$MODULES_CSV" ]] && AUTO_MODULES=1
  if [[ -z "$TARGET_INPUT" ]]; then
    err "$dir/run_manifest.txt has no target_input — can't resume it."
    exit 1
  fi
  RUN_DIR="$dir"
  TS="$(basename "$dir" | sed -E 's/^run_//')"
  LOG_FILE="$dir/recon.log"
  BASE_OUT="$(dirname "$dir")"
}

# ───────────────────────── List hygiene / scope ──────────────────────────────
maybe_edit_file_interactively() {
  local file="$1" label="${2:-list}" editor
  [[ "$TUI_MODE" -eq 1 ]] && return 0
  [[ "$ASSUME_YES" -eq 1 || "$NON_INTERACTIVE" -eq 1 || "$AUTO_MODULES" -eq 1 ]] && return 0
  confirm "Edit the $label ($(count_lines "$file") lines) before continuing?" "n" || return 0
  editor="${VISUAL:-${EDITOR:-nano}}"
  have "$editor" || editor="vi"
  if ! have "$editor"; then
    warn "No editor found — skipping edit. Edit $file by hand, then re-run."
    return 0
  fi
  "$editor" "$file"
  sort -u "$file" -o "$file" 2>/dev/null || true
  info "$label now has $(count_lines "$file") line(s)."
}

is_valid_ip_or_cidr() {
  local v="$1"
  if [[ "$v" =~ ^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(/[0-9]{1,2})?$ ]]; then return 0; fi
  if [[ "$v" == *:* && "$v" =~ ^[0-9a-fA-F:]+(/[0-9]{1,3})?$ ]]; then return 0; fi
  return 1
}
# Keep only valid IP/CIDR rows in FILE; anything else goes to REJECT file.
filter_valid_ip_file() {
  local file="$1" rejected="$2" clean line
  : > "$rejected"
  [[ -s "$file" ]] || { rm -f "$rejected"; return 0; }
  clean="$(mktemp)"
  : > "$clean"
  while IFS= read -r line; do
    line="$(echo "$line" | strip_ansi | xargs)"
    [[ -z "$line" ]] && continue
    if is_valid_ip_or_cidr "$line"; then echo "$line" >> "$clean"; else echo "$line" >> "$rejected"; fi
  done < "$file"
  sort -u "$clean" -o "$clean" 2>/dev/null || true
  mv "$clean" "$file"
  if [[ -s "$rejected" ]]; then
    warn "Dropped $(count_lines "$rejected") malformed target(s) (see $rejected):"
    sed 's/^/      /' "$rejected" | head -n 5
  else
    rm -f "$rejected"
  fi
}
# Strip ANSI and drop anything that isn't a plausible hostname / IP / CIDR so
# tool stderr noise can never poison the master host list.
sanitize_host_list() {
  local file="$1" clean rejected line
  [[ -s "$file" ]] || return 0
  clean="$(mktemp)"
  rejected="${file%.txt}.rejected.txt"
  : > "$rejected"
  strip_ansi "$file" | while IFS= read -r line; do
    line="$(echo "$line" | xargs)"
    [[ -z "$line" ]] && continue
    line="$(echo "$line" | tr '[:upper:]' '[:lower:]')"
    line="${line%.}"
    if [[ "$line" =~ ^[a-z0-9_]([a-z0-9._*-]*[a-z0-9_])?$ ]] || is_valid_ip_or_cidr "$line"; then
      echo "$line"
    else
      echo "$line" >> "$rejected"
    fi
  done | sort -u > "$clean"
  mv "$clean" "$file"
  if [[ -s "$rejected" ]]; then
    warn "Dropped $(count_lines "$rejected") non-hostname line(s) from $(basename "$file") (see $rejected):"
    sed 's/^/      /' "$rejected" | head -n 5
  else
    rm -f "$rejected"
  fi
}
apply_exclusions() {
  local file="$1" tmp ex
  [[ "${#EXCLUDED[@]}" -eq 0 || ! -s "$file" ]] && return
  tmp="$(mktemp)"
  cp "$file" "$tmp"
  for ex in "${EXCLUDED[@]}"; do
    grep -vE "(^|\.)$(printf '%s' "$ex" | sed 's/\./\\./g')\$" "$tmp" > "${tmp}.new" || true
    mv "${tmp}.new" "$tmp"
  done
  mv "$tmp" "$file"
}
# Keep only names equal to / under one of the in-scope DOMAINS. Third-party
# sources (crt.sh, archives, TLS SANs) routinely return unrelated names.
filter_in_scope() {
  local file="$1" dfile tmp
  [[ "${#DOMAINS[@]}" -gt 0 && -s "$file" ]] || return 0
  dfile="$(mktemp)"; tmp="$(mktemp)"
  printf '%s\n' "${DOMAINS[@]}" | tr '[:upper:]' '[:lower:]' > "$dfile"
  tr '[:upper:]' '[:lower:]' < "$file" | awk '
    NR==FNR { d[$1]=1; next }
    { h=$1; sub(/\.$/,"",h); keep=0
      if (h in d) keep=1
      else { n=split(h,p,"."); s=""
        for (i=n;i>=1;i--) { s=(s==""?p[i]:p[i] "." s); if (s in d) { keep=1; break } } }
      if (keep) print h }' "$dfile" - | sort -u > "$tmp"
  local before after
  before="$(count_lines "$file")"; after="$(count_lines "$tmp")"
  mv "$tmp" "$file"; rm -f "$dfile"
  [[ "$after" -lt "$before" ]] && info "Scope filter dropped $((before - after)) out-of-scope name(s)."
  return 0
}

# A small heuristic list of two-label public suffixes (co.uk, com.au, ...).
_TWO_LABEL_TLDS=" co.uk org.uk gov.uk ac.uk me.uk net.uk ltd.uk plc.uk sch.uk nhs.uk police.uk \
co.nz net.nz org.nz govt.nz ac.nz co.za org.za gov.za net.za co.jp ne.jp or.jp ac.jp go.jp \
co.kr or.kr ne.kr co.in net.in org.in gov.in ac.in co.id or.id go.id ac.id co.th or.th in.th ac.th go.th \
com.au net.au org.au edu.au gov.au asn.au id.au com.br net.br org.br gov.br com.mx gob.mx org.mx \
com.sg net.sg org.sg edu.sg gov.sg com.hk org.hk gov.hk edu.hk net.hk com.tw org.tw gov.tw edu.tw net.tw \
com.cn net.cn org.cn gov.cn edu.cn co.il org.il net.il gov.il ac.il com.tr org.tr gov.tr edu.tr net.tr \
com.ar gob.ar org.ar net.ar com.ua co.ve co.ke co.tz com.ng com.pk com.eg "
base_domain_of() {
  local host; host="$(printf '%s' "$1" | tr '[:upper:]' '[:lower:]')"
  local -a labels
  IFS='.' read -r -a labels <<< "$host"
  local n=${#labels[@]}
  if (( n <= 2 )); then printf '%s\n' "$host"; return; fi
  local last2="${labels[$((n-2))]}.${labels[$((n-1))]}"
  if [[ " $_TWO_LABEL_TLDS " == *" $last2 "* ]]; then
    if (( n <= 3 )); then printf '%s\n' "$host"; return; fi
    printf '%s\n' "${labels[$((n-3))]}.${labels[$((n-2))]}.${labels[$((n-1))]}"
  else
    printf '%s\n' "$last2"
  fi
}

# ───────────────────────────── TUI ───────────────────────────────────────────
# Layout (tmux, on its OWN server so your normal tmux config/bindings are untouched):
#   left   = the pipeline log (prompts, s/S skip keys)
#   right  = candidate browser/editor (fzf) with a live drill-down preview
#   bottom = status bar
# Keys (no tmux prefix needed):
#   F1 / F2        focus log / candidates (leaves fullscreen)
#   F3             toggle FULLSCREEN for the focused pane (Ctrl-b z does the same)
#   Alt-1 / Alt-2  fullscreen log / candidates directly
#   mouse          click a pane to focus it, wheel scrolls the log (hold Shift to select text)
set_active_candidates() {
  [[ "$TUI_MODE" -eq 1 && -n "$RUN_DIR" ]] || return 0
  printf '%s\n' "$1" > "$RUN_DIR/.active_candidates" 2>/dev/null || true
  if [[ -n "${2:-}" ]]; then
    printf '%s\n' "$2" > "$RUN_DIR/.candidate_pool" 2>/dev/null || true
  else
    : > "$RUN_DIR/.candidate_pool" 2>/dev/null || true
  fi
}

tmx() { tmux -L squiz "$@"; }

tui_launch_and_attach() {
  if ! have tmux; then
    err "--tui requires tmux (brew install tmux / apt install tmux)."
    exit 1
  fi
  if ! have fzf; then
    warn "fzf not found — the candidates pane will be read-only. Install: brew install fzf / apt install fzf"
  fi
  local self_path
  self_path="$(cd "$(dirname "$0")" && pwd)/$(basename "$0")"

  # Forward the original flags except the ones re-supplied below. The inner
  # pane reloads every setting from run_manifest.txt, so resume works too.
  local -a forwarded=()
  local skip_next=0 a
  for a in "${ORIGINAL_ARGS[@]}"; do
    [[ -z "$a" ]] && continue
    if [[ "$skip_next" -eq 1 ]]; then skip_next=0; continue; fi
    case "$a" in
      --tui|--resume-latest) continue ;;
      -t|-o|--resume) skip_next=1; continue ;;
      *) forwarded+=("$a") ;;
    esac
  done

  local session="squiz_${TS}"
  tmx kill-session -t "$session" 2>/dev/null || true
  local inner_script="$RUN_DIR/.tui_inner_cmd.sh" editor_script="$RUN_DIR/.tui_editor_cmd.sh"
  {
    echo '#!/usr/bin/env bash'
    printf '%q ' bash "$self_path" "${forwarded[@]}" --tui-inner "$RUN_DIR"
    echo
  } > "$inner_script"
  {
    echo '#!/usr/bin/env bash'
    printf '%q ' bash "$self_path" --tui-editor "$RUN_DIR"
    echo
  } > "$editor_script"
  chmod +x "$inner_script" "$editor_script"
  echo "♡ idle" > "$RUN_DIR/.status"

  local term_cols term_lines right_cols
  term_cols="$(tput cols 2>/dev/null || echo 200)"
  term_lines="$(tput lines 2>/dev/null || echo 50)"
  [[ "$term_cols" =~ ^[0-9]+$ ]] || term_cols=200
  [[ "$term_lines" =~ ^[0-9]+$ ]] || term_lines=50
  right_cols=$(( term_cols * 40 / 100 ))
  [[ "$right_cols" -lt 30 ]] && right_cols=30

  tmx new-session -d -s "$session" -n main -x "$term_cols" -y "$term_lines" "$inner_script"
  # absolute column count (-l): percentage sizing can fail on a detached session
  tmx split-window -h -t "${session}:main" -l "$right_cols" "$editor_script"
  tmx select-pane -t "${session}:main.0"
  tmx set-option -t "$session" status on
  tmx set-option -t "$session" status-interval 1
  tmx set-option -t "$session" mouse on
  tmx set-option -t "$session" history-limit 50000
  tmx set-option -t "$session" status-style "bg=colour53,fg=colour218"
  tmx set-option -t "$session" status-left-length 240
  tmx set-option -t "$session" status-right-length 90
  tmx set-option -t "$session" pane-border-style "fg=colour97"
  tmx set-option -t "$session" pane-active-border-style "fg=colour213"
  tmx set-option -t "$session" pane-border-status top
  tmx set-option -t "$session" pane-border-format " #{?pane_active,#[fg=colour213#,bold],#[fg=colour97]}#{?#{==:#{pane_index},0},♡ pipeline log,♡ candidates}#{?window_zoomed_flag, [FULLSCREEN — F3 to restore],} "
  tmx set-option -t "$session" status-left "#[fg=colour218,bold] ♡ squiz #[fg=colour225]#(cat '$RUN_DIR/.status' 2>/dev/null || echo idle)"
  tmx set-option -t "$session" status-right "#[fg=colour183]F1 log · F2 cands · F3 fullscreen · s/S skip · C-b d detach"
  # root-table bindings; harmless here because this tmux server is dedicated to squiz (-L squiz)
  tmx bind-key -n F1 select-pane -t :.0
  tmx bind-key -n F2 select-pane -t :.1
  tmx bind-key -n F3 resize-pane -Z
  tmx bind-key -n M-1 select-pane -t :.0 \\\; resize-pane -Z
  tmx bind-key -n M-2 select-pane -t :.1 \\\; resize-pane -Z

  info "Launching TUI — F1/F2 focus log/candidates, F3 fullscreen the focused pane, mouse enabled."
  info "Candidates: TAB mark · Alt-a mark all shown · Ctrl-d delete marked · Ctrl-a add from pool · Ctrl-u undo · Ctrl-/ preview"
  info "Detach with Ctrl-B then d; reattach later with: tmux -L squiz attach -t $session"
  tmx -u attach-session -t "$session"
}

FZF_THEME="fg:218,hl:212,fg+:225,bg+:53,hl+:213,info:141,prompt:213,pointer:198,marker:121,header:183,border:141,spinner:213"
run_candidate_editor() {
  local run_dir="$1"
  local pointer="$run_dir/.active_candidates" pool_pointer="$run_dir/.candidate_pool"
  local helper="$run_dir/.squiz_helper.py"

  if ! have fzf; then
    echo "fzf not found -- candidates pane is read-only. Install: https://github.com/junegunn/fzf"
    local last_target=""
    while true; do
      local target=""
      [[ -f "$pointer" ]] && target="$(cat "$pointer" 2>/dev/null)"
      if [[ -n "$target" && -s "$target" ]]; then
        clear
        echo "=== ♡ $(basename "$target") ($(count_lines "$target") lines, read-only) ==="
        nl -ba "$target" 2>/dev/null | tail -n 200
      elif [[ "$target" != "$last_target" ]]; then
        clear
        echo "Waiting for candidates..."
      fi
      last_target="$target"
      sleep 2
    done
    return
  fi

  while true; do
    local target="" pool=""
    [[ -f "$pointer" ]] && target="$(cat "$pointer" 2>/dev/null)"
    [[ -f "$pool_pointer" ]] && pool="$(cat "$pool_pointer" 2>/dev/null)"
    if [[ -z "$target" || ! -f "$target" ]]; then
      clear; echo "♡ waiting for candidates..."; sleep 1; continue
    fi
    local header="[♡ $(basename "$target") · $(count_lines "$target")] TAB mark · Alt-a all shown · C-d delete · C-u undo · C-/ preview · C-r reload"
    [[ -n "$pool" && -s "$pool" ]] && header="$header · C-a add from pool ($(count_lines "$pool"))"
    local out key chosen
    # Do NOT redirect fzf's stderr: with stdin from a file it draws its UI there.
    # Type a filter, press Alt-a (mark everything shown), then C-d: bulk-delete a whole pattern.
    out="$(
      fzf --multi --height=100% --reverse --border --info=inline \
        --expect=ctrl-a,ctrl-d,ctrl-u \
        --color="$FZF_THEME" --header="$header" --prompt="♡ candidates> " \
        --bind "ctrl-r:reload(cat '$target' 2>/dev/null)" \
        --bind 'alt-a:select-all,alt-x:deselect-all,ctrl-/:toggle-preview' \
        --bind 'alt-/:change-preview-window(right,65%,border,wrap|down,45%,border,wrap)' \
        --preview "python3 '$helper' preview '$run_dir' {} 2>/dev/null" \
        --preview-window 'down,45%,border,wrap' < "$target"
    )"
    key="$(printf '%s\n' "$out" | head -n 1)"
    chosen="$(printf '%s\n' "$out" | tail -n +2)"
    case "$key" in
      ctrl-d)
        if [[ -n "$chosen" ]]; then
          cp "$target" "$target.undo" 2>/dev/null
          printf '%s\n' "$chosen" >> "${target%.txt}.removed.txt"
          local tmp; tmp="$(mktemp)"
          grep -vFxf <(printf '%s\n' "$chosen") "$target" > "$tmp" 2>/dev/null
          mv "$tmp" "$target"
        fi ;;
      ctrl-u)
        [[ -f "$target.undo" ]] && mv "$target.undo" "$target" ;;
      ctrl-a)
        if [[ -n "$pool" && -f "$pool" ]]; then
          local addable add
          addable="$(mktemp)"
          if [[ -s "$target" ]]; then
            grep -vxFf "$target" "$pool" 2>/dev/null | sort -u > "$addable" || true
          else
            sort -u "$pool" > "$addable" 2>/dev/null || true
          fi
          if [[ -s "$addable" ]]; then
            add="$(
              fzf --multi --height=100% --reverse --border --color="$FZF_THEME" --info=inline \
                --header="[♡ add from pool → $(basename "$target") · $(count_lines "$addable") available] TAB mark · Alt-a all shown · ENTER add · ESC cancel" \
                --prompt="♡ add> " --bind 'alt-a:select-all,alt-x:deselect-all' \
                --preview "python3 '$helper' preview '$run_dir' {} 2>/dev/null" --preview-window 'down,40%,border,wrap' < "$addable" || true
            )"
            if [[ -n "$add" ]]; then
              cp "$target" "$target.undo" 2>/dev/null
              # pool rows may be "host,ip"; take the last comma field for a bare-IP target list
              case "$(basename "$pool")" in
                naabu_ip_pool.txt) printf '%s\n' "$add" | awk -F, '{print (NF>1 ? $NF : $0)}' >> "$target" ;;
                *) printf '%s\n' "$add" >> "$target" ;;
              esac
              sort -u "$target" -o "$target" 2>/dev/null || true
            fi
          fi
          rm -f "$addable"
        fi ;;
    esac
    sleep 0.2
  done
}

# ───────────────────────────── Command runner ────────────────────────────────
#
# While a tool runs:  s = skip this tool/chunk (rc 130) · S = skip it AND the
# rest of the stage (rc 131) · Ctrl-C = abort the whole pipeline.
# Automatic:          per-call timeout (rc 124) · stall (rc 125)
#
# Per-call knobs are passed through globals (Bash 3.2 friendly), reset after
# every call by spin_reset:
#   SPIN_WATCH        file whose growth is the tool's real progress
#   SPIN_WATCH_LABEL  what those lines are ("findings", "urls", ...)
#   SPIN_PROGRESS     caller-side position, e.g. "chunk 3/12"
#   SPIN_TIMEOUT      override COMMAND_TIMEOUT for this call
#   SPIN_STALL_KILL   override STALL_KILL for this call
SPIN_CHARS='⠋⠙⠹⠸⠼⠴⠦⠧⠇⠏'
case "${LC_ALL:-${LC_CTYPE:-${LANG:-}}}" in *[Uu][Tt][Ff]*8*) ;; *) SPIN_CHARS='|/-\' ;; esac
# Bash 3.2 (stock macOS) rejects fractional `read -t` values — that made v6 busy-
# loop and never see a keypress. Use whole seconds there.
if [[ "${BASH_VERSINFO[0]:-3}" -ge 4 ]]; then READ_T="0.2"; else READ_T="1"; fi
SPIN_WATCH=""
SPIN_WATCH_LABEL=""
SPIN_PROGRESS=""
SPIN_TIMEOUT=""
SPIN_STALL_KILL=""
SKIP_STAGE=0
stage_skipping() { [[ "$SKIP_STAGE" -eq 1 ]]; }
stage_skip_reset() { SKIP_STAGE=0; }
spin_reset() { SPIN_WATCH=""; SPIN_WATCH_LABEL=""; SPIN_PROGRESS=""; SPIN_TIMEOUT=""; SPIN_STALL_KILL=""; }
tui_status() {
  [[ "$TUI_MODE" -eq 1 && -n "$RUN_DIR" ]] || return 0
  printf '%s\n' "$1" > "$RUN_DIR/.status" 2>/dev/null || true
}

# Give each tool its own session so the whole process group can be killed.
# macOS has no setsid(1): fall back to perl's POSIX::setsid, then to nothing.
LAUNCHER=""
init_launcher() {
  if command -v setsid >/dev/null 2>&1; then LAUNCHER="setsid"
  elif command -v perl >/dev/null 2>&1 && perl -MPOSIX -e1 2>/dev/null; then LAUNCHER="perl"
  else LAUNCHER=""; fi
}
CHILD_PID=""
launch_bg() {
  local out_log="$1"
  shift
  local -a pre=()
  case "$LAUNCHER" in
    setsid) pre=(setsid) ;;
    perl) pre=(perl -MPOSIX -e 'POSIX::setsid(); exec @ARGV or die "exec failed: $!\n"' --) ;;
  esac
  # TUI mode: process substitution keeps "$!" bound to the real command (a literal
  # `| tee` would make $! the tee) while still streaming output live to the pane.
  if [[ "$TUI_MODE" -eq 1 ]]; then
    "${pre[@]+"${pre[@]}"}" "$@" </dev/null > >(tee "$out_log") 2>&1 &
  else
    "${pre[@]+"${pre[@]}"}" "$@" </dev/null >"$out_log" 2>&1 &
  fi
  CHILD_PID=$!
}
descendants() {
  local p="$1" c
  for c in $(pgrep -P "$p" 2>/dev/null); do descendants "$c"; echo "$c"; done
}
spin_kill() {
  local pid="$1" g=0 p kids
  kids="$(descendants "$pid")"
  [[ -n "$LAUNCHER" ]] && kill -TERM -- "-$pid" 2>/dev/null
  kill -TERM "$pid" 2>/dev/null
  for p in $kids; do kill -TERM "$p" 2>/dev/null; done
  while kill -0 "$pid" 2>/dev/null && [[ "$g" -lt 20 ]]; do sleep 0.1; g=$((g + 1)); done
  if kill -0 "$pid" 2>/dev/null; then
    [[ -n "$LAUNCHER" ]] && kill -KILL -- "-$pid" 2>/dev/null
    kill -KILL "$pid" 2>/dev/null
  fi
  for p in $kids; do kill -0 "$p" 2>/dev/null && kill -KILL "$p" 2>/dev/null; done
  wait "$pid" 2>/dev/null
  return 0
}

# Progress signature used for stall detection. Tools that print a periodic
# -stats line (nuclei/httpx/naabu/nmap) used to look "alive" forever because the
# log kept growing. Stats lines are reduced to their counters (clock/RPS
# removed), so only a changing counter, new real output, or a growing -o file
# counts as progress.
STATS_RE='(Requests|RPS|Templates|Hosts|Duration|Errors|Stats|stats|elapsed|ETA|Matched)[:= ]'
progress_sig() {
  local log="$1" watch="$2" a b c=0
  a="$(grep -Eav "$STATS_RE" "$log" 2>/dev/null | wc -c | tr -d ' ')"
  b="$(grep -Ea "$STATS_RE" "$log" 2>/dev/null | tail -n 1 | strip_ansi |
       sed -E 's/[0-9]+:[0-9]{2}(:[0-9]{2})?//g; s/(RPS|Duration|Elapsed|ETA|elapsed|remaining)[: =]*[^|,;]*//g' |
       cksum | cut -d' ' -f1)"
  [[ -n "$watch" && -f "$watch" ]] && c="$(wc -c < "$watch" 2>/dev/null | tr -d ' ')"
  echo "$a:$b:$c"
}

run_spinner() {
  local label="$1"; shift
  local out_log="$1"; shift
  local start now dur pid rc i=0 key=""
  local cancel_requested=0 skip_stage_requested=0 timeout_requested=0 stalled=0
  local old_stty="" stty_ok=0
  local eff_timeout="${SPIN_TIMEOUT:-$COMMAND_TIMEOUT}"
  local eff_stall="${SPIN_STALL_KILL:-$STALL_KILL}"
  local watch="$SPIN_WATCH" watch_label="${SPIN_WATCH_LABEL:-lines}" progress="$SPIN_PROGRESS" eta=""
  [[ "$eff_timeout" =~ ^[0-9]+$ ]] || eff_timeout=0
  [[ "$eff_stall" =~ ^[0-9]+$ ]] || eff_stall=0
  eta="$(timing_lookup "$label" 2>/dev/null || true)"

  mkdir -p "$(dirname "$out_log")"
  : > "$out_log"
  start="$(date +%s)"

  local head_line="${C_HOT}▸${C_RESET} ${C_BOLD}${label}${C_RESET}"
  [[ -n "$progress" ]] && head_line="$head_line ${C_LILAC}[${progress}]${C_RESET}"
  [[ -n "$eta" ]] && head_line="$head_line ${C_DIM}(last time: $(fmt_dur "$eta"))${C_RESET}"
  echo -e "$head_line"
  echo -e "${C_DIM}    log: $out_log  ·  s = skip this  ·  S = skip rest of stage  ·  Ctrl-C = quit${C_RESET}"
  log "[RUN] $label ${progress:+($progress)} timeout=${eff_timeout}s stall_kill=${eff_stall}s"

  launch_bg "$out_log" "$@"
  pid="$CHILD_PID"

  # Ctrl-C = exit the entire script. Restore the tty first: the loop below puts
  # it in -icanon -echo, and bailing out without restoring leaves a mute shell.
  trap '
    if [[ -n "$old_stty" ]]; then stty "$old_stty" 2>/dev/null || true; fi
    printf "\r\033[K"
    err "Ctrl-C received — aborting entire pipeline"
    spin_kill "$pid"
    trap - INT
    print_resume_hint
    exit 131
  ' INT

  if [[ -t 0 ]]; then
    old_stty="$(stty -g 2>/dev/null || true)"
    if [[ -n "$old_stty" ]]; then
      stty -icanon -echo 2>/dev/null || true
      stty_ok=1
    fi
  fi

  local last_change="$start" last_sample="$start" last_beat="$start" last_sig=""
  local count=0 warned_stall=0 sig=""
  local eta_txt="" count_txt="" lastline=""

  while kill -0 "$pid" 2>/dev/null; do
    now="$(date +%s)"
    dur=$((now - start))

    if [[ "$eff_timeout" -gt 0 && "$dur" -ge "$eff_timeout" ]]; then
      timeout_requested=1
      break
    fi

    if [[ $((now - last_sample)) -ge 2 ]]; then
      last_sample="$now"
      sig="$(progress_sig "$out_log" "$watch")"
      count=0
      [[ -n "$watch" && -f "$watch" ]] && count="$(count_lines "$watch")"
      if [[ "$sig" != "$last_sig" ]]; then
        last_sig="$sig"
        last_change="$now"
        warned_stall=0
      fi
      count_txt=""
      [[ -n "$watch" && "$count" -gt 0 ]] && count_txt=" · ${count} ${watch_label}"
      eta_txt=""
      if [[ -n "$eta" && "$eta" -gt 0 ]]; then
        if [[ "$dur" -lt "$eta" ]]; then eta_txt=" · ~$(fmt_dur $((eta - dur))) left"
        else eta_txt=" · over last time by $(fmt_dur $((dur - eta)))"; fi
      fi

      if [[ "$STALL_WARN" -gt 0 && $((now - last_change)) -ge "$STALL_WARN" && "$warned_stall" -eq 0 ]]; then
        warned_stall=1
        [[ "$TUI_MODE" -eq 0 ]] && printf "\r\033[K"
        warn "$label: no progress for $(fmt_dur $((now - last_change))) — press s to skip it, S to skip the stage.${eff_stall:+ (auto-kill at $(fmt_dur "$eff_stall") idle)}"
      fi
      if [[ "$eff_stall" -gt 0 && $((now - last_change)) -ge "$eff_stall" ]]; then
        stalled=1
        break
      fi

      if [[ "$HEARTBEAT_SECS" -gt 0 && $((now - last_beat)) -ge "$HEARTBEAT_SECS" ]]; then
        last_beat="$now"
        lastline="$(tail -n 1 "$out_log" 2>/dev/null | strip_ansi | tr -d '\r' | cut -c1-110)"
        [[ "$TUI_MODE" -eq 0 ]] && printf "\r\033[K"
        echo -e "    ${C_LILAC}↳${C_RESET} ${C_DIM}$(fmt_dur "$dur") elapsed${eta_txt}${count_txt}${lastline:+ · $lastline}${C_RESET}"
        log "[PROGRESS] $label ${dur}s${count_txt} ${lastline}"
      fi
    fi

    key=""
    if [[ "$stty_ok" -eq 1 ]]; then
      IFS= read -r -n 1 -t "$READ_T" key 2>/dev/null || true
    else
      sleep 0.5
    fi
    case "$key" in
      s) cancel_requested=1 ;;
      S) cancel_requested=1; skip_stage_requested=1 ;;
    esac
    [[ "$cancel_requested" -eq 1 ]] && break

    i=$(( (i + 1) % ${#SPIN_CHARS} ))
    if [[ "$TUI_MODE" -eq 1 ]]; then
      tui_status "$(printf '%s %s%s  %s%s%s  (s/S skip, ^C quit)' \
        "${SPIN_CHARS:$i:1}" "$label" "${progress:+ [$progress]}" \
        "$(fmt_dur "$dur")" "$(echo "$eta_txt" | strip_ansi)" "$(echo "$count_txt" | strip_ansi)")"
    elif [[ -t 1 ]]; then
      printf "\r\033[K${C_PINK}%s${C_RESET} %-44s ${C_LILAC}%6s${C_RESET}${C_DIM}%s%s${C_RESET}" \
        "${SPIN_CHARS:$i:1}" "${label}${progress:+ [$progress]}" "$(fmt_dur "$dur")" "$eta_txt" "$count_txt"
    fi
  done

  [[ "$stty_ok" -eq 1 ]] && stty "$old_stty" 2>/dev/null
  now="$(date +%s)"
  dur=$((now - start))
  [[ "$TUI_MODE" -eq 0 ]] && printf "\r\033[K"

  if [[ "$cancel_requested" -eq 1 || "$timeout_requested" -eq 1 || "$stalled" -eq 1 ]]; then
    spin_kill "$pid"
    trap - INT
    if [[ "$timeout_requested" -eq 1 ]]; then
      warn "$label hit its time limit ($(fmt_dur "$eff_timeout")) — terminated, continuing."
      log "[TIMEOUT] '$label' exceeded ${eff_timeout}s"
      tui_status "✗ timed out: $label ($(fmt_dur "$dur"))"
      spin_reset; return 124
    fi
    if [[ "$stalled" -eq 1 ]]; then
      warn "$label made no progress for $(fmt_dur "$eff_stall") — treated as hung, terminated, continuing."
      log "[STALL] '$label' idle ${eff_stall}s after ${dur}s"
      tui_status "✗ stalled: $label ($(fmt_dur "$dur"))"
      spin_reset; return 125
    fi
    if [[ "$skip_stage_requested" -eq 1 ]]; then
      SKIP_STAGE=1
      warn "$label cancelled — skipping the rest of this stage."
      log "[SKIP-STAGE] user skipped stage during '$label' after ${dur}s"
      tui_status "⏭ stage skipped during $label"
      spin_reset; return 131
    fi
    warn "$label cancelled — continuing to the next step."
    log "[CANCEL] user cancelled '$label' after ${dur}s"
    tui_status "⏭ skipped: $label ($(fmt_dur "$dur"))"
    spin_reset; return 130
  fi

  wait "$pid"
  rc=$?
  trap - INT
  count=0
  [[ -n "$watch" && -f "$watch" ]] && count="$(count_lines "$watch")"
  count_txt=""
  [[ "$count" -gt 0 ]] && count_txt=" · ${count} ${watch_label}"
  if [[ "$rc" -eq 0 ]]; then
    ok "$label ${C_DIM}($(fmt_dur "$dur")${count_txt})${C_RESET}"
    timing_record "$label" "$dur"
    tui_status "♡ done: $label ($(fmt_dur "$dur"))"
  else
    err "$label failed after $(fmt_dur "$dur") (rc=$rc) — see $out_log"
    if [[ -s "$out_log" ]]; then
      echo -e "${C_DIM}    last output:${C_RESET}"
      tail -n 5 "$out_log" | strip_ansi | sed 's/^/      /'
    fi
    tui_status "✗ $label failed (rc=$rc)"
  fi
  spin_reset
  return "$rc"
}

# Sub-tool gate: false (caller skips the tool) when the stage is being skipped,
# the binary isn't installed, or the user/module selection says no.
tool_ready() {
  local module="$1" bin="$2" prompt="$3" def="${4:-y}"
  if stage_skipping; then return 1; fi
  if [[ -n "$bin" ]] && ! have "$bin"; then
    warn "$bin not installed — skipping $module."
    return 1
  fi
  module_confirm "$module" "$prompt" "$def"
}

# ───────────────────────────── Chunked executor ──────────────────────────────
# run_chunked LABEL INPUT OUTPUT CHUNK_SIZE CHUNK_TIMEOUT WATCH_LABEL BUDGET -- CMD...
#
# Splits INPUT into chunks of CHUNK_SIZE lines and runs CMD once per chunk.
# In CMD (substring match): @IN@ = chunk file, @OUT@ = per-chunk output file,
# @DIR@ = per-chunk scratch dir. OUTPUT is the concatenation of all chunk outputs.
#   * a chunk that hangs/times out/stalls costs ONE chunk-timeout, the rest go on
#   * finished chunks are checkpointed (resume skips them)
#   * BUDGET (seconds, 0 = none) stops launching new chunks once exceeded
#   * targets of chunks that did not finish go to <dir>/unscanned_<label>.txt
#   * two consecutive hard failures (bad flag, missing dependency) abort early
CHUNK_INCOMPLETE=0
run_chunked() {
  local label="$1" input="$2" final_out="$3" size="$4" tmo="$5" wlabel="$6" budget="${7:-0}"
  shift 7
  [[ "${1:-}" == "--" ]] && shift
  local key work dir n i=0 f id cin cout cdir clog rc lines started hard_fails=0 a
  local -a files=() ids=() cmd=()
  dir="$(dirname "$final_out")"
  key="$(timing_key "$label")"
  work="$dir/.chunks_${key}"
  mkdir -p "$work"
  : > "$final_out"
  CHUNK_INCOMPLETE=0
  [[ -s "$input" ]] || return 0
  [[ "$size" =~ ^[0-9]+$ && "$size" -gt 0 ]] || size=1000000000
  rm -f "$work"/in_* 2>/dev/null
  split -l "$size" "$input" "$work/in_"
  for f in "$work"/in_*; do [[ -f "$f" ]] && files+=("$f"); done
  n=${#files[@]}
  started="$(date +%s)"
  : > "$work/unfinished.txt"

  for f in "${files[@]}"; do
    i=$((i + 1))
    id="$(cksum < "$f" | awk '{print $1 "_" $2}')"
    ids+=("$id")
    cin="$f"
    cout="$work/out_${id}.txt"; cdir="$work/dir_${id}"; clog="$work/log_${id}.log"
    if [[ -f "$work/done_${id}" && -f "$cout" ]]; then
      info "$label: chunk $i/$n already finished earlier — reusing (delete $work to force a rerun)."
      continue
    fi
    if stage_skipping || [[ "$hard_fails" -ge 2 ]]; then cat "$f" >> "$work/unfinished.txt"; continue; fi
    if [[ "$budget" -gt 0 && $(( $(date +%s) - started )) -ge "$budget" ]]; then
      warn "$label: time budget ($(fmt_dur "$budget")) used up — chunk $i/$n onwards left unscanned."
      cat "$f" >> "$work/unfinished.txt"
      budget=1; started=0   # every later chunk trips the same check
      continue
    fi
    mkdir -p "$cdir"
    cmd=()
    for a in "$@"; do
      a="${a//@IN@/$cin}"; a="${a//@OUT@/$cout}"; a="${a//@DIR@/$cdir}"
      cmd+=("$a")
    done
    lines="$(count_lines "$f")"
    SPIN_WATCH="$cout"; SPIN_WATCH_LABEL="$wlabel"; SPIN_TIMEOUT="$tmo"
    [[ "$n" -gt 1 ]] && SPIN_PROGRESS="chunk $i/$n · $lines target(s)"
    run_spinner "$label" "$clog" "${cmd[@]}"
    rc=$?
    case "$rc" in
      0) : > "$work/done_${id}"; hard_fails=0 ;;
      124|125|130|131) cat "$f" >> "$work/unfinished.txt"; CHUNK_INCOMPLETE=1; hard_fails=0 ;;
      *) cat "$f" >> "$work/unfinished.txt"; CHUNK_INCOMPLETE=1; hard_fails=$((hard_fails + 1))
         if [[ "$hard_fails" -ge 2 ]]; then
           err "$label failed twice in a row (rc=$rc) — probably a bad flag or missing dependency. Not trying the remaining chunks; see $clog"
         fi ;;
    esac
  done

  local clog_all="$dir/${key}.log"
  : > "$clog_all"
  for id in "${ids[@]}"; do
    [[ -f "$work/out_${id}.txt" ]] && cat "$work/out_${id}.txt" >> "$final_out"
    [[ -f "$work/log_${id}.log" ]] && { echo "== chunk ${id} =="; tail -n 300 "$work/log_${id}.log" | strip_ansi; } >> "$clog_all"
  done
  if [[ -s "$work/unfinished.txt" ]]; then
    sort -u "$work/unfinished.txt" > "$dir/unscanned_${key}.txt"
    warn "$label: $(count_lines "$dir/unscanned_${key}.txt") target(s) not fully processed → $dir/unscanned_${key}.txt"
  else
    rm -f "$dir/unscanned_${key}.txt"
  fi
  return 0
}

# ───────────────────────────── Target parsing ────────────────────────────────
DOMAINS=()
EXCLUDED=()
CIDRS=()
RAW_IPS=()
parse_target_line() {
  local line="$1"
  line="$(echo "$line" | xargs)"
  [[ -z "$line" ]] && return
  [[ "$line" == \#* ]] && return
  if [[ "$line" == !* ]]; then
    EXCLUDED+=("$(echo "${line#!}" | tr '[:upper:]' '[:lower:]')")
  elif [[ "$line" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}/[0-9]{1,2}$ ]]; then
    CIDRS+=("$line")
  elif [[ "$line" =~ ^[0-9]{1,3}(\.[0-9]{1,3}){3}$ ]]; then
    RAW_IPS+=("$line")
  else
    line="$(echo "$line" | tr '[:upper:]' '[:lower:]')"
    line="${line#*://}"; line="${line%%/*}"; line="${line%%:*}"; line="${line#\*.}"
    [[ -n "$line" ]] && DOMAINS+=("$line")
  fi
}
parse_targets() {
  local input="$1" raw old_ifs
  DOMAINS=(); EXCLUDED=(); CIDRS=(); RAW_IPS=()
  if [[ -f "$input" ]]; then
    while IFS= read -r raw || [[ -n "$raw" ]]; do parse_target_line "$raw"; done < "$input"
  else
    old_ifs="$IFS"; IFS=','
    local -a lines=()
    read -r -a lines <<< "$input"
    IFS="$old_ifs"
    for raw in "${lines[@]}"; do parse_target_line "$raw"; done
  fi
}
print_target_summary() {
  section "Target summary"
  [[ "${#DOMAINS[@]}" -gt 0 ]] && echo -e "  Domains  : ${C_BOLD}${C_PINK}${DOMAINS[*]}${C_RESET}"
  [[ "${#EXCLUDED[@]}" -gt 0 ]] && echo -e "  Excluded : ${C_ROSE}${EXCLUDED[*]}${C_RESET}"
  [[ "${#CIDRS[@]}" -gt 0 ]] && echo -e "  CIDRs    : ${C_BOLD}${C_LILAC}${CIDRS[*]}${C_RESET}"
  [[ "${#RAW_IPS[@]}" -gt 0 ]] && echo -e "  IPs      : ${C_BOLD}${C_LILAC}${RAW_IPS[*]}${C_RESET}"
  echo
}
# Scope/exclusion lists consumed by the python helper (report + host mapping).
write_scope_files() {
  : > "$RUN_DIR/.scope_domains.txt"; : > "$RUN_DIR/.raw_ips.txt"; : > "$RUN_DIR/.excluded.txt"
  [[ "${#DOMAINS[@]}" -gt 0 ]] && printf '%s\n' "${DOMAINS[@]}" > "$RUN_DIR/.scope_domains.txt"
  [[ "${#RAW_IPS[@]}" -gt 0 ]] && printf '%s\n' "${RAW_IPS[@]}" > "$RUN_DIR/.raw_ips.txt"
  [[ "${#EXCLUDED[@]}" -gt 0 ]] && printf '%s\n' "${EXCLUDED[@]}" > "$RUN_DIR/.excluded.txt"
  return 0
}

# ───────────────────────────── Run paths ─────────────────────────────────────
# One place defines every path, so resume, "skip stage" and normal runs all see
# the same files (v6 re-derived them per stage and drifted).
init_paths() {
  P_DISC="$RUN_DIR/1_discovery";    P_PERM="$RUN_DIR/2_permutations"; P_RES="$RUN_DIR/3_resolved"
  P_PORTS="$RUN_DIR/4_ports";       P_HTTP="$RUN_DIR/5_http";         P_NUC="$RUN_DIR/6_nuclei"
  P_ARCH="$RUN_DIR/7_archive"
  mkdir -p "$P_DISC" "$P_PERM" "$P_RES" "$P_PORTS" "$P_HTTP" "$P_NUC" "$P_ARCH" "$P_HTTP/screenshots"
  HELP_DIR="$RUN_DIR/.help"; mkdir -p "$HELP_DIR"
  F_SUBS="$P_DISC/all_subdomains.txt"
  F_PERMS="$P_PERM/alterx_permutations.txt"
  F_RESOLVED="$P_RES/resolved_hosts.txt"
  F_RESOLVED_ALL="$P_RES/resolved_hosts_all.txt"
  F_HOSTIP="$P_RES/host_ip.csv"
  F_WILD_HOSTS="$P_RES/wildcard_hosts.txt"
  F_WILD_MAP="$P_RES/wildcard_domain_ip.csv"
  F_CNAME_TAKEOVER="$P_RES/cname_takeover_hosts.txt"
  F_IPPORTS="$P_PORTS/naabu_ipports.txt"
  F_HOSTPORTS_ALL="$P_PORTS/naabu_hostports_all.txt"
  F_HOSTPORTS="$P_PORTS/naabu_hostports.txt"
  F_SERVICES="$P_PORTS/services.csv"
  F_TLS="$P_PORTS/tlsx.jsonl"
  F_HTTPX="$P_HTTP/httpx.txt"
  F_LIVE_URLS="$P_HTTP/httpx_live_urls.txt"
  F_KATANA="$P_HTTP/katana_links.txt"
  F_SHOTS_JSONL="$P_HTTP/gowitness.jsonl"
  D_SHOTS="$P_HTTP/screenshots"
  F_NUCLEI="$P_NUC/nuclei.jsonl"
  local f
  for f in "$F_SUBS" "$F_PERMS" "$F_RESOLVED" "$F_RESOLVED_ALL" "$F_HOSTIP" "$F_WILD_HOSTS" "$F_WILD_MAP" \
           "$F_CNAME_TAKEOVER" "$F_IPPORTS" "$F_HOSTPORTS_ALL" "$F_HOSTPORTS" "$F_SERVICES" "$F_TLS" \
           "$F_HTTPX" "$F_LIVE_URLS" "$F_KATANA" "$F_SHOTS_JSONL" "$F_NUCLEI"; do
    [[ -f "$f" ]] || : > "$f"
  done
  PYHELP="$RUN_DIR/.squiz_helper.py"
}
# python3 (stdlib only) does all JSON handling and builds the report.
py() { python3 "$PYHELP" "$@"; }
write_helper() {
  cat > "$PYHELP" <<'PYEOF'
#!/usr/bin/env python3
# take-a-squiz helper (stdlib only). Generated into RUN_DIR/.squiz_helper.py by take-a-squizv7.sh
import sys, os, re, json, csv, glob, time, ipaddress
from urllib.parse import urlparse
from collections import defaultdict

SEV = ['critical', 'high', 'medium', 'low', 'info']


def lines(p):
    try:
        with open(p, 'r', errors='replace') as f:
            return [l.rstrip('\r\n') for l in f if l.strip()]
    except OSError:
        return []


def jsonl(p):
    for l in lines(p):
        try:
            o = json.loads(l)
        except ValueError:
            continue
        if isinstance(o, dict):
            yield o


def w(p, items):
    with open(p, 'w') as f:
        for x in items:
            f.write(x + '\n')


def is_ip(s):
    try:
        ipaddress.ip_address(str(s).strip('[]'))
        return True
    except ValueError:
        return False


def host_of(u):
    try:
        p = urlparse(u if '://' in u else '//' + u)
        return (p.hostname or '').lower()
    except ValueError:
        return ''


def split_ipport(s):
    ip, _, port = s.strip().rpartition(':')
    return ip.strip('[]'), port


def excluded(h, ex):
    h = h.lower()
    return any(h == e or h.endswith('.' + e) for e in ex)


# ───────────────────────────── small subcommands ──────────────────────────────
def c_crtsh_names(a):
    try:
        data = json.load(open(a[0], errors='replace'))
    except (OSError, ValueError):
        return
    out = set()
    for r in data if isinstance(data, list) else []:
        for n in str(r.get('name_value', '')).split('\n'):
            n = n.strip().lower().lstrip('*.').rstrip('.')
            if n and ' ' not in n and '@' not in n:
                out.add(n)
    for n in sorted(out):
        print(n)


def c_dnsx_hostip(a):
    s = set()
    for o in jsonl(a[0]):
        h = (o.get('host') or '').strip().rstrip('.').lower()
        if not h:
            continue
        for ip in (o.get('a') or []) + (o.get('aaaa') or []):
            s.add('%s,%s' % (h, ip))
    w(a[1], sorted(s))


def c_dnsx_cname(a):
    s = set()
    for o in jsonl(a[0]):
        h = (o.get('host') or '').strip().rstrip('.').lower()
        for c in o.get('cname') or []:
            c = c.strip().rstrip('.').lower()
            if h and c and c != h:
                s.add('%s\t%s' % (h, c))
    w(a[1], sorted(s))


def c_dnsx_ptr(a):
    s = set()
    for o in jsonl(a[0]):
        ip = (o.get('host') or '').strip()
        for n in o.get('ptr') or []:
            s.add('%s,%s' % (ip, n.strip().rstrip('.').lower()))
    w(a[1], sorted(s))


def c_exclude_csv(a):
    ex = [e.lower() for e in lines(a[1])]
    for l in lines(a[0]):
        if not excluded(l.split(',', 1)[0], ex):
            print(l)


def c_map_hostports(a):
    ipports, hostip, rawf, wildf, exf, out_all, out_cons = a
    ex = [e.lower() for e in lines(exf)]
    ip2h = defaultdict(set)
    for l in lines(hostip):
        if ',' in l:
            h, ip = l.split(',', 1)
            ip2h[ip.strip('[]')].add(h)
    raw, wild = set(lines(rawf)), set(lines(wildf))
    allp, cons = set(), set()
    for l in lines(ipports):
        ip, port = split_ipport(l)
        if not ip or not port.isdigit():
            continue
        names = {n for n in ip2h.get(ip, set()) if not excluded(n, ex)}
        t = set(names)
        if not names or ip in raw:
            t.add('[%s]' % ip if ':' in ip else ip)
        for x in t:
            allp.add('%s:%s' % (x, port))
            if x not in wild:
                cons.add('%s:%s' % (x, port))
    w(out_all, sorted(allp))
    w(out_cons, sorted(cons))


def c_ipports_split(a):
    ips, ports = set(), set()
    for l in lines(a[0]):
        ip, port = split_ipport(l)
        if ip and port.isdigit() and ':' not in ip:
            ips.add(ip)
            ports.add(int(port))
    w(a[1], sorted(ips))
    open(a[2], 'w').write(','.join(str(p) for p in sorted(ports)) + '\n' if ports else '')


def c_tls_names(a):
    s = set()
    for o in jsonl(a[0]):
        for n in [o.get('subject_cn')] + list(o.get('subject_an') or []):
            if n and isinstance(n, str):
                n = n.strip().lower().lstrip('*.').rstrip('.')
                if n and ' ' not in n and not is_ip(n):
                    s.add(n)
    w(a[1], sorted(s))


def hx_ip(o):
    for k in ('host_ip', 'host'):
        v = o.get(k)
        if isinstance(v, str) and is_ip(v):
            return v
    a = o.get('a') or []
    return a[0] if a else ''


def hx_port(o):
    p = o.get('port')
    if p:
        return str(p)
    u = urlparse(o.get('url', ''))
    return str(u.port or (443 if u.scheme == 'https' else 80))


def hx_hash(o):
    h = o.get('hash')
    if isinstance(h, dict):
        return h.get('body_sha256') or ''
    return h if isinstance(h, str) else ''


def c_httpx_clean(a):
    out = []
    for l in lines(a[0]):
        try:
            o = json.loads(l)
        except ValueError:
            continue
        if isinstance(o, dict) and o.get('failed') is not True and o.get('url'):
            out.append(l)
    w(a[1], out)


def c_httpx_live(a):
    w(a[1], sorted({o['url'] for o in jsonl(a[0]) if o.get('url')}))


def c_httpx_wildcard_filter(a):
    inp, base, out = a
    bl = set()
    try:
        for r in csv.reader(open(base, errors='replace')):
            if len(r) >= 8 and r[0] != 'ip':
                bl.add((r[0], r[1], r[3], r[7]))
    except OSError:
        pass
    keep, sup = [], 0
    for l in lines(inp):
        try:
            o = json.loads(l)
        except ValueError:
            keep.append(l)
            continue
        key = (hx_ip(o), hx_port(o), str(o.get('status_code', '')), hx_hash(o))
        if key[0] and key[3] and key in bl:
            sup += 1
        else:
            keep.append(l)
    w(out, keep)
    print(sup)


def c_httpx_covered(a):
    s = set()
    for o in jsonl(a[0]):
        ip = hx_ip(o)
        if ip and o.get('url'):
            s.add('%s:%s' % (ip, hx_port(o)))
    w(a[1], sorted(s))


def c_net_targets(a):
    cov = set(lines(a[1]))
    w(a[2], sorted({l for l in lines(a[0]) if l not in cov}))


def c_live_roots(a):
    seen, out = set(), []
    for u in lines(a[0]):
        p = urlparse(u)
        k = (p.scheme, p.netloc)
        if k not in seen and p.netloc:
            seen.add(k)
            out.append('%s://%s' % k)
    for u in out[:int(a[1])]:
        print(u)


def c_ffuf_flat(a):
    rows = []
    for f in glob.glob(os.path.join(a[0], '*.json')):
        try:
            d = json.load(open(f, errors='replace'))
        except (OSError, ValueError):
            continue
        for r in d.get('results', []):
            rows.append('%s\t%s\t%s' % (r.get('url', ''), r.get('status', ''), r.get('length', '')))
    w(a[1], sorted(set(rows)))


def c_nuclei_summary(a):
    c = defaultdict(int)
    for o in jsonl(a[0]):
        c[(o.get('info') or {}).get('severity', 'unknown')] += 1
    print('by severity: ' + (', '.join('%s=%d' % (s, c[s]) for s in SEV + ['unknown'] if c[s]) or 'none'))


def c_scope_urls(a):
    scope = [s.lower() for s in lines(a[1])]
    out = []
    for u in lines(a[0]):
        h = host_of(u)
        if not scope or any(h == s or h.endswith('.' + s) for s in scope):
            out.append(u)
    w(a[2], out)


def gen_like(l):
    return bool(l) and (sum(c.isdigit() for c in l) / len(l) >= 0.2 or re.search(r'[0-9a-f]{12,}', l) is not None)


def c_noise_clusters(a):
    inp, scopef, thr, out_c, out_n, out_m = a
    thr = int(thr)
    scope = sorted((s.lower() for s in lines(scopef)), key=len, reverse=True)
    info, anc = {}, defaultdict(list)
    for h in lines(inp):
        sc = next((s for s in scope if h == s or h.endswith('.' + s)), None)
        if not sc or h == sc:
            continue
        L, ns = h.split('.'), len(sc.split('.'))
        info[h] = (L, ns)
        for i in range(1, len(L) - ns + 1):          # every ancestor from "drop 1 label" up to the scope itself
            anc['.'.join(L[i:])].append(L[0])
    cand = {x for x, ls in anc.items() if len(ls) >= thr and sum(map(gen_like, ls)) / len(ls) >= 0.6}
    cl = defaultdict(list)
    for h, (L, ns) in info.items():
        # shortest ancestor first, but strictly below the scope; the scope itself is only a last resort
        for i in list(range(len(L) - ns - 1, 0, -1)) + [len(L) - ns]:
            x = '.'.join(L[i:])
            if x in cand:
                if gen_like(L[0]) or any(gen_like(l) for l in L[1:i]):   # real-looking names stay
                    cl[x].append(h)
                break
    rows = sorted(cl.items(), key=lambda kv: -len(kv[1]))
    with open(out_c, 'w') as f:
        for x, hs in rows:
            f.write('%s\t%d\t%s\n' % (x, len(hs), ', '.join(sorted(hs)[:2])))
    w(out_n, sorted(h for _, hs in rows for h in hs))
    w(out_m, ['%s\t%s' % (h, x) for x, hs in rows for h in sorted(hs)])


def c_preview(a):
    rd, item = a[0], a[1].strip()
    P = lambda *x: os.path.join(rd, *x)
    t = re.sub(r'^[a-z]+://', '', item.split(',')[0].split('\t')[0]).split('/')[0]
    port = ''
    if t.count(':') == 1:
        t, port = t.split(':')
    t = t.strip('[]').lower()
    print(t + (':' + port if port else ''))
    ips = sorted({l.split(',')[1] for l in lines(P('3_resolved', 'host_ip.csv')) if l.split(',')[0] == t} | ({t} if is_ip(t) else set()))
    if ips:
        print('IPs        ', ', '.join(ips))
    if t in lines(P('3_resolved', 'wildcard_hosts.txt')):
        print('! wildcard DNS candidate')
    for l in lines(P('1_discovery', 'noise_map.tsv')):
        if l.split('\t')[0] == t:
            print('! generated-name cluster:', l.split('\t')[1])
    for l in lines(P('3_resolved', 'cname.tsv')):
        p = l.split('\t')
        if p[0] == t:
            print('CNAME      ', p[1], '(dangling!)' if p[2] == 'no' else '', p[3] if len(p) > 3 else '')
    ports = sorted({l.rsplit(':', 1)[1] for l in lines(P('4_ports', 'naabu_ipports.txt')) if l.rsplit(':', 1)[0].strip('[]') in ips}, key=int)
    if ports:
        print('open ports ', ', '.join(ports))
    for r in csv.reader(open(P('4_ports', 'services.csv'), errors='replace')) if os.path.exists(P('4_ports', 'services.csv')) else []:
        if len(r) >= 5 and r[0] in ips:
            print('  %-6s %-12s %s' % (r[1], r[3], r[4][:60]))
    n = 0
    for o in jsonl(P('5_http', 'httpx.txt')):
        if host_of(o.get('url', '')) == t and n < 8:
            n += 1
            print('HTTP       %s [%s] %s' % (o.get('url'), o.get('status_code'), (o.get('title') or '')[:50]))
            if o.get('tech'):
                print('           ', ', '.join(o['tech'][:6]))
    sev = defaultdict(list)
    for o in jsonl(P('6_nuclei', 'nuclei.jsonl')):
        if host_of(o.get('matched-at', '') or o.get('host', '')) in ({t} | set(ips)):
            i = o.get('info') or {}
            sev[i.get('severity', 'info')].append(i.get('name', o.get('template-id', '')))
    for s in SEV:
        for nme in sev[s][:4]:
            print('FINDING    [%s] %s' % (s, nme))
    if len(ips) == 0 and not port:
        print('(no resolution data yet)')


# ───────────────────────────── report ─────────────────────────────────────────
def spf_issues(txts):
    out = []
    spf = [t for t in txts if 'v=spf1' in t.lower()]
    if not spf:
        return [{'level': 'medium', 'text': 'No SPF record (domain can be spoofed more easily)'}]
    if len(spf) > 1:
        out.append({'level': 'medium', 'text': 'Multiple SPF records (invalid — receivers may ignore all)'})
    s = spf[0].lower()
    if re.search(r'[\s"]\+all\b', s) or s.rstrip('" ').endswith(' all') and not re.search(r'[-~?]all', s):
        out.append({'level': 'high', 'text': 'SPF allows everything (+all)'})
    elif '?all' in s:
        out.append({'level': 'medium', 'text': 'SPF ends in ?all (neutral — no protection)'})
    elif '~all' in s:
        out.append({'level': 'low', 'text': 'SPF uses ~all (softfail) rather than -all'})
    elif '-all' not in s and 'redirect=' not in s:
        out.append({'level': 'medium', 'text': 'SPF has no terminating all mechanism'})
    return out


def dmarc_issues(recs):
    d = [r for r in recs if 'v=dmarc1' in r.lower()]
    if not d:
        return [{'level': 'medium', 'text': 'No DMARC record (_dmarc) — spoofing is not rejected/reported'}]
    m = re.search(r'\bp=(\w+)', d[0].lower())
    pol = m.group(1) if m else 'none'
    if pol == 'none':
        return [{'level': 'medium', 'text': 'DMARC policy is p=none (monitor only)'}]
    if pol == 'quarantine':
        return [{'level': 'low', 'text': 'DMARC policy is p=quarantine (reject is stronger)'}]
    return []


def cmd_report(a):
    rd = a[0]
    P = lambda *x: os.path.join(rd, *x)
    scope = [s.lower() for s in lines(P('.scope_domains.txt'))]
    raw_ips = set(lines(P('.raw_ips.txt')))
    ex = [e.lower() for e in lines(P('.excluded.txt'))]
    hosts = {}

    def H(name):
        name = (name or '').strip().strip('[]').lower().rstrip('.')
        if not name or excluded(name, ex):
            return None
        if name not in hosts:
            hosts[name] = {'host': name, 'ip_only': is_ip(name), 'ips': [name] if is_ip(name) else [], 'ports': {},
                           'http': [], 'tls': [], 'findings': [], 'wildcard': False, 'cname': [], 'dangling': False,
                           'ptr': [], 'related': [],
                           'urls': {'archive_count': 0, 'archive': [], 'js': 0, 'params': 0, 'interesting': [],
                                    'crawled_count': 0, 'crawled': [], 'ffuf': []}}
        return hosts[name]

    # 1 discovered names
    for l in lines(P('1_discovery', 'all_subdomains.txt')):
        H(l)
    # 2 DNS
    ip2h = defaultdict(set)
    for l in lines(P('3_resolved', 'host_ip.csv')):
        if ',' not in l:
            continue
        h, ip = l.split(',', 1)
        ip = ip.strip('[]')
        e = H(h)
        if e is not None:
            if ip not in e['ips']:
                e['ips'].append(ip)
            ip2h[ip].add(e['host'])
    for l in lines(P('3_resolved', 'wildcard_hosts.txt')):
        e = hosts.get(l.strip().lower())
        if e:
            e['wildcard'] = True

    def targets_for_ip(ip):
        names = ip2h.get(ip, set())
        t = set(names)
        if not names or ip in raw_ips:
            t.add(ip)
        return t

    # 3 ports + services
    def port_entry(e, port, proto='tcp'):
        k = '%s/%s' % (port, proto)
        return e['ports'].setdefault(k, {'service': '', 'version': '', 'scripts': ''})

    for l in lines(P('4_ports', 'naabu_ipports.txt')):
        ip, port = split_ipport(l)
        if not ip or not port.isdigit():
            continue
        for t in targets_for_ip(ip):
            e = H(t)
            if e is not None:
                port_entry(e, port)
    scripts = {}
    cur_ip, cur_port, buf = None, None, []
    for l in open(P('4_ports', 'nmap_full.txt'), errors='replace') if os.path.exists(P('4_ports', 'nmap_full.txt')) else []:
        l = l.rstrip('\n')
        m = re.match(r'Nmap scan report for (?:.*\()?([0-9a-fA-F:.]+)\)?$', l)
        if m:
            cur_ip, cur_port, buf = m.group(1), None, []
            continue
        m = re.match(r'(\d+)/(tcp|udp)\s+open', l)
        if m:
            if cur_ip and cur_port and buf:
                scripts[(cur_ip, cur_port)] = '\n'.join(buf)
            cur_port, buf = m.group(1), []
            continue
        if l.startswith('|') and cur_port:
            buf.append(l)
    if cur_ip and cur_port and buf:
        scripts[(cur_ip, cur_port)] = '\n'.join(buf)
    try:
        for r in csv.reader(open(P('4_ports', 'services.csv'), errors='replace')):
            if len(r) < 5:
                continue
            ip, port, proto, svc, ver = r[:5]
            for t in targets_for_ip(ip):
                e = H(t)
                if e is not None:
                    pe = port_entry(e, port, proto)
                    pe['service'], pe['version'] = svc, ver
                    pe['scripts'] = scripts.get((ip, port), '')[:4000]
    except OSError:
        pass
    for l in lines(P('4_ports', 'ptr.csv')):
        ip, _, n = l.partition(',')
        for t in targets_for_ip(ip):
            e = H(t)
            if e is not None and n not in e['ptr']:
                e['ptr'].append(n)

    # 4 TLS
    for o in jsonl(P('4_ports', 'tlsx.jsonl')):
        hn = (o.get('host') or o.get('ip') or '').lower()
        port = str(o.get('port', ''))
        ent = [H(hn)] if not is_ip(hn) else [H(t) for t in targets_for_ip(hn)]
        flags = [k.replace('_', '-') for k in ('expired', 'self_signed', 'mismatched', 'revoked') if o.get(k) is True]
        ver = o.get('tls_version') or o.get('version') or ''
        if ver in ('tls10', 'tls11', 'ssl30', 'ssl20', 'TLS10', 'TLS11', 'SSL30'):
            flags.append('weak-' + ver.lower())
        for e in ent:
            if e is None:
                continue
            e['tls'].append({'endpoint': '%s:%s' % (hn, port), 'version': ver, 'cn': o.get('subject_cn', ''),
                             'sans': list(o.get('subject_an') or [])[:200],
                             'issuer': o.get('issuer_org', [''])[0] if isinstance(o.get('issuer_org'), list) and o.get('issuer_org') else (o.get('issuer_cn') or ''),
                             'not_after': str(o.get('not_after', ''))[:10], 'flags': flags})

    # 5 HTTP (+ screenshots)
    shotdir = P('5_http', 'screenshots')
    norm = lambda s: re.sub(r'[^a-z0-9]+', '', s.lower())
    shotmap = {}
    for f in glob.glob(os.path.join(shotdir, '*')):
        if f.lower().endswith(('.jpg', '.jpeg', '.png', '.webp')):
            shotmap[norm(os.path.splitext(os.path.basename(f))[0])] = os.path.basename(f)
    for o in jsonl(P('5_http', 'gowitness.jsonl')):
        fn = next((o.get(k) for k in ('filename', 'file_name', 'screenshot', 'screenshot_file', 'path') if o.get(k)), '')
        if fn and os.path.exists(os.path.join(shotdir, os.path.basename(fn))) and o.get('url'):
            shotmap[norm(o['url'])] = os.path.basename(fn)
    for o in jsonl(P('5_http', 'httpx.txt')):
        u = o.get('url', '')
        e = H(host_of(u))
        if e is None:
            continue
        ip = hx_ip(o)
        if ip and ip not in e['ips']:
            e['ips'].append(ip)
        shot = shotmap.get(norm(u)) or shotmap.get(norm(u.rstrip('/')))
        e['http'].append({'url': u, 'status': o.get('status_code', ''), 'title': o.get('title', ''),
                          'tech': o.get('tech') or o.get('technologies') or [], 'server': o.get('webserver', ''),
                          'cdn': o.get('cdn_name', ''), 'ct': o.get('content_type', ''), 'len': o.get('content_length', ''),
                          'location': o.get('location', ''), 'shot': ('5_http/screenshots/' + shot) if shot else ''})
    # 6 crawl links
    for u in lines(P('5_http', 'katana_links.txt')):
        e = hosts.get(host_of(u))
        if e:
            e['urls']['crawled_count'] += 1
            if len(e['urls']['crawled']) < 200:
                e['urls']['crawled'].append(u)
    for l in lines(P('5_http', 'ffuf_hits.tsv')):
        p = l.split('\t')
        e = hosts.get(host_of(p[0]))
        if e:
            e['urls']['ffuf'].append('%s  [%s] %s' % (p[0], p[1] if len(p) > 1 else '', p[2] if len(p) > 2 else ''))

    # 7 nuclei
    for o in jsonl(P('6_nuclei', 'nuclei.jsonl')):
        info = o.get('info') or {}
        matched = o.get('matched-at') or o.get('matched') or o.get('host') or ''
        hn = host_of(matched) or host_of(o.get('host', ''))
        if not hn and o.get('ip'):
            hn = o['ip']
        tl = [H(hn)]
        if is_ip(hn):
            # an IP-addressed finding belongs to the hostnames living on that IP (so per-host filtering works)
            nm = sorted(ip2h.get(hn, set()))
            if nm and len(nm) <= 10 and hn not in raw_ips:
                tl = [H(n) for n in nm]
        tl = [x for x in tl if x is not None]
        if not tl:
            continue
        tags = info.get('tags') or []
        if isinstance(tags, str):
            tags = [t.strip() for t in tags.split(',')]
        refs = info.get('reference') or []
        if isinstance(refs, str):
            refs = [refs]
        sev = (info.get('severity') or 'info').lower()
        for e in tl:
          e['findings'].append({'id': o.get('template-id', ''), 'name': info.get('name', o.get('template-id', '')), 'severity': sev if sev in SEV else 'info',
                              'matched': matched, 'type': o.get('type', ''), 'tags': tags[:15], 'description': (info.get('description') or '')[:600],
                                'refs': refs[:5], 'extracted': [str(x) for x in (o.get('extracted-results') or [])][:5],
                                'curl': (o.get('curl-command') or '')[:1200]})

    # 8 CNAME sweep
    for l in lines(P('3_resolved', 'cname.tsv')):
        p = l.split('\t')
        if len(p) < 3:
            continue
        e = H(p[0])
        if e is None:
            continue
        e['cname'].append({'target': p[1], 'resolves': p[2], 'provider': p[3] if len(p) > 3 else ''})
        if p[2] == 'no':
            e['dangling'] = True

    # 9 archive URLs (attach to known hosts only; remember how many historical-only hosts exist)
    jsu, intu, paru = (set(lines(P('7_archive', n))) for n in ('javascript_urls.txt', 'interesting_urls.txt', 'parameterized_urls.txt'))
    hist = set()
    for u in lines(P('7_archive', 'all_urls.txt')):
        e = hosts.get(host_of(u))
        if not e:
            hist.add(host_of(u))
            continue
        x = e['urls']
        x['archive_count'] += 1
        x['js'] += u in jsu
        x['params'] += u in paru
        if u in intu and len(x['interesting']) < 150:
            x['interesting'].append(u)
        elif len(x['archive']) < 100:
            x['archive'].append(u)

    # related hostnames per IP
    for e in hosts.values():
        rel = set()
        for ip in e['ips']:
            rel |= ip2h.get(ip, set())
        rel.discard(e['host'])
        e['related'] = sorted(rel)[:100]
        e['ips'] = e['ips'][:20]

    # DNS posture
    recs = defaultdict(lambda: defaultdict(list))
    for l in lines(P('3_resolved', 'dns_records.tsv')):
        p = l.split('\t', 2)
        if len(p) == 3:
            recs[p[0]][p[1]].append(p[2].strip('"'))
    axfr = defaultdict(list)
    for l in lines(P('3_resolved', 'axfr_results.tsv')):
        p = l.split('\t')
        if len(p) == 4:
            axfr[p[0]].append({'ns': p[1], 'status': p[2], 'records': p[3]})
    dns = []
    for d in sorted(set(recs) | set(axfr)):
        r = recs[d]
        iss = []
        if any(x['status'] == 'VULNERABLE' for x in axfr[d]):
            iss.append({'level': 'high', 'text': 'Zone transfer (AXFR) permitted — full zone disclosed'})
        if 'MX' in r or any('spf' in t.lower() for t in r.get('TXT', [])):
            iss += spf_issues(r.get('TXT', []))
            iss += dmarc_issues(r.get('DMARC', []))
            if not any(k.startswith('DKIM') for k in r):
                iss.append({'level': 'info', 'text': 'No DKIM at common selectors (default, google, selector1/2, k1/2…) — may use a custom selector'})
        if 'CAA' not in r:
            iss.append({'level': 'info', 'text': 'No CAA record'})
        if 'NS' in r and len(r['NS']) < 2:
            iss.append({'level': 'low', 'text': 'Only one authoritative nameserver'})
        dns.append({'domain': d, 'records': {k: v for k, v in sorted(r.items())}, 'axfr': axfr[d], 'issues': iss})

    # summary
    host_list = list(hosts.values())
    timings = [l.split('|', 2) for l in lines(P('.stage_times'))]
    timings = [(t[0], t[1], fmt(int(t[2])) if len(t) > 2 and t[2].isdigit() else '') for t in timings if len(t) >= 2]
    unscanned = []
    for f in glob.glob(os.path.join(rd, '*', 'unscanned_*.txt')):
        unscanned.append((os.path.relpath(f, rd), len(lines(f))))
    counts = {'hosts': len(host_list), 'resolving': sum(1 for h in host_list if h['ips']),
              'open ip:ports': len(lines(P('4_ports', 'naabu_ipports.txt'))), 'http responses': len(lines(P('5_http', 'httpx.txt'))),
              'findings': sum(len(h['findings']) for h in host_list), 'archive urls': len(lines(P('7_archive', 'all_urls.txt'))),
              'historical-only hosts': len(hist)}
    meta = {'run': os.environ.get('SQUIZ_TS', os.path.basename(rd)), 'script': os.environ.get('SQUIZ_SCRIPT', ''),
            'wall': os.environ.get('SQUIZ_WALL', ''), 'targets': os.environ.get('SQUIZ_TARGETS', ''), 'run_dir': rd,
            'generated': time.strftime('%Y-%m-%d %H:%M:%S'), 'counts': counts}
    data = {'meta': meta, 'hosts': host_list, 'dns': dns, 'timings': timings, 'unscanned': unscanned}
    txt = json.dumps(data, separators=(',', ':')).replace('</', '<\\/')
    tpl = TEMPLATE.replace('/*DATA*/', txt, 1)
    with open(P('report.html'), 'w') as f:
        f.write(tpl)

    with open(P('hosts_summary.csv'), 'w', newline='') as f:
        cw = csv.writer(f)
        cw.writerow(['host', 'ips', 'open_ports', 'services', 'web_urls', 'status_codes', 'titles', 'tech', 'critical', 'high', 'medium', 'low', 'info', 'dangling_cname', 'wildcard'])
        for h in sorted(host_list, key=lambda x: x['host']):
            sc = {s: sum(1 for x in h['findings'] if x['severity'] == s) for s in SEV}
            cw.writerow([h['host'], ' '.join(h['ips']), ' '.join(sorted(k.split('/')[0] for k in h['ports'])),
                         '; '.join('%s=%s %s' % (k, v['service'], v['version']) for k, v in sorted(h['ports'].items()) if v['service']),
                         ' '.join(x['url'] for x in h['http']), ' '.join(str(x['status']) for x in h['http']),
                         ' | '.join(x['title'] for x in h['http'] if x['title']), ' '.join(sorted({t for x in h['http'] for t in x['tech']})),
                         sc['critical'], sc['high'], sc['medium'], sc['low'], sc['info'], int(h['dangling']), int(h['wildcard'])])
    with open(P('findings.csv'), 'w', newline='') as f:
        cw = csv.writer(f)
        cw.writerow(['host', 'severity', 'template_id', 'name', 'matched_at', 'type', 'tags'])
        for h in sorted(host_list, key=lambda x: x['host']):
            for x in sorted(h['findings'], key=lambda z: SEV.index(z['severity'])):
                cw.writerow([h['host'], x['severity'], x['id'], x['name'], x['matched'], x['type'], '|'.join(x['tags'])])


def fmt(s):
    return '%ds' % s if s < 60 else '%dm%02ds' % (s // 60, s % 60) if s < 3600 else '%dh%02dm' % (s // 3600, s % 3600 // 60)


TEMPLATE = r'''<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>♡ Recon Report</title>
<style>
:root{--desktop:#190c29;--face:#dcb3e8;--face-hi:#f8e8ff;--face-lo:#7a4a8a;--face-lo2:#4a1f5c;--win-bg:#f3e3fa;--win-bg2:#e9cdf2;
--t1:#8a1f7a;--t2:#36123f;--text:#2a0f36;--dim:#6a4476;--acc:#ff57b0;--acc2:#9b3fd1;
--critical:#a3144f;--high:#d4380d;--medium:#b7791f;--low:#2b6cb0;--info:#6a4476;--good:#1f7a4a}
*{box-sizing:border-box}
html,body{height:100%;margin:0}
body{background:repeating-linear-gradient(135deg,#140825 0 2px,#190c29 2px 4px);color:var(--text);font:12px Tahoma,"MS Sans Serif",Geneva,sans-serif}
.app{height:100vh;display:flex;flex-direction:column}
.titlebar,.taskbar{background:linear-gradient(90deg,var(--t1),var(--t2) 85%);color:#ffe3f6;padding:5px 10px;font-weight:bold;display:flex;justify-content:space-between;gap:10px}
.taskbar{font-weight:normal;font-size:11px;border-top:2px solid #c879e0}
.toolbar{background:var(--face);padding:6px 8px;display:flex;flex-wrap:wrap;gap:8px;align-items:center;border-bottom:2px solid var(--face-lo2)}
.toolbar label{display:flex;align-items:center;gap:3px;white-space:nowrap}
input[type=text],select{font:inherit;padding:3px 5px;background:#fff;color:var(--text);border:1px solid var(--face-lo2);min-width:0}
input.w1{width:210px}input.w2{width:90px}input.w3{width:120px}
button,.btn{font:inherit;background:var(--face);color:var(--text);padding:3px 9px;cursor:pointer;border-top:1px solid var(--face-hi);border-left:1px solid var(--face-hi);border-right:1px solid var(--face-lo2);border-bottom:1px solid var(--face-lo2)}
button:active{border-color:var(--face-lo2) var(--face-hi) var(--face-hi) var(--face-lo2)}
.shell{flex:1;display:flex;min-height:0}
.sidebar{width:300px;flex:0 0 300px;background:var(--face);border-right:2px solid var(--face-lo2);display:flex;flex-direction:column;min-height:0}
.sb-head{background:linear-gradient(90deg,var(--t1),var(--t2) 85%);color:#ffe3f6;font-weight:bold;padding:4px 8px;display:flex;justify-content:space-between}
#hostlist{overflow:auto;flex:1;background:#fff;margin:6px;border:1px solid var(--face-lo2)}
.hi{padding:4px 7px;border-bottom:1px solid #eadcf0;cursor:pointer;display:flex;justify-content:space-between;gap:6px;align-items:center}
.hi:hover{background:#f0d8f7}.hi.sel{background:var(--win-bg2);font-weight:bold}
.hi .hn{overflow:hidden;text-overflow:ellipsis;white-space:nowrap;min-width:0}
.hi small{color:var(--dim);display:block;font-weight:normal}
.content{flex:1;min-width:0;overflow:auto;padding:12px}
.tabs{display:flex;gap:4px;margin-bottom:10px;flex-wrap:wrap}
.tabs button.on{background:var(--win-bg2);font-weight:bold;color:var(--acc2);border-color:var(--face-lo2) var(--face-hi) var(--face-hi) var(--face-lo2)}
.win{background:var(--win-bg);border-top:2px solid var(--face-hi);border-left:2px solid var(--face-hi);border-right:2px solid var(--face-lo2);border-bottom:2px solid var(--face-lo2);margin-bottom:12px}
.win>h3,details>summary{margin:0;background:linear-gradient(90deg,var(--t1),var(--t2) 85%);color:#ffe3f6;padding:4px 8px;font-size:12px;cursor:default}
details>summary{cursor:pointer}
.wb{padding:10px}
.tiles{display:flex;flex-wrap:wrap;gap:8px}
.tile{background:var(--face);min-width:105px;padding:8px 10px;border-top:1px solid var(--face-hi);border-left:1px solid var(--face-hi);border-right:1px solid var(--face-lo2);border-bottom:1px solid var(--face-lo2)}
.tile b{display:block;font-size:19px;color:var(--acc2)}.tile span{font-size:10px;color:var(--dim);text-transform:uppercase}
.tile.clk{cursor:pointer}
table{width:100%;border-collapse:collapse;background:#fff}
th{background:var(--win-bg2);text-align:left;padding:5px 7px;border-bottom:1px solid var(--face-lo2);position:sticky;top:0;white-space:nowrap}
th[data-sort]{cursor:pointer}
td{padding:4px 7px;border-top:1px solid #eadcf0;vertical-align:top;word-break:break-word}
tr:nth-child(even) td{background:#faf2fc}tr.row{cursor:pointer}tr.row:hover td{background:#f0d8f7}
.scroll{max-height:460px;overflow:auto;border:1px solid var(--face-lo2);background:#fff}
.sev{display:inline-block;padding:0 6px;color:#fff;font-weight:bold;font-size:10px;text-transform:uppercase;border-radius:2px}
.sev.critical{background:var(--critical)}.sev.high{background:var(--high)}.sev.medium{background:var(--medium)}.sev.low{background:var(--low)}.sev.info,.sev.unknown{background:var(--info)}
.chip{display:inline-block;padding:0 5px;margin:1px 2px 1px 0;background:var(--win-bg2);border:1px solid var(--face-lo);font-size:11px}
.chip.bad{background:#ffd5e6;border-color:var(--critical);color:var(--critical)}.chip.ok{background:#d8f5e5;border-color:var(--good);color:var(--good)}.chip.clk{cursor:pointer}
.dim{color:var(--dim)}.mono,pre{font-family:Consolas,"Courier New",monospace;font-size:11px}
pre{background:#1c0e26;color:#f3cdee;padding:8px;margin:4px 0;white-space:pre-wrap;word-break:break-all;max-height:300px;overflow:auto}
.bar{display:flex;align-items:center;gap:6px;margin:2px 0}.bar i{display:block;height:11px;background:var(--acc2)}.bar .l{width:90px;text-align:right}
.shots{display:flex;flex-wrap:wrap;gap:8px}.shots figure{margin:0;width:230px}.shots img{width:100%;max-height:150px;object-fit:cover;border:1px solid var(--face-lo2);display:block}
.shots figcaption{font-size:10px;word-break:break-all}
a{color:#7a1d9e}
.find{border-top:1px solid #eadcf0;padding:6px 0}
.cols{display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px}
@media(max-width:820px){.shell{flex-direction:column}.sidebar{width:auto;flex:0 0 220px;border-right:0}}
</style>
</head>
<body>
<div class="app">
<div class="titlebar"><span id="ttl">♡ recon-report</span><span id="ttl2"></span></div>
<div class="toolbar">
<input id="q" class="w1" type="text" placeholder="search host / IP / title / tech / finding…">
<select id="sev"><option value="">any severity</option><option value="critical">has critical</option><option value="high">has high</option><option value="medium">has medium</option><option value="low">has low</option><option value="info">has info</option></select>
<input id="port" class="w2" type="text" placeholder="port e.g. 443">
<input id="tech" class="w3" type="text" placeholder="tech e.g. nginx">
<label><input id="hasF" type="checkbox"> with findings</label>
<label><input id="hasW" type="checkbox"> with web</label>
<label><input id="resOnly" type="checkbox" checked> resolving only</label>
<label><input id="hideIP" type="checkbox"> hide IP-only</label>
<button id="reset">reset</button>
<button id="copyh">copy hosts</button><button id="dlh">hosts.txt</button><button id="dlf">findings.csv</button>
</div>
<div class="shell">
<aside class="sidebar"><div class="sb-head"><span>Hosts</span><span id="cnt"></span></div><div id="hostlist"></div></aside>
<main class="content"><nav class="tabs" id="tabs"></nav><div id="view"></div></main>
</div>
<div class="taskbar"><span id="foot"></span><span id="foot2"></span></div>
</div>
<script id="data" type="application/json">/*DATA*/</script>
<script>
(function(){
var D=JSON.parse(document.getElementById('data').textContent);
var SEV=['critical','high','medium','low','info'];
var S={view:'overview',host:null,q:'',sev:'',hasF:false,hasW:false,resOnly:true,hideIP:false,port:'',tech:'',sort:'risk',dir:-1,fq:'',fsev:''};
function $(i){return document.getElementById(i)}
function esc(s){return String(s==null?'':s).replace(/&/g,'&amp;').replace(/</g,'&lt;').replace(/>/g,'&gt;').replace(/"/g,'&quot;')}
function sevBadge(s){return '<span class="sev '+esc(s)+'">'+esc(s)+'</span>'}
function chip(t,c,extra){return '<span class="chip '+(c||'')+'" '+(extra||'')+'>'+esc(t)+'</span>'}
function link(u){return /^https?:\/\//i.test(u)?'<a href="'+esc(u)+'" target="_blank" rel="noopener noreferrer">'+esc(u)+'</a>':esc(u)}
function lim(a,n){return a.length>n?a.slice(0,n):a}

D.hosts.forEach(function(h){
  h._sev={};h._nf=h.findings.length;SEV.forEach(function(s){h._sev[s]=0});
  h.findings.forEach(function(f){var s=SEV.indexOf(f.severity)<0?'info':f.severity;f.severity=s;h._sev[s]++});
  h._ports=Object.keys(h.ports).map(function(k){return k.split('/')[0]});
  h._res=h.ips.length>0||h.ip_only;
  var t=[];h.http.forEach(function(x){t=t.concat(x.tech||[]);if(x.server)t.push(x.server)});
  Object.keys(h.ports).forEach(function(k){var p=h.ports[k];if(p.service)t.push(p.service);if(p.version)t.push(p.version)});
  h._tech=t.join(' ').toLowerCase();
  h._text=[h.host,h.ips.join(' '),h.ptr.join(' '),h._tech,h.http.map(function(x){return x.title+' '+x.url}).join(' '),
           h.findings.map(function(f){return f.name+' '+f.id}).join(' ')].join(' ').toLowerCase();
  h._risk=h._sev.critical*1000+h._sev.high*100+h._sev.medium*10+h._sev.low*3+h._sev.info+(h.dangling?60:0);
});
var BYHOST={};D.hosts.forEach(function(h){BYHOST[h.host]=h});

function vis(){
  var q=S.q.toLowerCase().trim(),pf=S.port.trim(),tf=S.tech.toLowerCase().trim();
  var r=D.hosts.filter(function(h){
    if(S.resOnly&&!h._res)return false;if(S.hideIP&&h.ip_only)return false;
    if(S.hasF&&!h._nf)return false;if(S.hasW&&!h.http.length)return false;
    if(S.sev&&!h._sev[S.sev])return false;
    if(pf&&h._ports.indexOf(pf)<0)return false;if(tf&&h._tech.indexOf(tf)<0)return false;
    if(q&&h._text.indexOf(q)<0)return false;return true});
  var k=S.sort,d=S.dir;
  r.sort(function(a,b){var x,y;
    if(k==='host'){x=a.host;y=b.host;return d*(x<y?-1:x>y?1:0)*-1}
    if(k==='ports'){x=a._ports.length;y=b._ports.length}else if(k==='web'){x=a.http.length;y=b.http.length}
    else if(k==='ips'){x=a.ips.length;y=b.ips.length}else{x=a._risk;y=b._risk}
    return d*(x-y)||(a.host<b.host?-1:1)});
  return r;
}
function sevCells(h){return SEV.map(function(s){return '<td>'+(h._sev[s]?'<span class="sev '+s+'">'+h._sev[s]+'</span>':'<span class="dim">·</span>')+'</td>'}).join('')}
function miniSev(h){return SEV.filter(function(s){return h._sev[s]}).map(function(s){return '<span class="sev '+s+'">'+h._sev[s]+'</span>'}).join(' ')}

function renderSidebar(V){
  $('cnt').textContent=V.length+' / '+D.hosts.length;
  var out=lim(V,1500).map(function(h){
    return '<div class="hi'+(S.host===h.host?' sel':'')+'" data-host="'+esc(h.host)+'"><span class="hn">'+esc(h.host)+
      '<small>'+esc(h.ips.slice(0,2).join(', '))+(h._ports.length?' · '+h._ports.length+' port'+(h._ports.length>1?'s':''):'')+(h.http.length?' · web':'')+(h.dangling?' · ⚠ dangling':'')+'</small></span><span>'+miniSev(h)+'</span></div>'}).join('');
  if(V.length>1500)out+='<div class="hi dim">… '+(V.length-1500)+' more — narrow the filters</div>';
  $('hostlist').innerHTML=out||'<div class="hi dim">no hosts match</div>';
}
function tabs(){
  var t=[['overview','Overview'],['hosts','Hosts'],['findings','Findings'],['dns','DNS &amp; email'],['timings','Run']];
  if(S.host)t.splice(1,0,['host','♡ '+esc(S.host)]);
  $('tabs').innerHTML=t.map(function(x){return '<button data-tab="'+x[0]+'" class="'+(S.view===x[0]?'on':'')+'">'+x[1]+'</button>'}).join('');
}
function topN(map,n){return Object.keys(map).map(function(k){return [k,map[k]]}).sort(function(a,b){return b[1]-a[1]}).slice(0,n)}
function bars(arr,attr){var m=arr.length?arr[0][1]:1;return arr.map(function(x){return '<div class="bar"><span class="l mono">'+esc(x[0])+'</span><i style="width:'+Math.max(3,Math.round(x[1]/m*220))+'px"></i><span '+(attr?attr(x[0]):'')+'>'+x[1]+'</span></div>'}).join('')||'<span class="dim">none</span>'}

function vOverview(V){
  var tot={critical:0,high:0,medium:0,low:0,info:0},ports={},tech={},codes={},tmpl={},web=0,withPorts=0,nres=0;
  V.forEach(function(h){SEV.forEach(function(s){tot[s]+=h._sev[s]});if(h.http.length)web++;if(h._ports.length)withPorts++;if(h._res)nres++;
    h._ports.forEach(function(p){ports[p]=(ports[p]||0)+1});
    h.http.forEach(function(x){codes[x.status]=(codes[x.status]||0)+1;(x.tech||[]).forEach(function(t){tech[t]=(tech[t]||0)+1})});
    h.findings.forEach(function(f){var k=f.severity+'|'+f.id+'|'+f.name;tmpl[k]=(tmpl[k]||0)+1})});
  var h='<div class="win"><h3>Scope &amp; filters applied</h3><div class="wb"><div class="tiles">'+
    '<div class="tile"><b>'+V.length+'</b><span>hosts shown / '+D.hosts.length+'</span></div>'+
    '<div class="tile"><b>'+withPorts+'</b><span>with open ports</span></div><div class="tile"><b>'+web+'</b><span>with web</span></div>'+
    SEV.map(function(s){return '<div class="tile clk" data-sevf="'+s+'"><b style="color:var(--'+s+')">'+tot[s]+'</b><span>'+s+'</span></div>'}).join('')+'</div>'+
    '<p class="dim">Targets: <span class="mono">'+esc(D.meta.targets)+'</span> · all tiles, bars and tables follow the filters above. Click a severity tile, port or technology to filter.</p></div></div>';
  var alerts=[];
  D.dns.forEach(function(d){d.issues.forEach(function(i){if(i.level==='high')alerts.push(d.domain+': '+i.text)})});
  var dang=D.hosts.filter(function(x){return x.dangling}).length;if(dang)alerts.push(dang+' dangling CNAME host(s) — takeover candidates (see Findings / host pages)');
  if(alerts.length)h+='<div class="win"><h3>⚠ Attention</h3><div class="wb">'+alerts.map(function(a){return '<div>• '+esc(a)+'</div>'}).join('')+'</div></div>';
  h+='<div class="cols"><div class="win"><h3>Top open ports (hosts)</h3><div class="wb">'+bars(topN(ports,15),function(k){return 'class="chip clk" data-port="'+esc(k)+'"'})+'</div></div>'+
     '<div class="win"><h3>Technologies</h3><div class="wb">'+bars(topN(tech,15),function(k){return 'class="chip clk" data-tech="'+esc(k)+'"'})+'</div></div>'+
     '<div class="win"><h3>HTTP status codes</h3><div class="wb">'+bars(topN(codes,10))+'</div></div></div>';
  var tl=topN(tmpl,15).map(function(x){var p=x[0].split('|');return '<tr class="row" data-fq="'+esc(p[1])+'"><td>'+sevBadge(p[0])+'</td><td>'+esc(p[2])+'</td><td class="mono">'+esc(p[1])+'</td><td>'+x[1]+' host(s)</td></tr>'}).join('');
  h+='<div class="win"><h3>Most common findings (click to list affected hosts)</h3><div class="wb"><table>'+(tl||'<tr><td class="dim">no findings</td></tr>')+'</table></div></div>';
  return h;
}
function th(k,l){return '<th data-sort="'+k+'">'+l+(S.sort===k?(S.dir>0?' ▲':' ▼'):'')+'</th>'}
function vHosts(V){
  var rows=lim(V,2000).map(function(h){
    return '<tr class="row" data-host="'+esc(h.host)+'"><td>'+esc(h.host)+(h.ip_only?' '+chip('IP'):'')+(h.wildcard?' '+chip('wildcard'):'')+(h.dangling?' '+chip('dangling','bad'):'')+'</td><td class="mono">'+esc(h.ips.slice(0,3).join(', '))+'</td><td>'+
      esc(lim(h._ports.slice().sort(function(a,b){return a-b}),12).join(', '))+(h._ports.length>12?' …':'')+'</td><td>'+h.http.length+'</td>'+sevCells(h)+'</tr>'}).join('');
  return '<div class="win"><h3>Hosts ('+V.length+')</h3><div class="wb"><div class="scroll" style="max-height:75vh"><table><thead><tr>'+th('host','Host')+th('ips','IPs')+th('ports','Open ports')+th('web','Web')+
    SEV.map(function(s){return '<th><span class="sev '+s+'">'+s.slice(0,4)+'</span></th>'}).join('')+'</tr></thead><tbody>'+rows+'</tbody></table></div></div></div>';
}
function findRows(V){
  var rows=[],fq=S.fq.toLowerCase();
  V.forEach(function(h){h.findings.forEach(function(f){
    if(S.fsev&&f.severity!==S.fsev)return;
    if(fq&&(f.id+' '+f.name+' '+(f.tags||[]).join(' ')+' '+f.matched).toLowerCase().indexOf(fq)<0)return;
    rows.push([h,f])})});
  rows.sort(function(a,b){return SEV.indexOf(a[1].severity)-SEV.indexOf(b[1].severity)||(a[0].host<b[0].host?-1:1)});
  return rows;
}
function vFindings(V){
  var rows=findRows(V);
  var body=lim(rows,2500).map(function(r){var h=r[0],f=r[1];
    return '<tr class="row" data-host="'+esc(h.host)+'"><td>'+sevBadge(f.severity)+'</td><td>'+esc(h.host)+'</td><td>'+esc(f.name)+'<div class="mono dim">'+esc(f.id)+'</div></td><td class="mono">'+esc(f.matched)+'</td><td>'+(f.tags||[]).slice(0,6).map(function(t){return chip(t)}).join('')+'</td></tr>'}).join('');
  return '<div class="win"><h3>Findings across the '+V.length+' filtered host(s) — '+rows.length+' shown</h3><div class="wb">'+
    '<p><select id="fsev"><option value="">all severities</option>'+SEV.map(function(s){return '<option value="'+s+'"'+(S.fsev===s?' selected':'')+'>'+s+'</option>'}).join('')+'</select> '+
    '<input id="fq" type="text" class="w1" placeholder="filter template / name / tag" value="'+esc(S.fq)+'"></p>'+
    '<div class="scroll" style="max-height:72vh"><table><thead><tr><th>Sev</th><th>Host</th><th>Finding</th><th>Matched at</th><th>Tags</th></tr></thead><tbody>'+(body||'<tr><td colspan=5 class="dim">no findings</td></tr>')+'</tbody></table></div></div></div>';
}
function vDns(){
  var h='';
  D.dns.forEach(function(d){
    h+='<div class="win"><h3>'+esc(d.domain)+'</h3><div class="wb">'+
      (d.issues.length?d.issues.map(function(i){return '<div>'+sevBadge(i.level)+' '+esc(i.text)+'</div>'}).join(''):'<span class="dim">no posture issues detected</span>')+
      '<details><summary>Records</summary><table>'+Object.keys(d.records).map(function(t){return '<tr><td>'+esc(t)+'</td><td class="mono">'+d.records[t].map(esc).join('<br>')+'</td></tr>'}).join('')+'</table></details>'+
      (d.axfr.length?'<details open><summary>Zone transfer attempts</summary><table>'+d.axfr.map(function(a){return '<tr><td>'+esc(a.ns)+'</td><td>'+(a.status==='VULNERABLE'?chip('VULNERABLE','bad'):chip(a.status))+'</td><td>'+esc(a.records)+' records</td></tr>'}).join('')+'</table></details>':'')+'</div></div>';
  });
  var dg=D.hosts.filter(function(x){return x.cname.length});
  if(dg.length)h+='<div class="win"><h3>CNAME sweep (dangling / takeover-prone targets first)</h3><div class="wb"><div class="scroll"><table><thead><tr><th>Host</th><th>CNAME</th><th>Resolves</th><th>Provider match</th></tr></thead><tbody>'+
    dg.map(function(x){return x.cname.map(function(c){return {h:x.host,c:c}})}).reduce(function(a,b){return a.concat(b)},[])
    .sort(function(a,b){return (a.c.resolves==='no'?0:a.c.provider?1:2)-(b.c.resolves==='no'?0:b.c.provider?1:2)}).slice(0,1500)
    .map(function(r){return '<tr class="row" data-host="'+esc(r.h)+'"><td>'+esc(r.h)+'</td><td class="mono">'+esc(r.c.target)+'</td><td>'+(r.c.resolves==='no'?chip('NO — dangling','bad'):chip('yes','ok'))+'</td><td>'+esc(r.c.provider)+'</td></tr>'}).join('')+'</tbody></table></div></div></div>';
  return h||'<div class="win"><h3>DNS</h3><div class="wb dim">No DNS posture data (stage 3 module dnsposture not run, or dig missing).</div></div>';
}
function vTimings(){
  var m=D.meta;
  return '<div class="win"><h3>Run</h3><div class="wb"><p>Run <b>'+esc(m.run)+'</b> · wall clock <b>'+esc(m.wall)+'</b> · generated '+esc(m.generated)+'</p>'+
   '<p>Resume: <span class="mono">bash '+esc(m.script)+' --resume '+esc(m.run_dir)+'</span></p>'+
   '<table><thead><tr><th>Stage</th><th>Name</th><th>Duration</th></tr></thead><tbody>'+D.timings.map(function(t){return '<tr><td>'+esc(t[0])+'</td><td>'+esc(t[1])+'</td><td>'+esc(t[2])+'</td></tr>'}).join('')+'</tbody></table>'+
   (D.unscanned.length?'<h4>Targets NOT fully processed</h4><table>'+D.unscanned.map(function(u){return '<tr><td class="mono">'+esc(u[0])+'</td><td>'+esc(u[1])+' target(s)</td></tr>'}).join('')+'</table>':'')+
   '<h4>Counts</h4><div class="tiles">'+Object.keys(m.counts).map(function(k){return '<div class="tile"><b>'+esc(m.counts[k])+'</b><span>'+esc(k)+'</span></div>'}).join('')+'</div></div></div>';
}
function sec(title,n,body,open){return '<details'+(open?' open':'')+' class="win"><summary>'+title+' <span class="dim" style="color:#f3cdee">('+n+')</span></summary><div class="wb">'+body+'</div></details>'}
function vHost(){
  var h=BYHOST[S.host];if(!h)return '<div class="win"><div class="wb">Host not found.</div></div>';
  var o='<div class="win"><h3>'+esc(h.host)+'</h3><div class="wb"><p>'+(h.ips.length?'IPs: <span class="mono">'+esc(h.ips.join(', '))+'</span>':'<span class="dim">does not resolve</span>')+
   (h.ptr.length?' · PTR: <span class="mono">'+esc(h.ptr.join(', '))+'</span>':'')+'</p><p>'+(h.ip_only?chip('IP-only entry'):'')+(h.wildcard?chip('wildcard DNS'):'')+(h.dangling?chip('dangling CNAME','bad'):'')+
   SEV.filter(function(s){return h._sev[s]}).map(function(s){return sevBadge(s)+' ×'+h._sev[s]+' '}).join('')+'</p>'+
   (h.related.length?'<p class="dim">Other hostnames on the same IP(s): '+lim(h.related,25).map(function(r){return '<span class="chip clk" data-host="'+esc(r)+'">'+esc(r)+'</span>'}).join('')+(h.related.length>25?' …':'')+'</p>':'')+'</div></div>';
  var f=h.findings.slice().sort(function(a,b){return SEV.indexOf(a.severity)-SEV.indexOf(b.severity)});
  o+=sec('Findings',f.length,f.map(function(x){return '<div class="find">'+sevBadge(x.severity)+' <b>'+esc(x.name)+'</b> <span class="mono dim">'+esc(x.id)+'</span><div class="mono">'+link(x.matched)+'</div>'+
    ((x.tags||[]).length?'<div>'+x.tags.slice(0,10).map(function(t){return chip(t)}).join('')+'</div>':'')+(x.description?'<div>'+esc(x.description)+'</div>':'')+
    ((x.extracted||[]).length?'<div class="mono">extracted: '+esc(x.extracted.join(' | '))+'</div>':'')+
    ((x.refs||[]).length?'<div>'+x.refs.map(function(r){return '<div class="mono">'+link(r)+'</div>'}).join('')+'</div>':'')+
    (x.curl?'<details><summary>reproduce (curl)</summary><pre>'+esc(x.curl)+'</pre></details>':'')+'</div>'}).join('')||'<span class="dim">none</span>',true);
  var pk=Object.keys(h.ports).sort(function(a,b){return parseInt(a)-parseInt(b)});
  o+=sec('Ports &amp; services',pk.length,pk.length?'<table><thead><tr><th>Port</th><th>Service</th><th>Version / banner</th><th>Scripts</th></tr></thead><tbody>'+pk.map(function(k){var p=h.ports[k];
    return '<tr><td class="mono">'+esc(k)+'</td><td>'+esc(p.service)+'</td><td>'+esc(p.version)+'</td><td>'+(p.scripts?'<details><summary>nmap scripts</summary><pre>'+esc(p.scripts)+'</pre></details>':'')+'</td></tr>'}).join('')+'</tbody></table>':'<span class="dim">no open ports recorded</span>',true);
  o+=sec('Web',h.http.length,h.http.length?'<div class="scroll"><table><thead><tr><th>URL</th><th>Status</th><th>Title</th><th>Tech</th><th>Server / CDN</th><th>Redirect</th></tr></thead><tbody>'+h.http.map(function(x){
    return '<tr><td class="mono">'+link(x.url)+'</td><td>'+esc(x.status)+'</td><td>'+esc(x.title)+'</td><td>'+(x.tech||[]).map(function(t){return chip(t)}).join('')+'</td><td>'+esc([x.server,x.cdn].filter(Boolean).join(' / '))+'</td><td class="mono">'+esc(x.location)+'</td></tr>'}).join('')+'</tbody></table></div>':'<span class="dim">no HTTP responses</span>',true);
  var shots=h.http.filter(function(x){return x.shot});
  if(shots.length)o+=sec('Screenshots',shots.length,'<div class="shots">'+shots.map(function(x){return '<figure><a href="'+esc(x.shot)+'" target="_blank" rel="noopener"><img loading="lazy" src="'+esc(x.shot)+'" alt=""></a><figcaption>'+esc(x.url)+'</figcaption></figure>'}).join('')+'</div>',true);
  o+=sec('TLS',h.tls.length,h.tls.length?'<div class="scroll"><table><thead><tr><th>Endpoint</th><th>Version</th><th>Subject CN</th><th>SANs</th><th>Issuer</th><th>Expires</th><th>Flags</th></tr></thead><tbody>'+h.tls.map(function(t){
    return '<tr><td class="mono">'+esc(t.endpoint)+'</td><td>'+esc(t.version)+'</td><td>'+esc(t.cn)+'</td><td>'+(t.sans.length?'<details><summary>'+t.sans.length+' name(s)</summary><div class="mono">'+t.sans.map(esc).join('<br>')+'</div></details>':'')+'</td><td>'+esc(t.issuer)+'</td><td>'+esc(t.not_after)+'</td><td>'+
    t.flags.map(function(x){return chip(x,'bad')}).join('')+'</td></tr>'}).join('')+'</tbody></table></div>':'<span class="dim">no TLS data</span>',false);
  if(h.cname.length)o+=sec('CNAME',h.cname.length,'<table>'+h.cname.map(function(c){return '<tr><td class="mono">'+esc(c.target)+'</td><td>'+(c.resolves==='no'?chip('dangling','bad'):chip('resolves','ok'))+'</td><td>'+esc(c.provider)+'</td></tr>'}).join('')+'</table>',true);
  var u=h.urls;
  o+=sec('URLs (archive / crawl / content discovery)',u.archive_count+u.crawled_count+u.ffuf.length,
    '<p class="dim">'+u.archive_count+' archived URLs ('+u.js+' JS, '+u.params+' parameterised) · '+u.crawled_count+' crawled links · '+u.ffuf.length+' ffuf hits. Lists are truncated here; full files are in 5_http/ and 7_archive/.</p>'+
    (u.ffuf.length?'<details open><summary>ffuf hits</summary><pre>'+esc(u.ffuf.join('\n'))+'</pre></details>':'')+
    (u.interesting.length?'<details><summary>interesting archived URLs ('+u.interesting.length+')</summary><pre>'+esc(u.interesting.join('\n'))+'</pre></details>':'')+
    (u.crawled.length?'<details><summary>crawled links ('+u.crawled.length+' shown)</summary><pre>'+esc(u.crawled.join('\n'))+'</pre></details>':'')+
    (u.archive.length?'<details><summary>archived URL sample ('+u.archive.length+' shown)</summary><pre>'+esc(u.archive.join('\n'))+'</pre></details>':''),false);
  return o;
}
function render(){
  var V=vis();renderSidebar(V);tabs();var v=$('view');
  if(S.view==='host'&&!S.host)S.view='overview';
  v.innerHTML=S.view==='overview'?vOverview(V):S.view==='hosts'?vHosts(V):S.view==='findings'?vFindings(V):S.view==='dns'?vDns():S.view==='timings'?vTimings():vHost();
  $('foot').textContent='♡ '+D.meta.script+' · run '+D.meta.run;$('foot2').textContent='generated '+D.meta.generated;
  var fs=$('fsev');if(fs)fs.onchange=function(){S.fsev=fs.value;render()};
  var fq=$('fq');if(fq)fq.oninput=function(){S.fq=fq.value;var p=fq.selectionStart;render();var n=$('fq');if(n){n.focus();n.setSelectionRange(p,p)}};
}
function pick(h){S.host=h;S.view='host';try{history.replaceState(null,'','#h='+encodeURIComponent(h))}catch(e){}render();$('view').scrollTop=0;document.querySelector('.content').scrollTop=0}
function dl(name,text){var a=document.createElement('a');a.href=URL.createObjectURL(new Blob([text],{type:'text/plain'}));a.download=name;document.body.appendChild(a);a.click();setTimeout(function(){URL.revokeObjectURL(a.href);a.remove()},500)}
function csvq(s){return '"'+String(s==null?'':s).replace(/"/g,'""')+'"'}
document.addEventListener('click',function(e){
  var t=e.target.closest('[data-host],[data-tab],[data-sort],[data-port],[data-tech],[data-sevf],[data-fq]');if(!t)return;
  if(t.dataset.host)return pick(t.dataset.host);
  if(t.dataset.tab){S.view=t.dataset.tab;return render()}
  if(t.dataset.sort){var k=t.dataset.sort;if(S.sort===k)S.dir*=-1;else{S.sort=k;S.dir=-1}return render()}
  if(t.dataset.port){S.port=t.dataset.port;$('port').value=S.port;return render()}
  if(t.dataset.tech){S.tech=t.dataset.tech;$('tech').value=S.tech;return render()}
  if(t.dataset.sevf){S.sev=t.dataset.sevf;$('sev').value=S.sev;S.view='findings';S.fsev=S.sev;return render()}
  if(t.dataset.fq){S.fq=t.dataset.fq;S.view='findings';return render()}
});
['q','port','tech'].forEach(function(i){$(i).oninput=function(){S[i]=this.value;render()}});
$('sev').onchange=function(){S.sev=this.value;render()};
['hasF','hasW','resOnly','hideIP'].forEach(function(i){$(i).onchange=function(){S[i]=this.checked;render()}});
$('reset').onclick=function(){S.q=S.port=S.tech=S.sev=S.fq=S.fsev='';S.hasF=S.hasW=S.hideIP=false;S.resOnly=true;
  ['q','port','tech','sev'].forEach(function(i){$(i).value=''});['hasF','hasW','hideIP'].forEach(function(i){$(i).checked=false});$('resOnly').checked=true;render()};
$('copyh').onclick=function(){var t=vis().map(function(h){return h.host}).join('\n');
  if(navigator.clipboard)navigator.clipboard.writeText(t).then(function(){$('copyh').textContent='copied ✓';setTimeout(function(){$('copyh').textContent='copy hosts'},1200)},function(){dl('hosts.txt',t)});else dl('hosts.txt',t)};
$('dlh').onclick=function(){dl('hosts.txt',vis().map(function(h){return h.host}).join('\n'))};
$('dlf').onclick=function(){var r=['host,severity,template,name,matched_at,tags'];findRows(vis()).forEach(function(x){r.push([x[0].host,x[1].severity,x[1].id,x[1].name,x[1].matched,(x[1].tags||[]).join('|')].map(csvq).join(','))});dl('findings_filtered.csv',r.join('\n'))};
$('ttl').textContent='♡ recon-report.exe — '+D.meta.run;$('ttl2').textContent=D.hosts.length+' hosts';
var m=/#h=(.+)$/.exec(location.hash);if(m&&BYHOST[decodeURIComponent(m[1])]){S.host=decodeURIComponent(m[1]);S.view='host'}
render();
})();
</script>
</body>
</html>
'''

CMDS = {
    'crtsh-names': c_crtsh_names, 'dnsx-hostip': c_dnsx_hostip, 'dnsx-cname': c_dnsx_cname, 'dnsx-ptr': c_dnsx_ptr,
    'exclude-csv': c_exclude_csv, 'map-hostports': c_map_hostports, 'ipports-split': c_ipports_split,
    'tls-names': c_tls_names, 'httpx-clean': c_httpx_clean, 'httpx-live': c_httpx_live,
    'httpx-wildcard-filter': c_httpx_wildcard_filter, 'httpx-covered': c_httpx_covered, 'net-targets': c_net_targets,
    'live-roots': c_live_roots, 'ffuf-flat': c_ffuf_flat, 'nuclei-summary': c_nuclei_summary, 'scope-urls': c_scope_urls,
    'noise-clusters': c_noise_clusters, 'preview': c_preview,
    'report': cmd_report,
}

if __name__ == '__main__':
    if len(sys.argv) < 2 or sys.argv[1] not in CMDS:
        sys.stderr.write('squiz helper: unknown command %r\n' % (sys.argv[1:2],))
        sys.exit(2)
    CMDS[sys.argv[1]](sys.argv[2:])
PYEOF
}

# ───────────────────────────── Stage 1 ───────────────────────────────────────
# Cloud/PaaS zones can return thousands of machine-generated names
# (tr44823.centralus1-a.worker.database.windows.net). They drown the candidate list
# and make every later stage crawl. Cluster them, show the clusters, and let the
# user keep / drop / sample / review. Nothing is lost: dropped names stay in
# noise_subdomains.txt (and in the TUI pool, CTRL-A adds them back).
handle_noise() {
  local noise="$P_DISC/noise_subdomains.txt" clusters="$P_DISC/noise_clusters.tsv" map="$P_DISC/noise_map.tsv"
  local mode="$NOISE_MODE" total n ncl choice keepf c
  : > "$noise"; : > "$clusters"; : > "$map"
  [[ "${#DOMAINS[@]}" -gt 0 && -s "$F_SUBS" ]] || return 0
  py noise-clusters "$F_SUBS" "$RUN_DIR/.scope_domains.txt" "$NOISE_THRESHOLD" "$clusters" "$noise" "$map"
  [[ -s "$noise" ]] || return 0
  total="$(count_lines "$F_SUBS")"; n="$(count_lines "$noise")"; ncl="$(count_lines "$clusters")"
  warn "$n of $total discovered names look machine-generated, in $ncl cluster(s) of >= $NOISE_THRESHOLD hosts:"
  head -n 8 "$clusters" | awk -F'\t' '{printf "      %6d  %s   e.g. %s\n", $2, $1, $3}'
  [[ "$ncl" -gt 8 ]] && info "…and $((ncl - 8)) more cluster(s): $clusters"
  if [[ "$mode" == "ask" ]]; then
    if can_ask; then
      set_active_candidates "$F_SUBS" "$noise"
      choice="$(ask "Generated names: [k]eep all / [d]rop all / [s]ample $NOISE_SAMPLE per cluster / [r]eview each cluster" "s")"
      case "$choice" in [Kk]*) mode=keep ;; [Dd]*) mode=drop ;; [Rr]*) mode=review ;; *) mode=sample ;; esac
    else
      mode="sample"; info "Unattended run — keeping $NOISE_SAMPLE sample(s) per generated cluster (use --noise keep|drop to change)."
    fi
  fi
  keepf="$(mktemp)"; : > "$keepf"
  case "$mode" in
    keep) cut -f1 "$map" > "$keepf" ;;
    drop) : ;;
    review)
      while IFS=$'\t' read -r -u 3 c cnt ex; do
        [[ -z "$c" ]] && continue
        if confirm "Keep the $cnt host(s) under  $c  (e.g. $ex)?" n; then awk -F'\t' -v c="$c" '$2==c {print $1}' "$map" >> "$keepf"
        else awk -F'\t' -v c="$c" -v k="$NOISE_SAMPLE" '$2==c {i++; if (i<=k) print $1}' "$map" >> "$keepf"; fi
      done 3< "$clusters" ;;
    *) awk -F'\t' -v k="$NOISE_SAMPLE" '{n[$2]++; if (n[$2] <= k) print $1}' "$map" > "$keepf" ;;
  esac
  # remove every clustered name, then add back what was chosen
  grep -vxFf "$noise" "$F_SUBS" > "$F_SUBS.tmp" 2>/dev/null || true
  cat "$keepf" >> "$F_SUBS.tmp"
  sort -u "$F_SUBS.tmp" -o "$F_SUBS"; rm -f "$F_SUBS.tmp"
  ok "Generated-name handling ($mode): kept $(sort -u "$keepf" | wc -l | tr -d ' ') of $n, $(count_lines "$F_SUBS") hosts remain. Full list: $noise"
  rm -f "$keepf"
  update_manifest noise_mode "$mode"
}

run_stage1() {
  section "STAGE 1 — Subdomain asset discovery"
  stage_skip_reset
  : > "$F_SUBS"
  if [[ "${#DOMAINS[@]}" -eq 0 ]]; then
    warn "No domains provided — skipping subdomain discovery."
    return
  fi
  local domains_file="$P_DISC/input_domains.txt"
  printf '%s\n' "${DOMAINS[@]}" > "$domains_file"
  # The targets themselves are always candidates (v6 forgot them).
  cat "$domains_file" >> "$F_SUBS"
  local rc=0 domain idx total_d="${#DOMAINS[@]}"
  local -a duc=()

  # ── subfinder ─────────────────────────────────────────────────────────────
  if tool_ready subfinder subfinder "Run subfinder for passive subdomain enumeration?"; then
    duc=( $(fa subfinder -duc) $(fa subfinder -max-time 10) $(fa subfinder -timeout 30) )
    SPIN_WATCH="$P_DISC/subfinder.txt"; SPIN_WATCH_LABEL="subdomains"; SPIN_TIMEOUT="$SUBFINDER_TIMEOUT"
    run_spinner "subfinder" "$P_DISC/subfinder.log" \
      subfinder -dL "$domains_file" -all -silent "${duc[@]}" -o "$P_DISC/subfinder.txt"
    cat "$P_DISC/subfinder.txt" 2>/dev/null >> "$F_SUBS" || true
  else
    warn "Skipping subfinder"
  fi

  # ── crt.sh (certificate transparency; needs only curl) ────────────────────
  if tool_ready crtsh curl "Query crt.sh certificate transparency logs?"; then
    : > "$P_DISC/crtsh.txt"
    idx=0
    for domain in "${DOMAINS[@]}"; do
      idx=$((idx + 1))
      SPIN_PROGRESS="domain $idx/$total_d: $domain"; SPIN_TIMEOUT="$CRTSH_TIMEOUT"
      run_spinner "crt.sh" "$P_DISC/crtsh_${domain}.log" \
        curl -sS --fail --max-time 100 --connect-timeout 10 --retry 2 --retry-delay 3 -A 'Mozilla/5.0' \
          -o "$P_DISC/crtsh_${domain}.json" "https://crt.sh/?q=%25.${domain}&output=json"
      rc=$?
      if [[ "$rc" -eq 0 && -s "$P_DISC/crtsh_${domain}.json" ]]; then
        py crtsh-names "$P_DISC/crtsh_${domain}.json" >> "$P_DISC/crtsh.txt" || true
      else
        warn "crt.sh gave nothing for $domain (it is often rate-limited/slow) — continuing."
      fi
      [[ "$rc" -eq 131 ]] && break
    done
    cat "$P_DISC/crtsh.txt" >> "$F_SUBS"
    ok "crt.sh contributed $(count_lines "$P_DISC/crtsh.txt") name(s)"
  else
    warn "Skipping crt.sh"
  fi

  # ── assetfinder ───────────────────────────────────────────────────────────
  if tool_ready assetfinder assetfinder "Run assetfinder for additional passive discovery?"; then
    : > "$P_DISC/assetfinder.txt"
    idx=0
    for domain in "${DOMAINS[@]}"; do
      idx=$((idx + 1))
      SPIN_PROGRESS="domain $idx/$total_d: $domain"
      SPIN_WATCH="$P_DISC/assetfinder_${domain}.txt"; SPIN_WATCH_LABEL="subdomains"; SPIN_TIMEOUT=600
      run_spinner "assetfinder" "$P_DISC/assetfinder_${domain}.txt" assetfinder --subs-only "$domain"
      rc=$?
      cat "$P_DISC/assetfinder_${domain}.txt" 2>/dev/null >> "$P_DISC/assetfinder.txt" || true
      [[ "$rc" -eq 131 ]] && break
    done
    sort -u "$P_DISC/assetfinder.txt" -o "$P_DISC/assetfinder.txt" 2>/dev/null || true
    sanitize_host_list "$P_DISC/assetfinder.txt"
    ok "assetfinder ($(count_lines "$P_DISC/assetfinder.txt") names)"
    cat "$P_DISC/assetfinder.txt" >> "$F_SUBS"
  else
    warn "Skipping assetfinder"
  fi

  # ── amass (optional; only with -m amass or an interactive 'y') ────────────
  if tool_ready amass amass "Run amass passive enumeration (slow, optional)?" n; then
    : > "$P_DISC/amass.txt"
    idx=0
    for domain in "${DOMAINS[@]}"; do
      idx=$((idx + 1))
      SPIN_PROGRESS="domain $idx/$total_d: $domain"
      SPIN_WATCH="$P_DISC/amass_${domain}.txt"; SPIN_WATCH_LABEL="names"; SPIN_TIMEOUT="$AMASS_TIMEOUT"
      run_spinner "amass passive" "$P_DISC/amass_${domain}.log" \
        amass enum -passive -d "$domain" -timeout 10 -nocolor -o "$P_DISC/amass_${domain}.txt"
      rc=$?
      cat "$P_DISC/amass_${domain}.txt" 2>/dev/null >> "$P_DISC/amass.txt" || true
      [[ "$rc" -eq 131 ]] && break
    done
    sanitize_host_list "$P_DISC/amass.txt"
    cat "$P_DISC/amass.txt" >> "$F_SUBS"
  fi

  # ── shuffledns ────────────────────────────────────────────────────────────
  if tool_ready shuffledns shuffledns "Run shuffledns active DNS brute force?"; then
    local wordlist resolver_file
    wordlist="$(ask "Path to subdomain wordlist" "$WORDLIST_DEFAULT")"
    resolver_file="$RESOLVERS_DEFAULT"
    [[ -z "$resolver_file" ]] && resolver_file="$(ask "Path to resolver list" "$HOME/resolvers.txt")"
    if [[ -f "$wordlist" && -f "$resolver_file" ]] && have massdns; then
      : > "$P_DISC/shuffledns.txt"
      idx=0
      for domain in "${DOMAINS[@]}"; do
        idx=$((idx + 1))
        SPIN_PROGRESS="domain $idx/$total_d: $domain"
        SPIN_WATCH="$P_DISC/shuffledns_${domain}.txt"; SPIN_WATCH_LABEL="hits"; SPIN_TIMEOUT="$SHUFFLEDNS_TIMEOUT"
        run_spinner "shuffledns bruteforce" "$P_DISC/shuffledns_${domain}.log" \
          shuffledns -d "$domain" -w "$wordlist" -r "$resolver_file" -mode bruteforce -silent \
            -o "$P_DISC/shuffledns_${domain}.txt"
        rc=$?
        cat "$P_DISC/shuffledns_${domain}.txt" 2>/dev/null >> "$P_DISC/shuffledns.txt" || true
        [[ "$rc" -eq 131 ]] && break
      done
      sort -u "$P_DISC/shuffledns.txt" -o "$P_DISC/shuffledns.txt"
      cat "$P_DISC/shuffledns.txt" >> "$F_SUBS"
      ok "shuffledns found $(count_lines "$P_DISC/shuffledns.txt") active candidates"
    else
      warn "shuffledns needs a wordlist, a resolver list and massdns; skipping."
    fi
  else
    warn "Skipping shuffledns"
  fi

  # ── puredns ───────────────────────────────────────────────────────────────
  if tool_ready puredns puredns "Run DNS brute force with puredns?"; then
    local wordlist2 puredns_resolvers
    wordlist2="$(ask "Path to subdomain wordlist" "$WORDLIST_DEFAULT")"
    puredns_resolvers="$RESOLVERS_DEFAULT"
    if [[ -z "$puredns_resolvers" || ! -f "$puredns_resolvers" ]]; then
      puredns_resolvers="$(ask "Path to resolver list for puredns" "$HOME/.config/puredns/resolvers.txt")"
    fi
    if [[ -f "$wordlist2" && -f "$puredns_resolvers" ]]; then
      : > "$P_DISC/bruteforce.txt"
      idx=0
      for domain in "${DOMAINS[@]}"; do
        idx=$((idx + 1))
        SPIN_PROGRESS="domain $idx/$total_d: $domain"
        SPIN_WATCH="$P_DISC/puredns_${domain}.txt"; SPIN_WATCH_LABEL="hosts"; SPIN_TIMEOUT="$PUREDNS_TIMEOUT"
        # Results go to -w (a clean file). v6 scraped the .log, i.e. stderr noise too.
        run_spinner "puredns bruteforce" "$P_DISC/puredns_${domain}.log" \
          puredns bruteforce "$wordlist2" "$domain" -q -r "$puredns_resolvers" -w "$P_DISC/puredns_${domain}.txt"
        rc=$?
        cat "$P_DISC/puredns_${domain}.txt" 2>/dev/null >> "$P_DISC/bruteforce.txt" || true
        [[ "$rc" -eq 131 ]] && break
      done
      cat "$P_DISC/bruteforce.txt" >> "$F_SUBS"
    else
      warn "puredns needs an existing wordlist and resolver list — skipping."
    fi
  else
    warn "Skipping puredns"
  fi

  # ── recursive DNS expansion ───────────────────────────────────────────────
  if [[ -s "$F_SUBS" ]] && tool_ready recursive-dns dnsx "Run recursive DNS expansion pass?"; then
    local prefixes=(dev staging stage api test uat qa admin internal vpn beta preprod)
    local recur_in="$P_DISC/recursive_candidates.txt" h p
    sort -u "$F_SUBS" | head -n 500 | while read -r h; do
      [[ -z "$h" ]] && continue
      for p in "${prefixes[@]}"; do echo "${p}.${h}"; done
    done > "$recur_in"
    # plain dnsx output = the hostnames that resolved, one per line (no -resp!)
    run_chunked "dnsx recursive-expansion" "$recur_in" "$P_DISC/recursive_resolved.txt" "$DNSX_CHUNK" "$DNSX_TIMEOUT" "resolved" 0 -- \
      dnsx -l @IN@ -silent -no-color -r "$DNSX_RESOLVERS" -o @OUT@ $(fa dnsx -duc)
    cat "$P_DISC/recursive_resolved.txt" 2>/dev/null >> "$F_SUBS" || true
  else
    warn "Skipping recursive DNS expansion pass"
  fi

  sanitize_host_list "$F_SUBS"
  filter_in_scope "$F_SUBS"
  apply_exclusions "$F_SUBS"
  handle_noise
  { echo "host"; awk 'NF{ gsub(/"/, "\"\"", $0); print "\"" $0 "\"" }' "$F_SUBS"; } > "$P_DISC/assets.csv"
  ok "Stage 1 combined total: $(count_lines "$F_SUBS") unique in-scope hosts"
  set_active_candidates "$F_SUBS" "$P_DISC/noise_subdomains.txt"
}

# ───────────────────────────── Stage 2 ───────────────────────────────────────
run_stage2() {
  section "STAGE 2 — Permutation generation (alterx)"
  stage_skip_reset
  : > "$F_PERMS"
  if [[ ! -s "$F_SUBS" ]]; then
    warn "No stage 1 output to permute — skipping stage 2."
    return
  fi
  tool_ready alterx alterx "Generate permutations with alterx?" || { warn "Skipping alterx"; return; }
  # Unbounded permutation output (millions of names) is what wedges dnsx later.
  local alterx_in="$P_PERM/alterx_input.txt"
  sort -u "$F_SUBS" | head -n "$ALTERX_MAX_INPUT" > "$alterx_in"
  [[ "$(count_lines "$F_SUBS")" -gt "$ALTERX_MAX_INPUT" ]] &&
    warn "alterx input capped to the first $ALTERX_MAX_INPUT of $(count_lines "$F_SUBS") hosts."
  SPIN_WATCH="$F_PERMS"; SPIN_WATCH_LABEL="permutations"; SPIN_TIMEOUT=1800
  run_spinner "alterx" "$P_PERM/alterx.log" \
    alterx -l "$alterx_in" -silent $(fa alterx -limit "$ALTERX_LIMIT") -o "$F_PERMS"
  sanitize_host_list "$F_PERMS"
  filter_in_scope "$F_PERMS"
  ok "alterx generated $(count_lines "$F_PERMS") candidate permutations (limit $ALTERX_LIMIT)"
  set_active_candidates "$F_PERMS"
}

# ───────────────────────────── Stage 3 ───────────────────────────────────────
# Provider fingerprints for CNAME targets that are takeover-prone. Dots are [.]
# so the pattern survives awk -v escape processing.
TAKEOVER_RE='(s3[.-][a-z0-9.-]*amazonaws[.]com|[.]s3[.]amazonaws[.]com|elasticbeanstalk[.]com|cloudfront[.]net|github[.]io|githubusercontent[.]com|herokuapp[.]com|herokudns[.]com|azurewebsites[.]net|cloudapp[.]net|cloudapp[.]azure[.]com|trafficmanager[.]net|blob[.]core[.]windows[.]net|azureedge[.]net|azurefd[.]net|netlify[.](app|com)|vercel[.]app|pages[.]dev|fastly[.]net|wpengine[.]com|zendesk[.]com|helpscoutdocs[.]com|ghost[.]io|surge[.]sh|bitbucket[.]io|readme[.]io|statuspage[.]io|uservoice[.]com|unbouncepages[.]com|myshopify[.]com|tumblr[.]com|webflow[.]io|pantheonsite[.]io|cargocollective[.]com|freshdesk[.]com|strikingly[.]com|fly[.]dev|smugmug[.]com|teamwork[.]com|thinkific[.]com|squarespace[.]com|firebaseapp[.]com|appspot[.]com|mashery[.]com)'

# Email/DNS posture: records, SPF/DMARC/DKIM/MTA-STS presence, and zone-transfer
# attempts against every authoritative NS. Interpretation happens in the report.
run_dns_posture() {
  local rec="$P_RES/dns_records.tsv" axfr="$P_RES/axfr_results.tsv"
  : > "$rec"; : > "$axfr"
  if ! have dig; then warn "dig not installed — skipping DNS posture checks."; return; fi
  local -a doms=()
  local d t sel ns out status n v
  while IFS= read -r d; do [[ -n "$d" ]] && doms+=("$d"); done < <(
    { for d in "${DOMAINS[@]}"; do echo "$d"; base_domain_of "$d"; done; } | sort -u)
  [[ "${#doms[@]}" -gt 0 ]] || return
  info "DNS posture: ${#doms[@]} domain(s) — records, SPF/DMARC/DKIM, zone transfer attempts"
  for d in "${doms[@]}"; do
    stage_skipping && break
    for t in NS MX TXT CAA SOA A AAAA; do
      quick_timeout 20 dig +short +time=4 +tries=2 "$d" "$t" 2>/dev/null | while IFS= read -r v; do
        [[ -n "$v" ]] && printf '%s\t%s\t%s\n' "$d" "$t" "$v"
      done >> "$rec"
    done
    quick_timeout 20 dig +short +time=4 +tries=2 "_dmarc.$d" TXT 2>/dev/null | while IFS= read -r v; do
      [[ -n "$v" ]] && printf '%s\tDMARC\t%s\n' "$d" "$v"; done >> "$rec"
    quick_timeout 20 dig +short +time=4 +tries=2 "_mta-sts.$d" TXT 2>/dev/null | while IFS= read -r v; do
      [[ -n "$v" ]] && printf '%s\tMTASTS\t%s\n' "$d" "$v"; done >> "$rec"
    for sel in default google selector1 selector2 k1 k2 mail dkim s1 s2; do
      quick_timeout 15 dig +short +time=3 +tries=1 "${sel}._domainkey.$d" TXT 2>/dev/null | while IFS= read -r v; do
        [[ -n "$v" ]] && printf '%s\tDKIM:%s\t%s\n' "$d" "$sel" "$v"; done >> "$rec"
    done
    # zone transfer against each NS
    for ns in $(quick_timeout 20 dig +short +time=4 +tries=2 "$d" NS 2>/dev/null | sed 's/\.$//'); do
      [[ -z "$ns" ]] && continue
      out="$(quick_timeout 30 dig +time=6 +tries=1 axfr "$d" "@$ns" 2>&1 || true)"
      if echo "$out" | grep -qiE 'Transfer failed|refused|timed out|no servers could be reached|communications error|connection reset'; then
        status="refused"; n=0
      elif echo "$out" | grep -qE '[[:space:]]IN[[:space:]]+(A|AAAA|CNAME|MX|TXT|NS)[[:space:]]'; then
        status="VULNERABLE"
        n="$(echo "$out" | grep -cE '[[:space:]]IN[[:space:]]')"
        echo "$out" > "$P_RES/axfr_${d}_${ns}.txt"
        warn "ZONE TRANSFER allowed: $d from $ns ($n records) → $P_RES/axfr_${d}_${ns}.txt"
      else
        status="none"; n=0
      fi
      printf '%s\t%s\t%s\t%s\n' "$d" "$ns" "$status" "$n" >> "$axfr"
    done
  done
  ok "DNS posture: $(count_lines "$rec") record(s), $(awk -F"\t" '$3=="VULNERABLE"' "$axfr" | wc -l | tr -d " ") open zone transfer(s)"
}

# Dangling CNAME / takeover candidates: any in-scope name with a CNAME whose
# target no longer resolves, or points at a takeover-prone provider.
run_cname_check() {
  local cands="$1"
  local raw="$P_RES/cname_raw.jsonl" pairs="$P_RES/cname_pairs.tsv" tgts="$P_RES/cname_targets.txt"
  local tres="$P_RES/cname_targets_raw.jsonl" tip="$P_RES/cname_targets_hostip.csv" okset="$P_RES/.cname_ok.txt"
  : > "$P_RES/cname.tsv"; : > "$F_CNAME_TAKEOVER"
  have dnsx || return
  [[ -s "$cands" ]] || return
  run_chunked "dnsx cname sweep" "$cands" "$raw" "$DNSX_CHUNK" "$DNSX_TIMEOUT" "records" 0 -- \
    dnsx -l @IN@ -cname -json -silent -no-color -r "$DNSX_RESOLVERS" -t 100 -retry 2 -o @OUT@ $(fa dnsx -duc)
  py dnsx-cname "$raw" "$pairs"
  [[ -s "$pairs" ]] || { info "No CNAME records found."; return; }
  cut -f2 "$pairs" | sort -u > "$tgts"
  run_chunked "dnsx cname targets" "$tgts" "$tres" "$DNSX_CHUNK" "$DNSX_TIMEOUT" "records" 0 -- \
    dnsx -l @IN@ -a -aaaa -json -silent -no-color -r "$DNSX_RESOLVERS" -t 100 -retry 2 -o @OUT@ $(fa dnsx -duc)
  py dnsx-hostip "$tres" "$tip"
  cut -d, -f1 "$tip" | sort -u > "$okset"
  awk -F'\t' -v prov="$TAKEOVER_RE" '
    NR==FNR { ok[$1]=1; next }
    { st = ($2 in ok) ? "yes" : "no"; p=""
      if (match($2, prov)) p = substr($2, RSTART, RLENGTH)
      print $1 "\t" $2 "\t" st "\t" p }' "$okset" "$pairs" | sort -u > "$P_RES/cname.tsv"
  awk -F'\t' '$3=="no" || $4!="" {print $1}' "$P_RES/cname.tsv" | sort -u > "$F_CNAME_TAKEOVER"
  ok "CNAME sweep: $(count_lines "$P_RES/cname.tsv") record(s), $(awk -F'\t' '$3=="no"' "$P_RES/cname.tsv" | wc -l | tr -d ' ') dangling, $(count_lines "$F_CNAME_TAKEOVER") takeover candidate(s)"
}

run_stage3() {
  section "STAGE 3 — Resolution (dnsx + wildcard detection + DNS posture)"
  stage_skip_reset
  local total_list="$P_RES/total_candidates.txt" raw="$P_RES/dnsx_raw.jsonl"
  local wildcard_ips="$P_RES/wildcard_ips.txt" wildcard_host_ip="$P_RES/wildcard_host_ip.csv"
  : > "$F_RESOLVED"; : > "$F_RESOLVED_ALL"; : > "$F_HOSTIP"; : > "$F_WILD_HOSTS"
  : > "$F_WILD_MAP"; : > "$wildcard_ips"; : > "$wildcard_host_ip"

  { cat "$F_SUBS" "$F_PERMS" 2>/dev/null; [[ "${#DOMAINS[@]}" -gt 0 ]] && printf '%s\n' "${DOMAINS[@]}"; } | sort -u > "$total_list"
  sanitize_host_list "$total_list"
  # literal IPs are NOT sent to dnsx (an A query for "1.2.3.4" resolves nothing); stage 4 scans them directly
  grep -vE '^[0-9.]+(/[0-9]+)?$|:' "$total_list" > "$total_list.tmp" 2>/dev/null; mv "$total_list.tmp" "$total_list"
  set_active_candidates "$total_list"
  if [[ ! -s "$total_list" ]]; then
    warn "No hostnames to resolve — skipping stage 3 (IP/CIDR targets go straight to stage 4)."
    return
  fi
  if ! have dnsx; then
    warn "dnsx not installed — passing candidates through unresolved."
    cp "$total_list" "$F_RESOLVED"; cp "$F_RESOLVED" "$F_RESOLVED_ALL"
    return
  fi
  if ! module_confirm dnsx "Resolve $(count_lines "$total_list") candidates with dnsx?"; then
    warn "Skipping dnsx resolution"
    cp "$total_list" "$F_RESOLVED"; cp "$F_RESOLVED" "$F_RESOLVED_ALL"
    return
  fi

  # Trusted public resolvers by default: the huge SecLists resolver file is full of
  # dead/lying servers and silently loses hosts. Override with --dnsx-resolvers.
  run_chunked "dnsx resolve" "$total_list" "$raw" "$DNSX_CHUNK" "$DNSX_TIMEOUT" "records" 0 -- \
    dnsx -l @IN@ -silent -no-color -a -aaaa -cname -json -r "$DNSX_RESOLVERS" -t 100 -retry 2 -o @OUT@ $(fa dnsx -duc)
  if [[ ! -s "$raw" ]]; then
    warn "dnsx returned no resolved candidates."
  else
    py dnsx-hostip "$raw" "$F_HOSTIP"
    py exclude-csv "$F_HOSTIP" "$RUN_DIR/.excluded.txt" > "$F_HOSTIP.tmp" && mv "$F_HOSTIP.tmp" "$F_HOSTIP"
    cut -d, -f1 "$F_HOSTIP" | sort -u > "$F_RESOLVED_ALL"
  fi

  # ── wildcard detection (cheap, always run for domain targets) ─────────────
  if [[ "${#DOMAINS[@]}" -gt 0 && -s "$F_HOSTIP" ]] && ! stage_skipping; then
    local domain idx=0 total_d="${#DOMAINS[@]}" rc=0 ip wq
    for domain in "${DOMAINS[@]}"; do
      idx=$((idx + 1))
      wq="$P_RES/wildcard_query_${domain}.txt"
      printf '%s\n' "__squiz_wc_${RANDOM}${RANDOM}.${domain}" "__squiz_wc_${RANDOM}${RANDOM}.${domain}" \
        "a.__squiz_wc_${RANDOM}.${domain}" > "$wq"
      SPIN_PROGRESS="domain $idx/$total_d: $domain"; SPIN_TIMEOUT=120
      run_spinner "dnsx wildcard check" "$P_RES/wildcard_${domain}.log" \
        dnsx -l "$wq" -silent -no-color -a -aaaa -json -r "$DNSX_RESOLVERS" -o "$P_RES/wildcard_${domain}.raw.jsonl"
      rc=$?
      py dnsx-hostip "$P_RES/wildcard_${domain}.raw.jsonl" "$P_RES/wildcard_${domain}.csv"
      if [[ -s "$P_RES/wildcard_${domain}.csv" ]]; then
        cut -d, -f2 "$P_RES/wildcard_${domain}.csv" | sort -u | while read -r ip; do
          [[ -n "$ip" ]] && echo "$domain,$ip"
        done >> "$F_WILD_MAP"
      fi
      [[ "$rc" -eq 131 ]] && break
    done
    sort -u "$F_WILD_MAP" -o "$F_WILD_MAP"
    cut -d, -f2 "$F_WILD_MAP" | sort -u > "$wildcard_ips"
    if [[ -s "$F_WILD_MAP" ]]; then
      awk -F, 'NR==FNR { w[$1 SUBSEP $2]=1; dom[$1]=1; next }
        { host=$1; ip=$2; isw=0
          for (d in dom) if (((host==d) || (length(host) > length(d)+1 && substr(host, length(host)-length(d)) == "." d)) && ((d SUBSEP ip) in w)) { isw=1; break }
          if (isw) print host "," ip }' "$F_WILD_MAP" "$F_HOSTIP" | sort -u > "$wildcard_host_ip"
      cut -d, -f1 "$wildcard_host_ip" | sort -u > "$F_WILD_HOSTS"
    fi
  fi

  # ── what to do about wildcards: ASK, and remember the answer for --resume ──
  if [[ -s "$F_WILD_MAP" ]]; then
    warn "Wildcard DNS detected for: $(cut -d, -f1 "$F_WILD_MAP" | sort -u | tr '\n' ' ')"
    info "Wildcard IP(s): $(tr '\n' ' ' < "$wildcard_ips")"
    info "$(count_lines "$F_WILD_HOSTS") of $(count_lines "$F_RESOLVED_ALL") resolved host(s) look like catch-all results."
    if [[ "$PROBE_WILDCARDS_SET" -eq 0 ]] && ! can_ask; then
      info "Unattended run — keeping wildcard defaults (http-probe=$PROBE_WILDCARDS, dns-filter=$WILDCARD_FILTER)."
      PROBE_WILDCARDS_SET=1
    fi
    if [[ "$PROBE_WILDCARDS_SET" -eq 0 ]]; then
      if confirm "HTTP-probe the wildcard hosts anyway (httpx fingerprints them, only true catch-alls get discarded)?" y; then PROBE_WILDCARDS=1; else PROBE_WILDCARDS=0; fi
      if confirm "Also keep wildcard hosts in the normal live-host list (turn the DNS wildcard filter OFF)?" n; then WILDCARD_FILTER=0; else WILDCARD_FILTER=1; fi
      PROBE_WILDCARDS_SET=1
      update_manifest probe_wildcards "$PROBE_WILDCARDS"
      update_manifest probe_wildcards_set 1
      update_manifest wildcard_filter "$WILDCARD_FILTER"
    fi
    info "Wildcard handling: dns-filter=$([[ "$WILDCARD_FILTER" -eq 1 ]] && echo on || echo off), http-probe=$([[ "$PROBE_WILDCARDS" -eq 1 ]] && echo on || echo off)"
  else
    info "No wildcard DNS detected."
  fi

  if [[ "$WILDCARD_FILTER" -eq 1 && -s "$F_WILD_HOSTS" ]]; then
    grep -Fvx -f "$F_WILD_HOSTS" "$F_RESOLVED_ALL" > "$F_RESOLVED" || true
    ok "Stage 3: $(count_lines "$F_RESOLVED_ALL") DNS-live; $(count_lines "$F_WILD_HOSTS") wildcard candidates filtered; $(count_lines "$F_RESOLVED") retained"
    [[ ! -s "$F_RESOLVED" ]] && warn "Every resolved host looked like a wildcard — the filtered list is EMPTY. Stage 4 falls back to the full resolved-IP set."
  else
    cp "$F_RESOLVED_ALL" "$F_RESOLVED"
    ok "Stage 3: $(count_lines "$F_RESOLVED") live hostnames (wildcard filter inactive/not triggered)"
  fi
  apply_exclusions "$F_RESOLVED"
  { echo "host,ip"; awk -F, 'NR==FNR {k[$1]=1; next} ($1 in k)' "$F_RESOLVED" "$F_HOSTIP" | sort -u; } > "$P_RES/resolved_hosts_ips.csv"

  # ── extras: dangling CNAMEs and DNS posture ───────────────────────────────
  if ! stage_skipping && module_enabled dnsposture; then
    if module_confirm dnsposture "Run DNS posture checks (SPF/DMARC/AXFR) and the dangling-CNAME sweep?"; then
      run_cname_check "$total_list"
      run_dns_posture
    fi
  fi
  set_active_candidates "$F_RESOLVED" "$F_RESOLVED_ALL"
}

# ───────────────────────────── Stage 4 ───────────────────────────────────────
NAABU_FLAGS=()
NAABU_PORT_FLAG=()

# hostname:port candidates for every open IP:port (virtual hosting needs the
# name), plus bare ip:port for IPs that have no name. Writes the full set and
# the conservative non-wildcard set.
map_hostports() {
  : > "$F_HOSTPORTS_ALL"; : > "$F_HOSTPORTS"
  [[ -s "$F_IPPORTS" ]] || return 0
  py map-hostports "$F_IPPORTS" "$F_HOSTIP" "$RUN_DIR/.raw_ips.txt" "$F_WILD_HOSTS" \
     "$RUN_DIR/.excluded.txt" "$F_HOSTPORTS_ALL" "$F_HOSTPORTS"
}

run_service_scan() {
  : > "$F_SERVICES"
  [[ -s "$F_IPPORTS" ]] || return 0
  stage_skipping && return 0
  local nm_in="$P_PORTS/nmap_targets.txt" nm_ports="$P_PORTS/nmap_ports.txt" ports
  py ipports-split "$F_IPPORTS" "$nm_in" "$nm_ports"
  ports="$(cat "$nm_ports" 2>/dev/null)"
  if [[ ! -s "$nm_in" || -z "$ports" ]]; then return 0; fi
  tool_ready nmap nmap "Fingerprint services with nmap -sV$([[ "$NMAP_SCRIPTS" -eq 1 ]] && echo ' -sC') on $(count_lines "$nm_in") IP(s)?" || return 0
  [[ "$(id -u)" -ne 0 ]] && info "nmap is not root: it will use TCP connect scans (fine for -sV). Run with sudo for SYN scans and UDP."
  local -a nf=(-sV --version-intensity 5 -Pn -n --open -T4 --max-retries 2 --host-timeout 20m --stats-every 30s)
  [[ "$NMAP_SCRIPTS" -eq 1 ]] && nf+=(-sC)
  run_chunked "nmap service scan" "$nm_in" "$P_PORTS/nmap_tcp.gnmap" "$NMAP_CHUNK" "$NMAP_TIMEOUT" "lines" 0 -- \
    nmap -iL @IN@ -p "$ports" "${nf[@]}" -oG @OUT@ -oN @DIR@/nmap.txt
  : > "$P_PORTS/nmap_full.txt"
  local f
  for f in "$P_PORTS"/.chunks_nmap_service_scan/dir_*/nmap.txt; do [[ -f "$f" ]] && cat "$f" >> "$P_PORTS/nmap_full.txt"; done

  : > "$P_PORTS/nmap_udp.gnmap"
  if [[ "$NMAP_UDP" -eq 1 ]] && ! stage_skipping; then
    if [[ "$(id -u)" -ne 0 ]]; then
      warn "UDP scanning needs root — skipping. Re-run the script with sudo (and --nmap-udp)."
    else
      run_chunked "nmap udp scan" "$nm_in" "$P_PORTS/nmap_udp.gnmap" "$NMAP_CHUNK" "$NMAP_TIMEOUT" "lines" 0 -- \
        nmap -iL @IN@ -sU --top-ports 25 -Pn -n --open --max-retries 1 --host-timeout 15m --stats-every 30s -oG @OUT@ -oN @DIR@/nmap.txt
      for f in "$P_PORTS"/.chunks_nmap_udp_scan/dir_*/nmap.txt; do [[ -f "$f" ]] && cat "$f" >> "$P_PORTS/nmap_full.txt"; done
    fi
  fi
  # greppable nmap -> ip,port,proto,service,version
  cat "$P_PORTS/nmap_tcp.gnmap" "$P_PORTS/nmap_udp.gnmap" 2>/dev/null | awk -F'\t' '
    /^Host:/ {
      split($1, h, " "); ip = h[2]
      for (i = 2; i <= NF; i++) if ($i ~ /^Ports: /) {
        s = $i; sub(/^Ports: /, "", s)
        n = split(s, ps, ", ")
        for (j = 1; j <= n; j++) {
          m = split(ps[j], f, "/")
          if (f[2] != "open") continue
          ver = f[7]; for (k = 8; k < m; k++) ver = ver "/" f[k]
          gsub(/"/, "\"\"", ver)
          printf "%s,%s,%s,%s,\"%s\"\n", ip, f[1], f[3], f[5], ver
        }
      }
    }' | sort -u > "$F_SERVICES"
  ok "nmap identified $(count_lines "$F_SERVICES") service(s)"
}

run_tls_scan() {
  : > "$F_TLS"
  [[ -s "$F_HOSTPORTS_ALL" ]] || return 0
  stage_skipping && return 0
  tool_ready tlsx tlsx "Collect TLS certificates/versions with tlsx from $(count_lines "$F_HOSTPORTS_ALL") host:port pairs?" || return 0
  local -a tf=(-json -silent)
  tf+=( $(fa tlsx -no-color) $(fa tlsx -duc) $(fa tlsx -san) $(fa tlsx -cn) $(fa tlsx -so) $(fa tlsx -tv) \
        $(fa tlsx -cipher) $(fa tlsx -ex) $(fa tlsx -ss) $(fa tlsx -mm) $(fa tlsx -wc) \
        $(fa tlsx -c 100) $(fa tlsx -timeout 5) $(fa tlsx -retry 1) )
  run_chunked "tlsx" "$F_HOSTPORTS_ALL" "$F_TLS" "$TLSX_CHUNK" "$TLSX_TIMEOUT" "certs" 0 -- \
    tlsx -l @IN@ "${tf[@]}" -o @OUT@
  ok "tlsx collected $(count_lines "$F_TLS") TLS record(s)"
}

# Certificates routinely name hosts that no passive source knew about. Resolve any
# in-scope SAN/CN we haven't seen, scan their IPs if they're new, and re-map.
tls_feedback() {
  [[ -s "$F_TLS" ]] || return 0
  stage_skipping && return 0
  have dnsx || return 0
  local names="$P_PORTS/tls_names.txt" new="$P_PORTS/tls_new_hosts.txt" raw="$P_PORTS/tls_new_dnsx.jsonl"
  local newip="$P_PORTS/tls_new_hostip.csv" newips="$P_PORTS/tls_new_ips.txt"
  py tls-names "$F_TLS" "$names"
  [[ -s "$names" ]] || return 0
  sanitize_host_list "$names"; filter_in_scope "$names"; apply_exclusions "$names"
  grep -vxFf "$F_RESOLVED_ALL" "$names" > "$new" 2>/dev/null || true
  [[ -s "$new" ]] || { info "TLS names: nothing new in scope."; return 0; }
  info "TLS certificates reveal $(count_lines "$new") new in-scope hostname(s) — resolving."
  run_chunked "dnsx tls-names" "$new" "$raw" "$DNSX_CHUNK" "$DNSX_TIMEOUT" "records" 0 -- \
    dnsx -l @IN@ -a -aaaa -json -silent -no-color -r "$DNSX_RESOLVERS" -o @OUT@ $(fa dnsx -duc)
  py dnsx-hostip "$raw" "$newip"
  py exclude-csv "$newip" "$RUN_DIR/.excluded.txt" > "$newip.tmp" && mv "$newip.tmp" "$newip"
  [[ -s "$newip" ]] || { info "None of the new names resolve."; return 0; }
  cat "$newip" >> "$F_HOSTIP"; sort -u "$F_HOSTIP" -o "$F_HOSTIP"
  cut -d, -f1 "$newip" | sort -u >> "$F_RESOLVED_ALL"; sort -u "$F_RESOLVED_ALL" -o "$F_RESOLVED_ALL"
  cut -d, -f1 "$newip" | sort -u | grep -Fvx -f "$F_WILD_HOSTS" >> "$F_RESOLVED" 2>/dev/null || true
  sort -u "$F_RESOLVED" -o "$F_RESOLVED"
  cut -d, -f2 "$newip" | sort -u | grep -vxFf <(cut -d: -f1 "$F_IPPORTS" | sort -u) > "$newips" 2>/dev/null || true
  filter_valid_ip_file "$newips" "$P_PORTS/tls_new_ips_rejected.txt"
  if [[ -s "$newips" && "${#NAABU_PORT_FLAG[@]}" -gt 0 ]] && have naabu; then
    info "$(count_lines "$newips") previously unseen IP(s) from those names — scanning them too."
    run_chunked "naabu tls-feedback" "$newips" "$P_PORTS/naabu_tls_feedback.txt" "$NAABU_CHUNK" "$NAABU_TIMEOUT" "open ports" 0 -- \
      naabu -list @IN@ "${NAABU_PORT_FLAG[@]}" "${NAABU_FLAGS[@]}" -o @OUT@
    cat "$P_PORTS/naabu_tls_feedback.txt" >> "$F_IPPORTS"; sort -u "$F_IPPORTS" -o "$F_IPPORTS"
  fi
  map_hostports
}

run_ptr() {
  have dnsx || return 0
  stage_skipping && return 0
  local ips="$P_PORTS/open_ips.txt"
  cut -d: -f1 "$F_IPPORTS" | sed -E 's/^\[//; s/\]$//' | sort -u > "$ips"
  [[ -s "$ips" ]] || return 0
  run_chunked "dnsx ptr" "$ips" "$P_PORTS/ptr_raw.jsonl" "$DNSX_CHUNK" "$DNSX_TIMEOUT" "records" 0 -- \
    dnsx -l @IN@ -ptr -json -silent -no-color -r "$DNSX_RESOLVERS" -o @OUT@ $(fa dnsx -duc)
  py dnsx-ptr "$P_PORTS/ptr_raw.jsonl" "$P_PORTS/ptr.csv"
}

run_stage4() {
  section "STAGE 4 — Ports & services (naabu · nmap · tlsx)"
  stage_skip_reset
  : > "$F_IPPORTS"; : > "$F_HOSTPORTS_ALL"; : > "$F_HOSTPORTS"; : > "$F_SERVICES"; : > "$F_TLS"
  NAABU_FLAGS=(); NAABU_PORT_FLAG=()

  local target_list="$P_PORTS/naabu_ip_targets.txt" naabu_input="$P_PORTS/naabu_input.txt"
  local pool_ips="$P_PORTS/naabu_ip_pool.txt" scan_hosts="$P_PORTS/scan_hosts.txt"
  : > "$target_list"; : > "$naabu_input"; : > "$pool_ips"
  sort -u "$F_RESOLVED" > "$scan_hosts" 2>/dev/null || true
  # Naabu scans IPs; the hostname→IP map is kept so results map back to names.
  if [[ -s "$F_HOSTIP" && -s "$scan_hosts" ]]; then
    awk -F, 'NR==FNR {keep[$1]=1; next} ($1 in keep) {print $2}' "$scan_hosts" "$F_HOSTIP" |
      sed -E 's/^\[//; s/\]$//' | awk 'NF' | sort -u >> "$target_list"
  fi
  local ip cidr ex
  for ip in "${RAW_IPS[@]}"; do [[ -n "$ip" ]] && echo "$ip" >> "$target_list"; done
  for cidr in "${CIDRS[@]}"; do [[ -n "$cidr" ]] && echo "$cidr" >> "$target_list"; done
  sort -u "$target_list" -o "$target_list"
  cp "$target_list" "$naabu_input"

  # POOL: every IP dnsx resolved (wildcard-flagged or not) + literal IPs/CIDRs.
  {
    cut -d, -f2 "$F_HOSTIP" 2>/dev/null | sed -E 's/^\[//; s/\]$//'
    for ip in "${RAW_IPS[@]}"; do echo "$ip"; done
    for cidr in "${CIDRS[@]}"; do echo "$cidr"; done
  } | awk 'NF' | sort -u > "$pool_ips" 2>/dev/null || true

  # If wildcard filtering left nothing (every name → one catch-all/CDN IP) fall back
  # to the unfiltered pool rather than reporting "0 candidates".
  if [[ ! -s "$naabu_input" && -s "$pool_ips" ]]; then
    warn "Wildcard filtering left naabu with 0 candidate IPs — falling back to the full resolved-IP set ($(count_lines "$pool_ips") IP(s))."
    cp "$pool_ips" "$naabu_input"
  fi
  local extra_file extra_n=0 add_them=0
  extra_file="$(mktemp)"
  if [[ -s "$pool_ips" ]]; then
    if [[ -s "$naabu_input" ]]; then
      grep -vxFf "$naabu_input" "$pool_ips" 2>/dev/null | awk 'NF' > "$extra_file" || true
    else
      cp "$pool_ips" "$extra_file"
    fi
    extra_n="$(count_lines "$extra_file")"
  fi
  if [[ "$extra_n" -gt 0 ]]; then
    info "$extra_n resolved IP(s) are held back by the wildcard filter (full pool: $pool_ips)."
    case "$NAABU_ADD_WILDCARD_IPS" in
      1) add_them=1 ;;
      0) add_them=0 ;;
      *) if can_ask; then confirm "Add those $extra_n wildcard-filtered IP(s) to the naabu target list?" n && add_them=1
         else info "Unattended run — leaving them out (use --naabu-add-wildcard-ips to include them)."; fi ;;
    esac
    if [[ "$add_them" -eq 1 ]]; then
      cat "$extra_file" >> "$naabu_input"; sort -u "$naabu_input" -o "$naabu_input"
      ok "naabu target list is now $(count_lines "$naabu_input") IP/CIDR entries."
    fi
  fi
  rm -f "$extra_file"

  # !excluded literal IPs must never be scanned, whatever added them
  if [[ "${#EXCLUDED[@]}" -gt 0 ]]; then
    : > "$P_PORTS/.excluded_ips"
    for ex in "${EXCLUDED[@]}"; do is_valid_ip_or_cidr "$ex" && echo "$ex" >> "$P_PORTS/.excluded_ips"; done
    if [[ -s "$P_PORTS/.excluded_ips" ]]; then
      grep -vxFf "$P_PORTS/.excluded_ips" "$naabu_input" > "$naabu_input.tmp" 2>/dev/null; mv "$naabu_input.tmp" "$naabu_input"
    fi
  fi

  set_active_candidates "$naabu_input" "$pool_ips"
  maybe_edit_file_interactively "$naabu_input" "naabu IP target list"
  filter_valid_ip_file "$naabu_input" "$P_PORTS/naabu_input_rejected.txt"

  if [[ ! -s "$naabu_input" ]]; then warn "No resolved IPv4/IPv6/CIDR targets available for naabu — skipping stage 4."; return; fi
  if ! have naabu; then warn "naabu not installed — skipping stage 4."; return; fi
  if ! module_confirm naabu "Run naabu port scan on $(count_lines "$naabu_input") IP/CIDR target(s)?"; then warn "Skipping naabu"; return; fi

  local scope; scope="$(ask "Port scope: [top100 / top1000 / all / custom range]" "$PORT_SCOPE_DEFAULT")"
  if [[ "$scope" =~ ^0+-([0-9]+)$ ]]; then
    local fixed_scope="1-${BASH_REMATCH[1]}"
    warn "Port scope '$scope' starts at port 0 (not a valid TCP port) — using '$fixed_scope'."
    scope="$fixed_scope"
  fi
  case "$scope" in
    top100) NAABU_PORT_FLAG=(-top-ports 100) ;;
    top1000) NAABU_PORT_FLAG=(-top-ports 1000) ;;
    all) NAABU_PORT_FLAG=(-p -) ;;
    *) NAABU_PORT_FLAG=(-p "$scope") ;;
  esac
  # -Pn: naabu's host-discovery pre-check needs raw sockets and fails CLOSED
  # (0 ports, even 80/443) without them. -exclude-cdn: don't port-scan CDN edge IPs.
  NAABU_FLAGS=(-Pn -silent -no-color)
  NAABU_FLAGS+=( $(fa naabu -duc) $(fa naabu -stats) )
  [[ "$NAABU_EXCLUDE_CDN" -eq 1 ]] && NAABU_FLAGS+=( $(fa naabu -exclude-cdn) )
  [[ -n "$NAABU_SCAN_TYPE" ]] && NAABU_FLAGS+=(-scan-type "$NAABU_SCAN_TYPE")
  [[ -n "$NAABU_RATE" ]] && NAABU_FLAGS+=(-rate "$NAABU_RATE")
  [[ -n "$NAABU_RETRIES" ]] && NAABU_FLAGS+=(-retries "$NAABU_RETRIES")
  info "naabu: $(count_lines "$naabu_input") target(s), scope=$scope, chunks of $NAABU_CHUNK, ${NAABU_TIMEOUT}s per chunk"

  run_chunked "naabu primary" "$naabu_input" "$P_PORTS/naabu_primary.txt" "$NAABU_CHUNK" "$NAABU_TIMEOUT" "open ports" 0 -- \
    naabu -list @IN@ "${NAABU_PORT_FLAG[@]}" "${NAABU_FLAGS[@]}" -o @OUT@
  : > "$P_PORTS/naabu_extra.txt"
  if ! stage_skipping && [[ "$EXTRA_PORTS_ENABLED" -eq 1 && -n "$EXTRA_PORTS_DEFAULT" && "$scope" != "all" && "$scope" != "1-65535" ]]; then
    run_chunked "naabu extra ports" "$naabu_input" "$P_PORTS/naabu_extra.txt" "$NAABU_CHUNK" "$NAABU_TIMEOUT" "open ports" 0 -- \
      naabu -list @IN@ -p "$EXTRA_PORTS_DEFAULT" "${NAABU_FLAGS[@]}" -o @OUT@
  fi
  cat "$P_PORTS/naabu_primary.txt" "$P_PORTS/naabu_extra.txt" 2>/dev/null | strip_ansi | sort -u > "$F_IPPORTS" || true
  if [[ -s "$F_IPPORTS" ]]; then ok "naabu found $(count_lines "$F_IPPORTS") open IP:port pairs"; else warn "naabu found no open ports."; fi

  map_hostports
  ok "Generated $(count_lines "$F_HOSTPORTS_ALL") hostname:port candidates ($(count_lines "$F_HOSTPORTS") outside wildcard DNS)"
  [[ -s "$F_WILD_HOSTS" ]] && info "Wildcard candidates stay in HTTP validation (stage 5 fingerprints them); they are not discarded at DNS level."

  # ── beyond open ports: what runs there, how it's secured, who else lives there
  run_service_scan
  run_tls_scan
  tls_feedback
  run_ptr
  set_active_candidates "$F_HOSTPORTS_ALL" "$P_PORTS/naabu_hostports_all.txt"
}

# ───────────────────────────── Stage 5 ───────────────────────────────────────
run_stage5() {
  section "STAGE 5 — HTTP probing (httpx), crawling (katana), screenshots (gowitness)"
  stage_skip_reset
  : > "$F_HTTPX"; : > "$F_KATANA"; : > "$F_LIVE_URLS"; : > "$F_SHOTS_JSONL"
  mkdir -p "$D_SHOTS"
  local all_http_targets="$P_HTTP/httpx_targets.txt" httpx_input
  : > "$all_http_targets"
  if [[ -s "$F_HOSTPORTS_ALL" ]]; then
    sort -u "$F_HOSTPORTS_ALL" > "$all_http_targets"
  elif [[ -s "$F_RESOLVED" ]]; then
    warn "No naabu hostname:port candidates — falling back to resolved hostnames."
    cp "$F_RESOLVED" "$all_http_targets"
  elif [[ -s "$F_RESOLVED_ALL" ]]; then
    warn "No naabu candidates and no retained hosts — falling back to the full unfiltered DNS-live host set."
    cp "$F_RESOLVED_ALL" "$all_http_targets"
  fi
  if [[ ! -s "$all_http_targets" ]]; then warn "Nothing available to probe — skipping stage 5."; return; fi

  # ── HTTP wildcard fingerprinting ──────────────────────────────────────────
  # A wildcard host can return a perfectly valid HTTP page. Probe a random name on
  # every open port of each wildcard IP, then drop only httpx responses that match
  # that baseline (same ip:port, status and body hash).
  local wildcard_fp="$P_HTTP/http_wildcard_fingerprints.csv"
  echo "ip,port,random_host,status,size,content_type,location,body_sha256" > "$wildcard_fp"
  if [[ "$PROBE_WILDCARDS" -eq 1 && -s "$F_WILD_MAP" && -s "$F_IPPORTS" ]]; then
    if have curl; then
      info "HTTP wildcard fingerprinting: probing random hostnames on each open port to build catch-all baselines."
      local domain wip port random_host url body meta sha status size ctype location nprobe=0 t0
      local tmpdir="$P_HTTP/.wildcard_tmp"
      rm -rf "$tmpdir"; mkdir -p "$tmpdir"
      t0="$(date +%s)"
      while IFS=, read -r domain wip; do
        [[ -z "$domain" || -z "$wip" ]] && continue
        while IFS=: read -r nip port; do
          [[ "$nip" != "$wip" || -z "$port" ]] && continue
          if [[ "$nprobe" -ge 150 || $(( $(date +%s) - t0 )) -ge 600 ]]; then break 2; fi
          nprobe=$((nprobe + 1))
          random_host="__squiz_nonexistent_${RANDOM}${RANDOM}.${domain}"
          body="$tmpdir/body"; meta="$tmpdir/meta"; rm -f "$body" "$meta"
          url="http://${random_host}:${port}"
          case "$port" in 443|8443|9443|10443) url="https://${random_host}:${port}" ;; esac
          # -k on purpose: the random name will not match the certificate
          curl -k -sS -L --max-time 8 --connect-timeout 4 -o "$body" \
            -w '%{http_code}\t%{size_download}\t%{content_type}\t%{url_effective}' "$url" > "$meta" 2>/dev/null || true
          if [[ -s "$meta" && -f "$body" ]]; then
            IFS=$'\t' read -r status size ctype location < "$meta"
            sha="$(sha256_of "$body")"
            [[ -z "$sha" ]] && continue
            location="${location//,/;}"; ctype="${ctype//,/;}"
            printf '%s,%s,%s,%s,%s,%s,%s,%s\n' "$wip" "$port" "$random_host" "$status" "$size" "$ctype" "$location" "$sha" >> "$wildcard_fp"
          fi
        done < <(awk -F: -v ip="$wip" 'index($0, ip ":") == 1' "$F_IPPORTS" | sort -u)
      done < "$F_WILD_MAP"
      rm -rf "$tmpdir"
      ok "Built $(( $(count_lines "$wildcard_fp") - 1 )) HTTP wildcard baseline(s) from $nprobe probe(s)."
    else
      warn "HTTP wildcard fingerprinting needs curl — retaining all candidates."
    fi
  fi
  httpx_input="$all_http_targets"
  info "httpx candidates: $(count_lines "$httpx_input") hostname:port combination(s)"
  set_active_candidates "$httpx_input" "$all_http_targets"

  # ── httpx ─────────────────────────────────────────────────────────────────
  if tool_ready httpx httpx "Run httpx against $(count_lines "$httpx_input") targets?"; then
    # NOTE: no -ss here. httpx's built-in headless-Chrome screenshots are the #1 cause
    # of httpx hangs, and gowitness (below) does screenshots with its own timeouts.
    local -a hf=(-title -sc -ct -cl -location -json -silent -timeout 10 -retries 1 -t "$HTTPX_THREADS" -rl "$HTTPX_RATE")
    hf+=( $(fa httpx -no-color) $(fa httpx -duc) $(fa httpx -fr) $(fa httpx -cdn) $(fa httpx -asn) $(fa httpx -td) \
          $(fa httpx -rt) $(fa httpx -tls-grab) $(fa httpx -probe) $(fa httpx -server) $(fa httpx -hash sha256) $(fa httpx -stats) )
    run_chunked "httpx" "$httpx_input" "$F_HTTPX" "$HTTPX_CHUNK" "$HTTPX_TIMEOUT" "responses" 0 -- \
      httpx -l @IN@ "${hf[@]}" -o @OUT@
    # -probe emits failed:true rows too; only successful responses count as live
    if [[ -s "$F_HTTPX" ]]; then
      cp "$F_HTTPX" "$P_HTTP/httpx_all_probes.txt"
      py httpx-clean "$P_HTTP/httpx_all_probes.txt" "$F_HTTPX"
      info "httpx: dropped $(( $(count_lines "$P_HTTP/httpx_all_probes.txt") - $(count_lines "$F_HTTPX") )) failed probe(s); $(count_lines "$F_HTTPX") responded."
    fi
    if [[ "$PROBE_WILDCARDS" -eq 1 && "$(count_lines "$wildcard_fp")" -gt 1 && -s "$F_HTTPX" ]]; then
      local suppressed
      suppressed="$(py httpx-wildcard-filter "$F_HTTPX" "$wildcard_fp" "$P_HTTP/httpx_filtered.txt")"
      mv "$P_HTTP/httpx_filtered.txt" "$F_HTTPX"
      info "HTTP wildcard fingerprinting suppressed ${suppressed:-0} matching catch-all response(s)"
    fi
    py httpx-live "$F_HTTPX" "$F_LIVE_URLS"
    ok "httpx: $(count_lines "$F_HTTPX") retained result(s); $(count_lines "$F_LIVE_URLS") live URL(s)"
    set_active_candidates "$F_LIVE_URLS"
  else
    warn "Skipping httpx"
  fi

  # ── katana (only URLs that survived httpx + wildcard filtering) ───────────
  if tool_ready katana katana "Run katana to crawl live web hosts?"; then
    local katana_targets="$P_HTTP/katana_targets.txt"
    cp "$F_LIVE_URLS" "$katana_targets"
    maybe_edit_file_interactively "$katana_targets" "katana crawl target list"
    if [[ ! -s "$katana_targets" ]]; then
      warn "httpx produced no live URLs — skipping katana."
    else
      local -a kf=(-silent -timeout 10 -d 3 -jc -c 10 -p 5 -rl 100 -ef png,jpg,jpeg,gif,svg,woff,woff2,ttf,ico,css)
      kf+=( $(fa katana -no-color) $(fa katana -duc) $(fa katana -ct 5m) )
      if has_flag katana -jsluice; then kf+=(-jsluice); elif has_flag katana -jsl; then kf+=(-jsl); fi
      run_chunked "katana" "$katana_targets" "$F_KATANA" "$KATANA_CHUNK" "$KATANA_TIMEOUT" "links" 0 -- \
        katana -list @IN@ "${kf[@]}" -o @OUT@
      ok "katana extracted $(count_lines "$F_KATANA") links/endpoints"
    fi
  else
    warn "Skipping katana"
  fi

  # ── gowitness (needs a Chrome/Chromium; without one every URL just errors) ─
  if [[ "$SKIP_SCREENSHOTS" -eq 1 ]]; then
    info "Screenshots disabled (--no-screenshots)."
  elif tool_ready gowitness gowitness "Screenshot $(count_lines "$F_LIVE_URLS") live URLs with gowitness?"; then
    if ! { have google-chrome || have google-chrome-stable || have chromium || have chromium-browser || have chrome \
           || [[ -d "/Applications/Google Chrome.app" || -d "/Applications/Chromium.app" ]]; }; then
      warn "No Chrome/Chromium found — skipping screenshots (install one, or use --no-screenshots)."
    elif [[ ! -s "$F_LIVE_URLS" ]]; then
      warn "httpx produced no live URLs — skipping screenshots."
    else
      run_chunked "gowitness" "$F_LIVE_URLS" "$F_SHOTS_JSONL" "$SCREENSHOT_CHUNK" "$SCREENSHOT_TIMEOUT" "screenshots" 0 -- \
        gowitness scan file -f @IN@ --threads "$SCREENSHOT_THREADS" --timeout 20 \
          --screenshot-path "$D_SHOTS" --screenshot-format jpeg --write-jsonl --write-jsonl-file @OUT@
      # chromedp logs every CDP event it doesn't handle as "ERROR: unhandled ... event";
      # harmless, but it buries the useful lines in the saved log.
      if [[ -s "$P_HTTP/gowitness.log" ]]; then
        grep -Ev '^[0-9/: ]+ERROR: unhandled (page|node) event ' "$P_HTTP/gowitness.log" > "$P_HTTP/gowitness.log.tmp" 2>/dev/null &&
          mv "$P_HTTP/gowitness.log.tmp" "$P_HTTP/gowitness.log"
      fi
      ok "gowitness captured $(count_lines "$F_SHOTS_JSONL") screenshot(s) → $D_SHOTS"
    fi
  else
    warn "Skipping screenshots"
  fi

  # ── ffuf: optional light content discovery (explicit opt-in only) ─────────
  if tool_ready ffuf ffuf "Run light content discovery (ffuf, rate-limited) on up to $FFUF_MAX_URLS live URLs?" n; then
    local wl idx=0 url rc=0 fdir="$P_HTTP/ffuf"
    wl="$(ask "Path to content-discovery wordlist" "$FFUF_WORDLIST_DEFAULT")"
    if [[ ! -f "$wl" ]]; then
      warn "Wordlist not found: $wl — skipping ffuf."
    elif [[ ! -s "$F_LIVE_URLS" ]]; then
      warn "No live URLs for ffuf."
    else
      mkdir -p "$fdir"
      py live-roots "$F_LIVE_URLS" "$FFUF_MAX_URLS" > "$fdir/targets.txt"
      while IFS= read -r url; do
        [[ -z "$url" ]] && continue
        idx=$((idx + 1))
        SPIN_PROGRESS="url $idx/$(count_lines "$fdir/targets.txt")"; SPIN_TIMEOUT=$((FFUF_TIMEOUT + 60))
        run_spinner "ffuf" "$fdir/ffuf_${idx}.log" \
          ffuf -u "${url%/}/FUZZ" -w "$wl" -mc 200,204,301,302,307,401,403 -ac -rate 50 -t 20 -timeout 10 \
            -maxtime "$FFUF_TIMEOUT" -s -of json -o "$fdir/ffuf_${idx}.json"
        rc=$?
        [[ "$rc" -eq 131 ]] && break
      done < "$fdir/targets.txt"
      py ffuf-flat "$fdir" "$P_HTTP/ffuf_hits.tsv"
      ok "ffuf: $(count_lines "$P_HTTP/ffuf_hits.tsv") hit(s)"
    fi
  fi
}

# ───────────────────────────── Stage 6 ───────────────────────────────────────
run_stage6() {
  section "STAGE 6 — Vulnerability scanning (nuclei: web · network · takeover)"
  stage_skip_reset
  : > "$F_NUCLEI"
  local web="$P_NUC/web_targets.txt" net="$P_NUC/network_targets.txt" tko="$P_NUC/takeover_targets.txt"
  local covered="$P_NUC/.http_covered.txt"
  : > "$web"; : > "$net"; : > "$tko"

  # web targets: live URLs from httpx, with progressively weaker fallbacks
  if [[ -s "$F_LIVE_URLS" ]]; then cp "$F_LIVE_URLS" "$web"
  elif [[ -s "$F_HOSTPORTS" ]]; then cp "$F_HOSTPORTS" "$web"
  elif [[ -s "$F_HOSTPORTS_ALL" ]]; then cp "$F_HOSTPORTS_ALL" "$web"
  elif [[ -s "$F_RESOLVED" ]]; then cp "$F_RESOLVED" "$web"
  elif [[ -s "$F_RESOLVED_ALL" ]]; then cp "$F_RESOLVED_ALL" "$web"; fi
  # network targets: open ip:port NOT already covered by a live HTTP response
  if [[ -s "$F_IPPORTS" ]]; then
    py httpx-covered "$F_HTTPX" "$covered"
    py net-targets "$F_IPPORTS" "$covered" "$net"
  fi
  # takeover candidates from the CNAME sweep (stage 3)
  [[ -s "$F_CNAME_TAKEOVER" ]] && cp "$F_CNAME_TAKEOVER" "$tko"

  if [[ ! -s "$web" && ! -s "$net" && ! -s "$tko" ]]; then
    warn "No targets available for nuclei — skipping stage 6."
    return
  fi
  if ! have nuclei; then warn "nuclei not installed — skipping stage 6."; return; fi
  set_active_candidates "$web"
  maybe_edit_file_interactively "$web" "nuclei web target list"
  module_confirm nuclei "Run nuclei: $(count_lines "$web") web, $(count_lines "$net") network, $(count_lines "$tko") takeover target(s)?" || { warn "Skipping nuclei"; return; }

  if [[ "$NUCLEI_UPDATE" -eq 1 ]] || { can_ask && confirm "Update nuclei templates first?" n; }; then
    SPIN_TIMEOUT=300
    run_spinner "nuclei update-templates" "$P_NUC/update.log" nuclei -update-templates -silent
  fi

  # Common flags. Hang defenses: -duc (no update check), -no-interactsh unless
  # --nuclei-oob (waiting on the OOB server is a classic wedge), per-request
  # timeout/retries, -mhe (drop dead hosts), -rl, and each chunk has a hard timeout.
  local -a nf=(-timeout 10 -retries 1 -mhe 10 -rl "$NUCLEI_RATE" -silent -jsonl)
  nf+=( $(fa nuclei -no-color) $(fa nuclei -duc) $(fa nuclei -stats) $(fa nuclei -si 30) )
  [[ "$NUCLEI_OOB" -eq 0 ]] && nf+=( $(fa nuclei -no-interactsh) )
  local -a mode=() extra=()
  case "$NUCLEI_MODE" in
    auto) if has_flag nuclei -as; then mode=(-as -s "$NUCLEI_SEVERITY"); else mode=(-s "$NUCLEI_SEVERITY" -etags dos,fuzz); fi ;;
    full) mode=() ;;
    *)    mode=(-s "$NUCLEI_SEVERITY" -etags dos,fuzz) ;;
  esac
  [[ -n "$NUCLEI_EXTRA_ARGS" ]] && IFS=' ' read -r -a extra <<< "$NUCLEI_EXTRA_ARGS"
  info "nuclei mode=$NUCLEI_MODE severity=$NUCLEI_SEVERITY · chunks of $NUCLEI_CHUNK, $(fmt_dur "$NUCLEI_TIMEOUT") per chunk, $(fmt_dur "$NUCLEI_BUDGET") budget per pass"

  if [[ -s "$web" ]]; then
    run_chunked "nuclei web" "$web" "$P_NUC/nuclei_web.jsonl" "$NUCLEI_CHUNK" "$NUCLEI_TIMEOUT" "findings" "$NUCLEI_BUDGET" -- \
      nuclei -l @IN@ "${nf[@]}" "${mode[@]}" "${extra[@]}" -o @OUT@
  else : > "$P_NUC/nuclei_web.jsonl"; fi

  if [[ -s "$net" ]] && ! stage_skipping; then
    local -a netmode=(-s "$NUCLEI_SEVERITY")
    [[ "$NUCLEI_MODE" == "full" ]] && netmode=()
    if has_flag nuclei -pt; then netmode+=(-pt tcp); else netmode+=(-t network/); fi
    run_chunked "nuclei network" "$net" "$P_NUC/nuclei_network.jsonl" "$NUCLEI_CHUNK" "$NUCLEI_TIMEOUT" "findings" "$NUCLEI_BUDGET" -- \
      nuclei -l @IN@ "${nf[@]}" "${netmode[@]}" "${extra[@]}" -o @OUT@
  else : > "$P_NUC/nuclei_network.jsonl"; fi

  if [[ -s "$tko" ]] && ! stage_skipping; then
    run_chunked "nuclei takeover" "$tko" "$P_NUC/nuclei_takeover.jsonl" "$NUCLEI_CHUNK" "$NUCLEI_TIMEOUT" "findings" "$NUCLEI_BUDGET" -- \
      nuclei -l @IN@ "${nf[@]}" -tags takeover "${extra[@]}" -o @OUT@
  else : > "$P_NUC/nuclei_takeover.jsonl"; fi

  cat "$P_NUC/nuclei_web.jsonl" "$P_NUC/nuclei_network.jsonl" "$P_NUC/nuclei_takeover.jsonl" 2>/dev/null | sort -u > "$F_NUCLEI"
  ok "nuclei stage complete — $(count_lines "$F_NUCLEI") finding(s)"
  py nuclei-summary "$F_NUCLEI" | sed 's/^/      /'
}

# ───────────────────────────── Stage 7 ───────────────────────────────────────
# Archive tools are slow and provider rate-limited, so they run late. Both are
# queried once per APEX domain: an apex query already covers every subdomain the
# providers know, so looping per host (v6 gau) only repeated work.
run_stage7() {
  section "STAGE 7 — Archived/historical URL discovery"
  stage_skip_reset
  local wm_out="$P_ARCH/waymore_urls.txt" gau_out="$P_ARCH/gau_urls.txt" apex="$P_ARCH/apex_domains.txt"
  : > "$wm_out"; : > "$gau_out"
  if [[ "${#DOMAINS[@]}" -eq 0 ]]; then
    warn "No target domains (IP/CIDR-only run) — skipping archive stage."
    return
  fi
  { for d in "${DOMAINS[@]}"; do base_domain_of "$d"; done; } | sort -u > "$apex"
  local available cap
  available="$(count_lines "$apex")"
  cap="$ARCHIVE_MAX_HOSTS"
  if [[ "$cap" -gt 0 && "$available" -gt "$cap" ]]; then
    head -n "$cap" "$apex" > "$apex.capped"; mv "$apex.capped" "$apex"
    warn "Archive list capped to $cap of $available apex domains (--archive-max-hosts, 0 = all)."
  fi
  [[ "${#DOMAINS[@]}" -gt "$(count_lines "$apex")" ]] && info "Collapsed ${#DOMAINS[@]} target domain(s) to $(count_lines "$apex") apex domain(s)."
  set_active_candidates "$apex"
  maybe_edit_file_interactively "$apex" "archive apex-domain list"
  local total idx host rc=0
  total="$(count_lines "$apex")"
  info "Archive stage: $total apex domain(s). Limits per domain: waymore $(fmt_dur "$WAYMORE_TIMEOUT"), gau $(fmt_dur "$GAU_TIMEOUT"); s = skip this one, S = skip the rest."

  if tool_ready waymore waymore "Run waymore to pull archived URLs?"; then
    idx=0
    while IFS= read -r host; do
      [[ -z "$host" ]] && continue
      idx=$((idx + 1))
      local -a wa=(-i "$host" -mode U -oU "$P_ARCH/waymore_${host}.txt")
      [[ -n "$WAYMORE_CONFIG" ]] && wa=(-c "$WAYMORE_CONFIG" "${wa[@]}")
      SPIN_PROGRESS="domain $idx/$total: $host"
      SPIN_WATCH="$P_ARCH/waymore_${host}.txt"; SPIN_WATCH_LABEL="urls"
      SPIN_TIMEOUT="$WAYMORE_TIMEOUT"; SPIN_STALL_KILL="$WAYMORE_TIMEOUT"
      run_spinner "waymore" "$P_ARCH/waymore_${host}.log" waymore "${wa[@]}"
      rc=$?
      cat "$P_ARCH/waymore_${host}.txt" 2>/dev/null >> "$wm_out" || true
      [[ "$rc" -eq 131 ]] && break
    done < "$apex"
    sort -u "$wm_out" -o "$wm_out"
    ok "waymore total archived URLs: $(count_lines "$wm_out")"
  else
    warn "Skipping waymore"
  fi

  if tool_ready gau gau "Run gau to collect historical URLs?"; then
    idx=0
    while IFS= read -r host; do
      [[ -z "$host" ]] && continue
      idx=$((idx + 1))
      SPIN_PROGRESS="domain $idx/$total: $host"
      SPIN_WATCH="$P_ARCH/gau_${host}.txt"; SPIN_WATCH_LABEL="urls"
      SPIN_TIMEOUT="$GAU_TIMEOUT"; SPIN_STALL_KILL="$GAU_TIMEOUT"
      run_spinner "gau" "$P_ARCH/gau_${host}.log" \
        gau --subs --threads 5 --retries 1 --timeout 20 --blacklist png,jpg,jpeg,gif,svg,woff,ttf,ico \
          --o "$P_ARCH/gau_${host}.txt" "$host"
      rc=$?
      cat "$P_ARCH/gau_${host}.txt" 2>/dev/null >> "$gau_out" || true
      [[ "$rc" -eq 131 ]] && break
    done < "$apex"
    sort -u "$gau_out" -o "$gau_out"
    ok "gau total historical URLs: $(count_lines "$gau_out")"
  else
    warn "Skipping gau"
  fi

  # unified, in-scope URL corpus
  cat "$wm_out" "$gau_out" 2>/dev/null | sed '/^[[:space:]]*$/d' | sort -u > "$P_ARCH/all_urls.txt" || true
  py scope-urls "$P_ARCH/all_urls.txt" "$RUN_DIR/.scope_domains.txt" "$P_ARCH/all_urls.scoped"
  [[ -f "$P_ARCH/all_urls.scoped" ]] && mv "$P_ARCH/all_urls.scoped" "$P_ARCH/all_urls.txt"
  if [[ -s "$P_ARCH/all_urls.txt" ]]; then
    grep -Eai '\.(js)(\?|$)' "$P_ARCH/all_urls.txt" | sort -u > "$P_ARCH/javascript_urls.txt" || true
    grep -Eai '(admin|login|signin|auth|oauth|sso|api|graphql|swagger|openapi|actuator|debug|internal|upload|download|redirect|callback|token|key|secret|backup|\.git|\.env|config)' \
      "$P_ARCH/all_urls.txt" | sort -u > "$P_ARCH/interesting_urls.txt" || true
    grep -Eai '\?[^ ]*=' "$P_ARCH/all_urls.txt" | sort -u > "$P_ARCH/parameterized_urls.txt" || true
  else
    : > "$P_ARCH/javascript_urls.txt"; : > "$P_ARCH/interesting_urls.txt"; : > "$P_ARCH/parameterized_urls.txt"
  fi
  ok "Unified in-scope URL corpus: $(count_lines "$P_ARCH/all_urls.txt") URLs"
}

# ───────────────────────────── Stage 8: report ───────────────────────────────
run_report() {
  section "STAGE 8 — Building per-host HTML report"
  stage_skip_reset
  if ! have python3; then err "python3 is required to build the report."; return; fi
  local total_dur
  total_dur="$(fmt_dur $(( $(date +%s) - RUN_START_TS )))"
  SQUIZ_TS="$TS" SQUIZ_SCRIPT="$SCRIPT_NAME" SQUIZ_WALL="$total_dur" SQUIZ_TARGETS="$TARGET_INPUT" \
    py report "$RUN_DIR" && ok "Report written → $RUN_DIR/report.html  (also hosts_summary.csv, findings.csv)" ||
    err "Report generation failed — raw files are all still under $RUN_DIR"
}

# ─────────────────────────────── Usage ───────────────────────────────────────
usage() {
  cat <<EOF
Usage: $SCRIPT_NAME [-t target] [-o output_dir] [-m modules] [-w waymore_config] [-T seconds] [-y] [-n] [-h]

  -t target                 Host, comma-separated list, or file. Supports:
                            *.example.com   !dev.example.com   192.168.1.10   192.168.1.0/24
  -o output_dir             Base output directory. Default: ./recon_out
  -m / --modules LIST       Run without prompts. Stage aliases: discovery permutations resolution
                            ports http nuclei archive report (or 1-8). Single tools by name:
                            subfinder assetfinder crtsh shuffledns puredns recursive-dns alterx dnsx
                            dnsposture naabu nmap tlsx httpx katana gowitness nuclei waymore gau report.
                            Optional (never implied by a stage alias or "all"): amass ffuf
  -w waymore_config         Path to waymore config.yml.
  -T / --timeout SECS       Fallback max runtime per external call. Default: $COMMAND_TIMEOUT (0 = unlimited)
  -y / --yes                Assume yes to prompts.        -n / --non-interactive   Use defaults.
  --check-tools             Show which tools are installed and exit.

 DNS / discovery
  --wordlist PATH  --resolvers PATH       Brute-force wordlist / resolver list (shuffledns, puredns).
  --dnsx-resolvers LIST|FILE              Resolvers for dnsx. Default: $DNSX_RESOLVERS
  --noise ask|keep|drop|sample      End of stage 1: what to do with machine-generated host clusters (default ask;
                                    unattended runs use sample). --noise-threshold N (default $NOISE_THRESHOLD), --noise-sample N (default $NOISE_SAMPLE)
  --alterx-limit N / --alterx-max-input N Cap permutation output / input hosts (default $ALTERX_LIMIT / $ALTERX_MAX_INPUT)

 Ports / services
  --ports SCOPE                  top100 | top1000 | all | 1-65535 | 80,443,8080
  --extra-ports PORTS            Second pass over non-standard ports.    --no-extra-ports
  --naabu-scan-type syn|connect  --naabu-rate N   --naabu-retries N      (drop rate if real ports go missing)
  --no-exclude-cdn               Port-scan CDN edge IPs too (default: naabu -exclude-cdn).
  --naabu-chunk N                IP/CIDR lines per naabu chunk (default $NAABU_CHUNK)
  --no-nmap-scripts              nmap -sV only (default adds -sC).     --nmap-udp   UDP top-25 (needs root)

 Wildcards
  --no-wildcard-filter  --probe-wildcards  --no-probe-wildcards
  --naabu-add-wildcard-ips / --no-naabu-add-wildcard-ips

 Web / nuclei
  --nuclei-mode standard|auto|full   standard = severity-filtered (default), auto = tech-detect driven (-as), full = everything
  --nuclei-severity LIST             default: $NUCLEI_SEVERITY (add info for noise)
  --nuclei-rate N   --nuclei-chunk N   --nuclei-oob (enable interactsh)   --update-templates
  --nuclei-args "ARGS"               extra raw nuclei arguments
  --httpx-chunk N  --httpx-rate N    --no-screenshots   --screenshot-threads N
  --content-discovery                shorthand: include ffuf (also asks for a wordlist; see --ffuf-wordlist)
  --ffuf-wordlist PATH

 Hang protection (all TIMEOUTs are per chunk / per invocation)
  --stall-warn SECS (default $STALL_WARN)   --stall-kill SECS (default $STALL_KILL)   --no-stall-kill
  --heartbeat SECS (default $HEARTBEAT_SECS)
  --nuclei-timeout $NUCLEI_TIMEOUT  --nuclei-budget $NUCLEI_BUDGET  --httpx-timeout $HTTPX_TIMEOUT  --naabu-timeout $NAABU_TIMEOUT
  --nmap-timeout $NMAP_TIMEOUT  --tlsx-timeout $TLSX_TIMEOUT  --katana-timeout $KATANA_TIMEOUT  --screenshot-timeout $SCREENSHOT_TIMEOUT
  --waymore-timeout $WAYMORE_TIMEOUT  --gau-timeout $GAU_TIMEOUT  --archive-max-hosts N (apex domains, default $ARCHIVE_MAX_HOSTS)

 Resume
  --resume RUN_DIR | --resume-latest      Continue a run. Finished stages AND finished chunks are skipped.
                                          Delete RUN_DIR/.completed_stages (or a line) to rerun a stage;
                                          delete a stage dir's .chunks_<tool> to rerun a tool.
 TUI
  --tui    tmux split-screen: pipeline | editable candidate list (fzf) | live status bar.

While a tool is running:  s skip current tool/chunk · S skip tool and rest of stage · Ctrl-C abort (resumable)
Output: RUN_DIR/report.html — per-host, filterable. Needs python3 (stdlib only).
EOF
}

# ─────────────────────────────── Arguments ───────────────────────────────────
while [[ $# -gt 0 ]]; do
  case "$1" in
    -t) TARGET_INPUT="${2:-}"; cli_set target_input; shift 2 ;;
    -o) BASE_OUT="${2:-}"; shift 2 ;;
    -m|--modules) MODULES_CSV="${2:-}"; AUTO_MODULES=1; cli_set modules; shift 2 ;;
    -w|--waymore-config) WAYMORE_CONFIG="${2:-}"; shift 2 ;;
    -T|--timeout) COMMAND_TIMEOUT="${2:-}"; cli_set command_timeout; shift 2 ;;
    -y|--yes) ASSUME_YES=1; shift ;;
    -n|--non-interactive) NON_INTERACTIVE=1; shift ;;
    --check-tools) CHECK_TOOLS_ONLY=1; shift ;;
    --wordlist) WORDLIST_DEFAULT="${2:-}"; cli_set wordlist; shift 2 ;;
    --resolvers) RESOLVERS_DEFAULT="${2:-}"; cli_set resolvers; shift 2 ;;
    --noise) case "${2:-}" in ask|keep|drop|sample) NOISE_MODE="$2"; cli_set noise_mode ;; *) warn "--noise must be ask|keep|drop|sample" ;; esac; shift 2 ;;
    --noise-threshold) NOISE_THRESHOLD="${2:-40}"; cli_set noise_threshold; shift 2 ;;
    --noise-sample) NOISE_SAMPLE="${2:-3}"; cli_set noise_sample; shift 2 ;;
    --dnsx-resolvers) DNSX_RESOLVERS="${2:-}"; cli_set dnsx_resolvers; shift 2 ;;
    --alterx-limit) ALTERX_LIMIT="${2:-}"; shift 2 ;;
    --alterx-max-input) ALTERX_MAX_INPUT="${2:-}"; shift 2 ;;
    --ports) PORT_SCOPE_DEFAULT="${2:-top1000}"; cli_set port_scope; shift 2 ;;
    --extra-ports) EXTRA_PORTS_DEFAULT="${2:-}"; EXTRA_PORTS_ENABLED=1; cli_set extra_ports; cli_set extra_ports_enabled; shift 2 ;;
    --no-extra-ports) EXTRA_PORTS_ENABLED=0; cli_set extra_ports_enabled; shift ;;
    --naabu-scan-type)
      case "${2:-}" in
        syn) NAABU_SCAN_TYPE="s"; cli_set naabu_scan_type ;;
        connect) NAABU_SCAN_TYPE="c"; cli_set naabu_scan_type ;;
        *) warn "--naabu-scan-type must be 'syn' or 'connect' — ignoring '${2:-}'." ;;
      esac
      shift 2 ;;
    --naabu-rate) [[ "${2:-}" =~ ^[0-9]+$ ]] && { NAABU_RATE="$2"; cli_set naabu_rate; }; shift 2 ;;
    --naabu-retries) [[ "${2:-}" =~ ^[0-9]+$ ]] && { NAABU_RETRIES="$2"; cli_set naabu_retries; }; shift 2 ;;
    --naabu-chunk) NAABU_CHUNK="${2:-64}"; shift 2 ;;
    --no-exclude-cdn) NAABU_EXCLUDE_CDN=0; cli_set naabu_exclude_cdn; shift ;;
    --no-nmap-scripts) NMAP_SCRIPTS=0; cli_set nmap_scripts; shift ;;
    --nmap-udp) NMAP_UDP=1; cli_set nmap_udp; shift ;;
    --no-wildcard-filter) WILDCARD_FILTER=0; cli_set wildcard_filter; shift ;;
    --probe-wildcards) PROBE_WILDCARDS=1; PROBE_WILDCARDS_SET=1; cli_set probe_wildcards; shift ;;
    --no-probe-wildcards) PROBE_WILDCARDS=0; PROBE_WILDCARDS_SET=1; cli_set probe_wildcards; shift ;;
    --naabu-add-wildcard-ips) NAABU_ADD_WILDCARD_IPS=1; cli_set naabu_add_wildcard_ips; shift ;;
    --no-naabu-add-wildcard-ips) NAABU_ADD_WILDCARD_IPS=0; cli_set naabu_add_wildcard_ips; shift ;;
    --nuclei-mode)
      case "${2:-}" in standard|auto|full) NUCLEI_MODE="$2"; cli_set nuclei_mode ;; *) warn "--nuclei-mode must be standard|auto|full" ;; esac
      shift 2 ;;
    --nuclei-severity) NUCLEI_SEVERITY="${2:-}"; cli_set nuclei_severity; shift 2 ;;
    --nuclei-rate) NUCLEI_RATE="${2:-150}"; shift 2 ;;
    --nuclei-chunk) NUCLEI_CHUNK="${2:-40}"; shift 2 ;;
    --nuclei-oob) NUCLEI_OOB=1; cli_set nuclei_oob; shift ;;
    --update-templates) NUCLEI_UPDATE=1; cli_set nuclei_update; shift ;;
    --nuclei-args) NUCLEI_EXTRA_ARGS="${2:-}"; cli_set nuclei_extra_args; shift 2 ;;
    --httpx-chunk) HTTPX_CHUNK="${2:-250}"; shift 2 ;;
    --httpx-rate) HTTPX_RATE="${2:-150}"; shift 2 ;;
    --content-discovery) MODULES_CSV="${MODULES_CSV:+$MODULES_CSV,}ffuf"; shift ;;
    --ffuf-wordlist) FFUF_WORDLIST_DEFAULT="${2:-}"; cli_set ffuf_wordlist; shift 2 ;;
    --stall-warn) STALL_WARN="${2:-0}"; cli_set stall_warn; shift 2 ;;
    --stall-kill) STALL_KILL="${2:-0}"; cli_set stall_kill; shift 2 ;;
    --no-stall-kill) STALL_KILL=0; cli_set stall_kill; shift ;;
    --heartbeat) HEARTBEAT_SECS="${2:-30}"; shift 2 ;;
    --nuclei-timeout) NUCLEI_TIMEOUT="${2:-0}"; shift 2 ;;
    --nuclei-budget) NUCLEI_BUDGET="${2:-0}"; shift 2 ;;
    --httpx-timeout) HTTPX_TIMEOUT="${2:-0}"; shift 2 ;;
    --naabu-timeout) NAABU_TIMEOUT="${2:-0}"; shift 2 ;;
    --nmap-timeout) NMAP_TIMEOUT="${2:-0}"; shift 2 ;;
    --tlsx-timeout) TLSX_TIMEOUT="${2:-0}"; shift 2 ;;
    --waymore-timeout) WAYMORE_TIMEOUT="${2:-0}"; shift 2 ;;
    --gau-timeout) GAU_TIMEOUT="${2:-0}"; shift 2 ;;
    --katana-timeout) KATANA_TIMEOUT="${2:-0}"; shift 2 ;;
    --screenshot-timeout) SCREENSHOT_TIMEOUT="${2:-0}"; shift 2 ;;
    --screenshot-threads) SCREENSHOT_THREADS="${2:-8}"; shift 2 ;;
    --no-screenshots) SKIP_SCREENSHOTS=1; cli_set no_screenshots; shift ;;
    --archive-max-hosts) ARCHIVE_MAX_HOSTS="${2:-0}"; cli_set archive_max_hosts; shift 2 ;;
    --tui) TUI_REQUESTED=1; shift ;;
    --tui-inner) TUI_MODE=1; TUI_INNER_RUN_DIR="${2:-}"; shift 2 ;;
    --tui-editor) TUI_EDITOR_RUN_DIR="${2:-}"; shift 2 ;;
    --resume) RESUME_DIR="${2:-}"; shift 2 ;;
    --resume-latest) RESUME_LATEST=1; shift ;;
    -h|--help) usage; exit 0 ;;
    *) err "Unknown argument: $1"; usage; exit 1 ;;
  esac
done

# --tui-editor never touches the pipeline: just the fzf candidate browser.
if [[ -n "$TUI_EDITOR_RUN_DIR" ]]; then
  run_candidate_editor "$TUI_EDITOR_RUN_DIR"
  exit 0
fi

for _v in COMMAND_TIMEOUT STALL_WARN STALL_KILL HEARTBEAT_SECS NUCLEI_TIMEOUT NUCLEI_CHUNK NUCLEI_BUDGET NUCLEI_RATE \
          WAYMORE_TIMEOUT GAU_TIMEOUT KATANA_TIMEOUT ARCHIVE_MAX_HOSTS HTTPX_TIMEOUT HTTPX_CHUNK HTTPX_RATE NAABU_TIMEOUT \
          NAABU_CHUNK NMAP_TIMEOUT TLSX_TIMEOUT SCREENSHOT_TIMEOUT SCREENSHOT_THREADS ALTERX_LIMIT ALTERX_MAX_INPUT NOISE_THRESHOLD NOISE_SAMPLE; do
  _val="${!_v}"
  if ! [[ "$_val" =~ ^[0-9]+$ ]]; then err "Invalid value for $_v: '$_val' (must be an integer)"; exit 1; fi
done
unset _v _val

# ─────────────────────────────── Initialisation ──────────────────────────────
init_tool_path
init_launcher
if [[ "$CHECK_TOOLS_ONLY" -eq 1 ]]; then banner; check_tools; exit 0; fi
if ! have python3; then
  err "python3 is required (JSON handling + report). macOS: xcode-select --install   Debian/Ubuntu: apt install python3"
  exit 1
fi
if [[ -n "$RESOLVERS_DEFAULT" && -f "$RESOLVERS_DEFAULT" ]]; then
  mkdir -p "$HOME/.config/puredns" 2>/dev/null || true
  [[ -f "$HOME/.config/puredns/resolvers.txt" ]] || cp "$RESOLVERS_DEFAULT" "$HOME/.config/puredns/resolvers.txt" 2>/dev/null || true
fi
if [[ -z "$WAYMORE_CONFIG" && -f "$HOME/.config/waymore/config.yml" ]]; then
  WAYMORE_CONFIG="$HOME/.config/waymore/config.yml"
fi
if [[ -n "$WAYMORE_CONFIG" && "$WAYMORE_CONFIG" == ~/* ]]; then WAYMORE_CONFIG="$HOME/${WAYMORE_CONFIG#~/}"; fi
if [[ -n "$WAYMORE_CONFIG" && ! -f "$WAYMORE_CONFIG" ]]; then
  warn "waymore config not found: $WAYMORE_CONFIG — waymore will run without -c"
  WAYMORE_CONFIG=""
fi
banner

# ─────────────────────────────── Run directory ───────────────────────────────
if [[ "$RESUME_LATEST" -eq 1 && -z "$RESUME_DIR" ]]; then
  [[ -z "$BASE_OUT" ]] && BASE_OUT="$(ask "Base output directory to look for a previous run in" "./recon_out")"
  RESUME_DIR="$(ls -dt "${BASE_OUT%/}"/run_*/ 2>/dev/null | head -n1)"
  RESUME_DIR="${RESUME_DIR%/}"
  if [[ -z "$RESUME_DIR" ]]; then err "No previous run_* directory found under ${BASE_OUT%/} to resume."; exit 1; fi
fi

if [[ -n "$TUI_INNER_RUN_DIR" ]]; then
  # left/log pane re-exec'd by tui_launch_and_attach(): the outer process already
  # created the run dir and manifest, so reload everything from it.
  load_resume_manifest "$TUI_INNER_RUN_DIR"
  parse_targets "$TARGET_INPUT"
elif [[ -n "$RESUME_DIR" ]]; then
  load_resume_manifest "$RESUME_DIR"
  parse_targets "$TARGET_INPUT"
  if [[ "${#DOMAINS[@]}" -eq 0 && "${#CIDRS[@]}" -eq 0 && "${#RAW_IPS[@]}" -eq 0 ]]; then
    err "Could not parse any valid targets from the resumed manifest."; exit 1
  fi
  info "Resuming run: $RUN_DIR"
else
  [[ -z "$TARGET_INPUT" ]] && TARGET_INPUT="$(ask "Target host, comma-separated list, or path to target file")"
  if [[ -z "$TARGET_INPUT" ]]; then err "No target provided. Exiting."; exit 1; fi
  [[ -z "$BASE_OUT" ]] && BASE_OUT="$(ask "Base output directory" "./recon_out")"
  mkdir -p "$BASE_OUT"
  BASE_OUT="$(cd "$BASE_OUT" && pwd)"
  parse_targets "$TARGET_INPUT"
  if [[ "${#DOMAINS[@]}" -eq 0 && "${#CIDRS[@]}" -eq 0 && "${#RAW_IPS[@]}" -eq 0 ]]; then
    err "Could not parse any valid targets."; exit 1
  fi
  RUN_DIR="${BASE_OUT%/}/run_${TS}"
  mkdir -p "$RUN_DIR"
  LOG_FILE="$RUN_DIR/recon.log"; : > "$LOG_FILE"
  # keep a private copy of a target file so --resume/--tui never depend on its path
  if [[ -f "$TARGET_INPUT" ]]; then
    cp "$TARGET_INPUT" "$RUN_DIR/targets_input.txt"
    TARGET_INPUT="$RUN_DIR/targets_input.txt"
  fi
  write_manifest
fi

init_paths
write_helper
write_scope_files
TIMINGS_FILE="${BASE_OUT%/}/.squiz_timings"
[[ -f "$TIMINGS_FILE" ]] || : > "$TIMINGS_FILE" 2>/dev/null || TIMINGS_FILE=""
if [[ -f "$RUN_DIR/.completed_stages" ]]; then
  RESUMED_COMPLETED_STAGES=" $(tr '\n' ' ' < "$RUN_DIR/.completed_stages") "
fi

PIPELINE_COMPLETED=0
RESUME_HINT_PRINTED=0
print_resume_hint() {
  [[ "$RESUME_HINT_PRINTED" -eq 1 ]] && return 0
  [[ -n "${RUN_DIR:-}" ]] || return 0
  RESUME_HINT_PRINTED=1
  echo -e "\n${C_PINK}♡ Stopped before finishing.${C_RESET} Resume this scan later with:" >&2
  echo -e "  ${C_LILAC}bash \"$0\" --resume \"$RUN_DIR\"${C_RESET}" >&2
  echo -e "  ${C_DIM}(finished stages and finished chunks are skipped; or: bash \"$0\" --resume-latest -o \"${BASE_OUT:-.}\")${C_RESET}" >&2
}
print_resume_hint_on_exit() { [[ "$PIPELINE_COMPLETED" -eq 1 ]] && return 0; print_resume_hint; }
trap print_resume_hint_on_exit EXIT
trap 'exit 143' TERM HUP

if [[ "$TUI_REQUESTED" -eq 1 && "$TUI_MODE" -eq 0 ]]; then
  tui_launch_and_attach
  PIPELINE_COMPLETED=1
  exit 0
fi

print_target_summary
[[ -n "$RESUMED_COMPLETED_STAGES" ]] && info "Already completed in this run directory:${RESUMED_COMPLETED_STAGES}"
check_tools
info "Output directory for this run: $RUN_DIR"
info "Live controls: ${C_BOLD}s${C_RESET} skip current tool/chunk · ${C_BOLD}S${C_RESET} skip rest of stage · ${C_BOLD}Ctrl-C${C_RESET} abort (resumable)"
info "Idle tools warn after $(fmt_dur "$STALL_WARN")$([[ "$STALL_KILL" -gt 0 ]] && echo " and are terminated after $(fmt_dur "$STALL_KILL")"); long scans run in chunks with their own timeouts."
echo

# ─────────────────────────────── Stage gate ──────────────────────────────────
STAGE_GATE_RESULT=""
gate_decision() {
  local n="$1" name="$2" alias="$3" est
  if [[ "$AUTO_MODULES" -eq 1 ]]; then
    if stage_selected "$alias"; then STAGE_GATE_RESULT="run"; else STAGE_GATE_RESULT="skip"; fi
    return
  fi
  if ! stage_available "$n"; then
    warn "Stage $n ($name) is missing one or more tools (expected: $(stage_tools "$n")) — available sub-tools still run."
  fi
  est="$(timing_lookup "stage_${n}" 2>/dev/null || true)"
  prompt_choice "Run Stage $n — ${name}?${est:+ (took $(fmt_dur "$est") last time)}" y 1
  case "$PROMPT_CHOICE_RESULT" in
    yes) STAGE_GATE_RESULT="run" ;;
    back) STAGE_GATE_RESULT="back" ;;
    *) STAGE_GATE_RESULT="skip" ;;
  esac
}
# When a stage is answered 'n', later stages still need something sensible to read.
stage_skip_defaults() {
  case "$1" in
    1) [[ -s "$F_SUBS" ]] || { [[ "${#DOMAINS[@]}" -gt 0 ]] && printf '%s\n' "${DOMAINS[@]}" > "$F_SUBS"; } ;;
    3) if [[ ! -s "$F_RESOLVED" ]]; then
         { cat "$F_SUBS" "$F_PERMS" 2>/dev/null; [[ "${#DOMAINS[@]}" -gt 0 ]] && printf '%s\n' "${DOMAINS[@]}"; } | sort -u > "$F_RESOLVED"
         cp "$F_RESOLVED" "$F_RESOLVED_ALL"
       fi ;;
  esac
  return 0
}

# ───────────────────────────── Pipeline ──────────────────────────────────────
# Driven as a loop so 'b' (back) can return to the previous stage's prompt and
# --resume can skip what an earlier invocation finished.
STAGE_NUMS=(1 2 3 4 5 6 7 8)
STAGE_NAMES=("Subdomain discovery" "Permutation generation" "Resolution + DNS posture" "Ports, services & TLS" "HTTP probe, crawl, screenshots" "Nuclei scan" "Archive / historical URL discovery" "Per-host HTML report")
STAGE_ALIASES=(discovery permutations resolution ports http nuclei archive report)
STAGE_RUN_FUNCS=(run_stage1 run_stage2 run_stage3 run_stage4 run_stage5 run_stage6 run_stage7 run_report)

pipeline_idx=0
pipeline_total=${#STAGE_NUMS[@]}
while [[ "$pipeline_idx" -lt "$pipeline_total" ]]; do
  snum="${STAGE_NUMS[$pipeline_idx]}"
  sname="${STAGE_NAMES[$pipeline_idx]}"
  salias="${STAGE_ALIASES[$pipeline_idx]}"
  srun="${STAGE_RUN_FUNCS[$pipeline_idx]}"

  # the report is cheap and must always reflect the latest data, so it is never "already complete"
  if [[ "$snum" != "8" ]] && stage_was_already_complete "$snum"; then
    info "Stage $snum ($sname) already completed in this run directory — resuming past it. (Delete $RUN_DIR/.completed_stages to rerun.)"
    pipeline_idx=$((pipeline_idx + 1))
    continue
  fi
  gate_decision "$snum" "$sname" "$salias"
  case "$STAGE_GATE_RESULT" in
    run)
      stage_start="$(date +%s)"
      "$srun"
      stage_dur=$(( $(date +%s) - stage_start ))
      record_stage_time "$snum" "$sname" "$stage_dur"
      timing_record "stage_${snum}" "$stage_dur"
      ok "Stage $snum finished in $(fmt_dur "$stage_dur") ${C_DIM}(total so far: $(fmt_dur $(( $(date +%s) - RUN_START_TS ))))${C_RESET}"
      # a stage cut short with S is not complete: --resume will pick it up (chunks already done are reused)
      if stage_skipping; then warn "Stage $snum was cut short — not marked complete, --resume will continue it."; else mark_stage_complete "$snum"; fi
      stage_skip_reset
      pipeline_idx=$((pipeline_idx + 1))
      ;;
    back)
      if [[ "$pipeline_idx" -gt 0 ]]; then pipeline_idx=$((pipeline_idx - 1)); else warn "Already at the first stage."; fi
      ;;
    *)
      warn "Stage $snum ($sname) skipped entirely"
      stage_skip_defaults "$snum"
      pipeline_idx=$((pipeline_idx + 1))
      ;;
  esac
done

# ───────────────────────────────── Done ──────────────────────────────────────
PIPELINE_COMPLETED=1
section "Done ♡"
if [[ -s "$RUN_DIR/.stage_times" ]]; then
  echo -e "${C_LILAC}  stage durations:${C_RESET}"
  while IFS='|' read -r _n _name _secs; do
    [[ -z "$_n" ]] && continue
    printf "    ${C_PINK}%s${C_RESET} %-38s ${C_LILAC}%s${C_RESET}\n" "$_n" "$_name" "$(fmt_dur "$_secs")"
  done < "$RUN_DIR/.stage_times"
fi
_unscanned=""
for _f in "$RUN_DIR"/*/unscanned_*.txt; do [[ -s "$_f" ]] && _unscanned="${_unscanned}    $_f ($(count_lines "$_f") targets)"$'\n'; done
if [[ -n "$_unscanned" ]]; then
  warn "Some targets were NOT fully processed (timeout/skip/budget). Re-run them or raise the timeouts:"
  printf '%s' "$_unscanned"
fi
ok "Total wall clock: $(fmt_dur $(( $(date +%s) - RUN_START_TS )))"
ok "All artifacts under: $RUN_DIR"
[[ -f "$RUN_DIR/report.html" ]] && ok "Open the report: $RUN_DIR/report.html"
echo -e "${C_PINK}  ･ ｡ﾟ☆: *.☽ .* ✧ hack the planet ✧ *. ☾.* :☆ﾟ･ ｡${C_RESET}"
