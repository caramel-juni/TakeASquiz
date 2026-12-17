# take-a-squizv8.sh — Multi-stage external recon & network pentest pipeline
`♡ pink/purple "hack the planet" edition ♡`
## Pipeline (stage numbers are stable, new tools live INSIDE the stages):
  1) Discovery      subfinder · assetfinder · crt.sh · amass(opt) · shuffledns · puredns · recursive
  2) Permutations   alterx (capped)
  3) Resolution     dnsx · wildcard detection · DNS posture (NS/MX/SPF/DMARC/AXFR) · dangling-CNAME sweep
  4) Ports          naabu · nmap -sV/-sC (+UDP opt) · tlsx (certs, SAN feedback) · PTR
  5) HTTP           httpx · katana · gowitness · ffuf(opt)
  6) Vuln scan      nuclei (web + non-HTTP network templates + subdomain takeover)
  7) Archive        waymore · gau
  8) Report         single-file HTML, filterable PER HOST  (+ hosts_summary.csv / findings.csv)
## Controls while an external tool is running:
  s        Skip ONLY the current tool/chunk and continue the pipeline
  S        Skip the current tool AND the rest of this stage
  Ctrl-C   Abort the ENTIRE pipeline (resume hint is printed on exit)
## What changed in v8 (anti-hang + coverage rewrite of v6):
  * Every long-running tool now runs in CHUNKS (nuclei, httpx, naabu, nmap,
    tlsx, katana, gowitness, dnsx). A chunk that hangs costs one chunk-timeout,
    not the whole stage, and finished chunks are checkpointed, so --resume
    continues mid-stage instead of restarting it. Unfinished targets are
    written to unscanned_*.txt.
  * Fixed: `read -t 0.05` is rejected by macOS Bash 3.2, so keypresses (s/S)
    were never read and the wait loop busy-spun. Now version-aware.
  * Fixed: no `setsid` on macOS => the tool's children were never killed.
    Now perl-setsid fallback + recursive process-tree kill.
  * Fixed: stall detection was blind to tools that print periodic -stats
    lines (nuclei/httpx/naabu/nmap). Stats lines are now ignored when judging
    "is this still making progress".
  * httpx -ss (headless Chrome inside httpx) removed: it is the #1 source of
    httpx hangs and gowitness already does screenshots. PD update checks (-duc)
    and nuclei interactsh are disabled so offline/filtered networks don't stall.
  * Capability probing: optional flags are only passed if the installed tool
    version advertises them, so version drift can't abort a stage.
  * puredns output goes to -w (was scraping its stderr), gau runs per apex
    domain (was per host with --subs), targets themselves are always resolved,
    results are scope-filtered, `set -u` dropped (an unbound var mid-pipeline
    must not kill a 3-hour run).
  * New: crt.sh, DNS posture + AXFR, dangling-CNAME/takeover sweep, nmap
    service/version, tlsx + SAN feedback, PTR, optional ffuf/amass/UDP.
  * Report: per-HOST model with sidebar, search, severity/port/tech filters,
    host detail pages, cross-host findings table, DNS posture view.

## Designed to work with the Bash shipped with macOS (Bash 3.2). Needs python3
(stdlib only) for JSON handling and the report.
