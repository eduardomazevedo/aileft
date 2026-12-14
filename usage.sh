#!/usr/bin/env bash
set -euo pipefail

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

readarray -t codex_auth < <(jq -r '.tokens.access_token, .tokens.account_id' ~/.codex/auth.json)
agy_token=$(jq -r '.token.access_token' ~/.gemini/antigravity-cli/antigravity-oauth-token)

curl -sS --max-time 10 \
  -H "Authorization: Bearer ${codex_auth[0]}" \
  -H "ChatGPT-Account-Id: ${codex_auth[1]}" \
  -H "User-Agent: codex-cli" \
  "https://chatgpt.com/backend-api/wham/usage" \
  > "$tmpdir/codex.json" &
pid_codex=$!

curl -sS --max-time 10 \
  -X POST \
  -H "Authorization: Bearer ${agy_token}" \
  -H "Content-Type: application/json" \
  -H "User-Agent: antigravity" \
  -d '{}' \
  "https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary" \
  > "$tmpdir/agy.json" &
pid_agy=$!

wait "$pid_codex" "$pid_agy"

now_epoch=$(date +%s)

{
  jq -r '
    .rate_limit | [.primary_window, .secondary_window][] |
    select(. != null) |
    (if .limit_window_seconds == 604800 then "Weekly"
     elif .limit_window_seconds == 18000 then "5h"
     else "\(.limit_window_seconds / 60 | floor)m" end) as $w |
    "\($w)\tcodex\t\(100 - (.used_percent | round))\t\(.limit_window_seconds)\t\(.reset_at)"
  ' "$tmpdir/codex.json"

  jq -r '
    .groups[] |
    (if (.displayName | test("Gemini"; "i")) then "agy (Gemini)"
     else "agy (Claude/GPT)" end) as $tool |
    .buckets[] |
    (if .window == "weekly" then "Weekly" else .window end) as $w |
    (if .window == "weekly" then 604800 elif .window == "5h" then 18000 else 0 end) as $dur |
    "\($w)\t\($tool)\t\((.remainingFraction * 100) | round)\t\($dur)\t\(.resetTime)"
  ' "$tmpdir/agy.json"
} | while IFS=$'\t' read -r win tool left dur reset_raw; do
  if [[ "$reset_raw" =~ ^[0-9]+$ ]]; then
    reset_epoch="$reset_raw"
  else
    reset_epoch=$(date -d "$reset_raw" +%s)
  fi
  rem=$(( reset_epoch - now_epoch ))
  (( rem < 0 )) && rem=0
  if (( dur > 0 )); then
    time_pct=$(( (rem * 100 + dur / 2) / dur ))
    (( time_pct > 100 )) && time_pct=100
    time_str="${time_pct}%"
  else
    time_str="-"
  fi
  days=$(( rem / 86400 ))
  hours=$(( (rem % 86400) / 3600 ))
  mins=$(( (rem % 3600) / 60 ))
  if (( days > 0 )); then
    rel="${days}d ${hours}h"
  elif (( hours > 0 )); then
    rel="${hours}h ${mins}m"
  else
    rel="${mins}m"
  fi
  reset_fmt="$(date -d "@$reset_epoch" '+%b %d %H:%M') ($rel)"
  order=$([[ "$win" == "Weekly" ]] && echo 0 || echo 1)
  printf "%d\t%s\t%s\t%s%%\t%s\t%s\n" "$order" "$win" "$tool" "$left" "$time_str" "$reset_fmt"
done | sort -t$'\t' -k1,1n -s | awk -F'\t' '
BEGIN {
  rows[0,0]="Window"; rows[0,1]="Tool"; rows[0,2]="Left"; rows[0,3]="Time Left"; rows[0,4]="Resets"
  n=1
  for (j=0; j<5; j++) w[j]=length(rows[0,j])
}
{
  for (j=0; j<5; j++) {
    rows[n,j]=$(j+2)
    if (length(rows[n,j]) > w[j]) w[j]=length(rows[n,j])
  }
  n++
}
END {
  fmt=sprintf("%%-%ds  %%-%ds  %%%ds  %%%ds  %%-%ds\n", w[0], w[1], w[2], w[3], w[4])
  printf fmt, rows[0,0], rows[0,1], rows[0,2], rows[0,3], rows[0,4]
  for (j=0; j<5; j++) {
    s=""; for (k=0; k<w[j]; k++) s=s "-"
    dash[j]=s
  }
  printf fmt, dash[0], dash[1], dash[2], dash[3], dash[4]
  for (i=1; i<n; i++) printf fmt, rows[i,0], rows[i,1], rows[i,2], rows[i,3], rows[i,4]
}
'
