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
  filled=$(( (left + 5) / 10 ))
  (( filled < 0 )) && filled=0
  (( filled > 10 )) && filled=10
  bar=""
  for ((i=0; i<10; i++)); do
    if (( i < filled )); then bar+="█"; else bar+="░"; fi
  done
  order=$([[ "$win" == "Weekly" ]] && echo 0 || echo 1)
  printf "%d\t%s\t%s\t%s\t%s%%\t%s\t%s\n" "$order" "$win" "$tool" "$bar" "$left" "$time_str" "$reset_fmt"
done | sort -t$'\t' -k1,1n -s | awk -F'\t' '
BEGIN {
  hdr[0]="Tool"; hdr[1]="Left"; hdr[2]="Time Left"; hdr[3]="Resets"
  n=0
  for (j=0; j<4; j++) w[j]=length(hdr[j])
}
{
  win[n]=$2
  tool[n]=$3
  bar[n]=$4
  left[n]=$5
  tleft[n]=$6
  resets[n]=$7
  if (length(tool[n]) > w[0]) w[0]=length(tool[n])
  if (length(left[n]) > w[1]) w[1]=length(left[n])
  if (length(tleft[n]) > w[2]) w[2]=length(tleft[n])
  if (length(resets[n]) > w[3]) w[3]=length(resets[n])
  n++
}
END {
  hfmt=sprintf("%%-%ds  %%-10s  %%%ds  %%%ds  %%-%ds\n", w[0], w[1], w[2], w[3])
  rfmt=sprintf("%%-%ds  %%s  %%%ds  %%%ds  %%-%ds\n", w[0], w[1], w[2], w[3])
  printf hfmt, hdr[0], "Bar", hdr[1], hdr[2], hdr[3]
  for (j=0; j<4; j++) {
    s=""; for (k=0; k<w[j]; k++) s=s "-"
    dash[j]=s
  }
  printf hfmt, dash[0], "----------", dash[1], dash[2], dash[3]
  prev=""
  for (i=0; i<n; i++) {
    if (win[i] != prev) {
      if (prev != "") printf "\n"
      print win[i]
      prev=win[i]
    }
    printf rfmt, tool[i], bar[i], left[i], tleft[i], resets[i]
  }
}
'
