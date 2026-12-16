#!/usr/bin/env bash
set -euo pipefail

tmpdir=$(mktemp -d)
trap 'rm -rf "$tmpdir"' EXIT

claude_tok=""
if [[ -f ~/.claude/.credentials.json ]]; then
  claude_tok=$(jq -r '.claudeAiOauth.accessToken // empty' ~/.claude/.credentials.json)
fi

codex_auth=()
if [[ -f ~/.codex/auth.json ]]; then
  readarray -t codex_auth < <(jq -r '.tokens.access_token, .tokens.account_id' ~/.codex/auth.json)
fi

agy_token=""
if [[ -f ~/.gemini/antigravity-cli/antigravity-oauth-token ]]; then
  agy_token=$(jq -r '.token.access_token // empty' ~/.gemini/antigravity-cli/antigravity-oauth-token)
fi

fetch_claude() {
  local tok="$1"
  curl -sS --max-time 10 -o "$tmpdir/claude.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${tok}" \
    -H "anthropic-beta: oauth-2025-04-20" \
    -H "User-Agent: claude-code/2.1.348" \
    -H "Content-Type: application/json" \
    "https://api.anthropic.com/api/oauth/usage" > "$tmpdir/claude.code" || true
}

fetch_codex() {
  local tok="$1" acc="$2"
  curl -sS --max-time 10 -o "$tmpdir/codex.json" -w '%{http_code}' \
    -H "Authorization: Bearer ${tok}" \
    -H "ChatGPT-Account-Id: ${acc}" \
    -H "User-Agent: codex-cli" \
    "https://chatgpt.com/backend-api/wham/usage" > "$tmpdir/codex.code" || true
}

fetch_agy() {
  local tok="$1"
  curl -sS --max-time 10 -o "$tmpdir/agy.json" -w '%{http_code}' \
    -X POST \
    -H "Authorization: Bearer ${tok}" \
    -H "Content-Type: application/json" \
    -H "User-Agent: antigravity" \
    -d '{}' \
    "https://cloudcode-pa.googleapis.com/v1internal:retrieveUserQuotaSummary" > "$tmpdir/agy.code" || true
}

pids=()
if [[ -n "$claude_tok" ]]; then
  fetch_claude "$claude_tok" &
  pids+=($!)
fi

if [[ ${#codex_auth[@]} -ge 2 && -n "${codex_auth[0]}" ]]; then
  fetch_codex "${codex_auth[0]}" "${codex_auth[1]}" &
  pids+=($!)
fi

if [[ -n "$agy_token" ]]; then
  fetch_agy "$agy_token" &
  pids+=($!)
fi

if (( ${#pids[@]} > 0 )); then
  wait "${pids[@]}"
fi

if [[ -f ~/.claude/.credentials.json ]]; then
  c_code=$(cat "$tmpdir/claude.code" 2>/dev/null || echo "")
  if [[ -z "$claude_tok" || "$c_code" == "401" || "$c_code" == "403" ]]; then
    if claude auth status </dev/null >/dev/null 2>&1; then
      claude -p --no-session-persistence --tools "" --strict-mcp-config --disable-slash-commands --setting-sources user --model haiku ok </dev/null >/dev/null 2>&1 || true
      claude_tok=$(jq -r '.claudeAiOauth.accessToken // empty' ~/.claude/.credentials.json)
      [[ -n "$claude_tok" ]] && fetch_claude "$claude_tok"
    fi
  fi
fi

if [[ -f ~/.codex/auth.json ]]; then
  x_code=$(cat "$tmpdir/codex.code" 2>/dev/null || echo "")
  if [[ ${#codex_auth[@]} -lt 2 || -z "${codex_auth[0]}" || "$x_code" == "401" || "$x_code" == "403" ]]; then
    if codex login status </dev/null >/dev/null 2>&1; then
      codex exec --ephemeral --skip-git-repo-check --ignore-user-config --ignore-rules ok </dev/null >/dev/null 2>&1 || true
      readarray -t codex_auth < <(jq -r '.tokens.access_token, .tokens.account_id' ~/.codex/auth.json)
      [[ ${#codex_auth[@]} -ge 2 && -n "${codex_auth[0]}" ]] && fetch_codex "${codex_auth[0]}" "${codex_auth[1]}"
    fi
  fi
fi

if [[ -f ~/.gemini/antigravity-cli/antigravity-oauth-token ]]; then
  a_code=$(cat "$tmpdir/agy.code" 2>/dev/null || echo "0")
  if [[ -z "$agy_token" || "$a_code" -ge 400 ]]; then
    agy usage --json </dev/null 2>/dev/null > "$tmpdir/agy.json" || true
  fi
fi

now_epoch=$(date +%s)

{
  if [[ -f "$tmpdir/claude.json" ]]; then
    jq -r '
      [{w: "Weekly", dur: 604800, obj: .seven_day},
       {w: "5h", dur: 18000, obj: .five_hour}][] |
      select(.obj != null and .obj.utilization != null) |
      "\(.w)\tclaude\t\(100 - (.obj.utilization | round))\t\(.dur)\t\(.obj.resets_at // "")"
    ' "$tmpdir/claude.json"
  fi

  if [[ -f "$tmpdir/codex.json" ]]; then
    jq -r '
      .rate_limit | [.primary_window, .secondary_window][] |
      select(. != null) |
      (if .limit_window_seconds == 604800 then "Weekly"
       elif .limit_window_seconds == 18000 then "5h"
       else "\(.limit_window_seconds / 60 | floor)m" end) as $w |
      "\($w)\tcodex\t\(100 - (.used_percent | round))\t\(.limit_window_seconds)\t\(.reset_at)"
    ' "$tmpdir/codex.json"
  fi

  if [[ -f "$tmpdir/agy.json" ]]; then
    jq -r '
      (.groups // .command.data.groups // [])[] |
      select((.displayName // .name // "") | test("Gemini"; "i")) |
      .buckets[] |
      (if .window == "weekly" then "Weekly" else .window end) as $w |
      (if .window == "weekly" then 604800 elif .window == "5h" then 18000 else 0 end) as $dur |
      "\($w)\tagy\t\(((.remainingFraction // .remaining_fraction) * 100) | round)\t\($dur)\t\(.resetTime // .reset_time)"
    ' "$tmpdir/agy.json"
  fi
} | while IFS=$'\t' read -r win tool left dur reset_raw; do
  if [[ -z "$reset_raw" ]]; then
    time_str="-"
    reset_fmt="-"
  else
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
  fi
  filled=$(( (left + 5) / 10 ))
  (( filled < 0 )) && filled=0
  (( filled > 10 )) && filled=10
  bar=""
  for ((i=0; i<10; i++)); do
    if (( i < filled )); then bar+="█"; else bar+="░"; fi
  done
  order=$([[ "$win" == "Weekly" ]] && echo 1 || echo 0)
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
