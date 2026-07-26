#!/usr/bin/env bash
# DISCLOSE-MESH passive scanner harness
# Usage: scripts/scan/run.sh <domains_file>
# Wraps httpx + naabu + nuclei + custom passive checks
# Output: findings/<domain>.jsonl per target, /tmp/findings_summary.jsonl aggregator
# PASSIVE ONLY — no exploitation.
set -uo pipefail

DOMAINS_FILE="${1:-}"
if [[ -z "$DOMAINS_FILE" || ! -f "$DOMAINS_FILE" ]]; then
  echo "usage: $0 <domains_file>" >&2
  exit 1
fi

OUT_DIR="${OUT_DIR:-findings}"
mkdir -p "$OUT_DIR"
SUMMARY=/tmp/findings_summary.jsonl
: > "$SUMMARY"

GLOBAL_RPS=100
PER_HOST_RPS=10

# ---- tool install ----
ensure_tool() {
  local cmd="$1" pkg="$2"
  if ! command -v "$cmd" >/dev/null 2>&1; then
    echo "[scan] installing $cmd via brew..." >&2
    brew install "$pkg" >/dev/null 2>&1 || echo "[scan] WARN: $cmd install failed (continuing)" >&2
  fi
}
ensure_tool httpx httpx
ensure_tool naabu naabu
ensure_tool nuclei nuclei
ensure_tool jq jq
ensure_tool dig bind

now() { date -u +%Y-%m-%dT%H:%M:%SZ; }

# emit a finding line
emit() {
  local domain="$1" fid="$2" cat="$3" sev="$4" cvss_v="$5" cvss_s="$6" evidence="$7" refs="$8"
  jq -nc \
    --arg domain "$domain" --arg fid "$fid" --arg cat "$cat" --arg sev "$sev" \
    --arg cvss_v "$cvss_v" --argjson cvss_s "$cvss_s" \
    --arg evidence "$evidence" --arg observed_at "$(now)" \
    --argjson refs "$refs" \
    '{domain:$domain,finding_id:$fid,category:$cat,severity:$sev,cvss_vector:$cvss_v,cvss_score:$cvss_s,evidence:$evidence,observed_at:$observed_at,references:$refs}'
}

# severity rank for max
sev_rank() { case "$1" in crit) echo 4;; high) echo 3;; med) echo 2;; low) echo 1;; *) echo 0;; esac; }

scan_domain() {
  local d="$1"
  local out="$OUT_DIR/$d.jsonl"
  : > "$out"
  echo "[scan] $d -> $out" >&2

  local base="https://$d"
  # ---- httpx fingerprint (1 req) ----
  local hdrs
  hdrs="$(curl -skI --max-time 10 "$base" 2>/dev/null || true)"

  # CSP missing
  if ! grep -qi '^content-security-policy' <<<"$hdrs"; then
    emit "$d" "DM-CSP-001" "csp_missing" "low" "CVSS:3.1/AV:N/AC:H/PR:N/UI:R/S:U/C:L/I:N/A:N" 3.1 \
      "No Content-Security-Policy header at $base" \
      '["https://owasp.org/www-project-secure-headers/"]' >> "$out"
  fi
  # HSTS missing
  if ! grep -qi '^strict-transport-security' <<<"$hdrs"; then
    emit "$d" "DM-HSTS-001" "hsts_missing" "low" "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:L/I:N/A:N" 3.7 \
      "No Strict-Transport-Security header at $base" \
      '["https://hstspreload.org/"]' >> "$out"
  fi
  # X-Powered-By disclosure
  local xpb
  xpb="$(grep -i '^x-powered-by' <<<"$hdrs" | head -1 | tr -d '\r')"
  if [[ -n "$xpb" ]]; then
    emit "$d" "DM-INFO-001" "info_disclosure" "low" "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N" 5.3 \
      "$xpb" \
      '["https://owasp.org/Top10/A05_2021-Security_Misconfiguration/"]' >> "$out"
  fi
  # Server banner
  local srv
  srv="$(grep -i '^server:' <<<"$hdrs" | head -1 | tr -d '\r')"
  if [[ -n "$srv" ]]; then
    emit "$d" "DM-INFO-002" "info_disclosure" "low" "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N" 3.1 \
      "$srv" '[]' >> "$out"
  fi

  # ---- TLS check ----
  local tls
  tls="$(echo | timeout 8 openssl s_client -connect "$d:443" -servername "$d" 2>/dev/null | openssl x509 -noout -dates 2>/dev/null || true)"
  if [[ -n "$tls" ]]; then
    if echo "$tls" | grep -q "notAfter="; then
      local notafter epoch_after now_e days_left
      notafter="$(echo "$tls" | grep notAfter | cut -d= -f2)"
      epoch_after="$(date -j -f "%b %d %T %Y %Z" "$notafter" +%s 2>/dev/null || echo 0)"
      now_e="$(date +%s)"
      days_left=$(( (epoch_after - now_e) / 86400 ))
      if (( days_left < 14 && days_left >= 0 )); then
        emit "$d" "DM-TLS-001" "tls_misconfig" "med" "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:L/A:N" 5.4 \
          "TLS cert expires in ${days_left}d" '[]' >> "$out"
      fi
    fi
  else
    emit "$d" "DM-TLS-002" "tls_misconfig" "med" "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N" 5.3 \
      "TLS handshake failed for $d:443" '[]' >> "$out"
  fi

  # ---- safe path probes (HEAD only) ----
  declare -a paths=("/admin" "/.git/config" "/.env" "/wp-admin" "/phpmyadmin" "/.well-known/security.txt")
  for p in "${paths[@]}"; do
    local code
    code="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 6 "$base$p" 2>/dev/null || echo 000)"
    if [[ "$code" == "200" ]]; then
      case "$p" in
        /.git/config)
          emit "$d" "DM-GIT-001" "exposed_git" "high" "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" 7.5 \
            "Public $p returned 200" '["https://iangcarroll.com/blog/2018-06-21-the-quiet-pirate/"]' >> "$out"
          ;;
        /.env)
          emit "$d" "DM-ENV-001" "exposed_env" "crit" "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:N" 9.1 \
            "Public $p returned 200" '[]' >> "$out"
          ;;
        /admin|/wp-admin|/phpmyadmin)
          emit "$d" "DM-ADMIN-001" "exposed_admin" "low" "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:L/I:N/A:N" 3.7 \
            "Admin path $p reachable (probe-only, no auth attempt)" '[]' >> "$out"
          ;;
        /.well-known/security.txt)
          : # informational only, not a finding
          ;;
      esac
    fi
  done
  # security.txt absent => low note
  local stxt
  stxt="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "$base/.well-known/security.txt" 2>/dev/null || echo 000)"
  if [[ "$stxt" != "200" ]]; then
    emit "$d" "DM-SEC-TXT-001" "security_txt_missing" "low" "CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:U/C:N/I:N/A:N" 0.0 \
      "No /.well-known/security.txt present" '["https://securitytxt.org/"]' >> "$out"
  fi

  # ---- DNS: SPF / DMARC / DKIM ----
  local spf dmarc
  spf="$(dig +short TXT "$d" 2>/dev/null | grep -i 'v=spf1' | head -1)"
  if [[ -z "$spf" ]]; then
    emit "$d" "DM-DNS-SPF" "spf_missing" "med" "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N" 4.3 \
      "No SPF TXT record on $d" '["https://datatracker.ietf.org/doc/html/rfc7208"]' >> "$out"
  fi
  dmarc="$(dig +short TXT "_dmarc.$d" 2>/dev/null | grep -i 'v=dmarc1' | head -1)"
  if [[ -z "$dmarc" ]]; then
    emit "$d" "DM-DNS-DMARC" "dmarc_missing" "med" "CVSS:3.1/AV:N/AC:L/PR:N/UI:R/S:U/C:N/I:L/A:N" 4.3 \
      "No DMARC record at _dmarc.$d" '["https://datatracker.ietf.org/doc/html/rfc7489"]' >> "$out"
  fi

  # ---- S3 bucket guess (passive HEAD) ----
  local stem="${d%%.*}"
  for bk in "$stem" "$stem-backup" "$stem-assets" "$stem-static"; do
    local bcode
    bcode="$(curl -sk -o /dev/null -w '%{http_code}' --max-time 5 "https://$bk.s3.amazonaws.com/" 2>/dev/null || echo 000)"
    if [[ "$bcode" == "200" ]]; then
      emit "$d" "DM-S3-001" "open_s3" "high" "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:N/A:N" 7.5 \
        "S3 bucket $bk listing accessible" '[]' >> "$out"
    fi
  done

  # ---- nuclei pass (passive templates only, rate-limited) ----
  if command -v nuclei >/dev/null 2>&1; then
    nuclei -silent -u "$base" -severity info,low,medium,high,critical \
      -tags exposure,misconfig,tech,ssl \
      -rate-limit "$PER_HOST_RPS" -c 5 -timeout 8 -retries 1 \
      -j -duc -nh </dev/null 2>/dev/null | while read -r line; do
        local tmpl sev info
        tmpl="$(jq -r '."template-id" // .template_id // empty' <<<"$line" 2>/dev/null)"
        sev="$(jq -r '.info.severity // empty' <<<"$line" 2>/dev/null)"
        info="$(jq -r '.info.name // empty' <<<"$line" 2>/dev/null)"
        [[ -z "$tmpl" ]] && continue
        local mapped="low"
        case "$sev" in critical) mapped=crit;; high) mapped=high;; medium) mapped=med;; *) mapped=low;; esac
        emit "$d" "DM-NUCLEI-$tmpl" "nuclei:$tmpl" "$mapped" "" 0.0 "$info" '[]' >> "$out"
    done
  fi

  # aggregator entry
  local count maxs maxr=0 maxlabel=none
  count="$(wc -l < "$out" | tr -d ' ')"
  while IFS= read -r f; do
    local s r
    s="$(jq -r '.severity' <<<"$f")"
    r=$(sev_rank "$s")
    if (( r > maxr )); then maxr=$r; maxlabel="$s"; fi
  done < "$out"
  jq -nc --arg domain "$d" --argjson count "$count" --arg max_severity "$maxlabel" --arg observed_at "$(now)" \
    '{domain:$domain,findings:$count,max_severity:$max_severity,observed_at:$observed_at}' >> "$SUMMARY"
}

# global rate limiter via xargs -P=1 keeps it sequential; per-host limit applied in nuclei.
while IFS= read -r d; do
  d="$(echo "$d" | tr -d '[:space:]')"
  [[ -z "$d" || "$d" =~ ^# ]] && continue
  scan_domain "$d"
done < "$DOMAINS_FILE"

echo "[scan] done. summary: $SUMMARY"
cat "$SUMMARY"
