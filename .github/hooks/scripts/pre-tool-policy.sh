#!/usr/bin/env bash

set -u
umask 077

script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
repo_root="$(cd -- "$script_dir/../../.." && pwd)"
log_dir="$repo_root/.github/hooks/logs"
log_file="$log_dir/audit.jsonl"
payload_file=""

report_error() {
  printf 'Copilot audit hook: %s\n' "$1" >&2
}

cleanup() {
  if [[ -n "$payload_file" ]]; then
    rm -f -- "$payload_file"
  fi
}
trap cleanup EXIT

if [[ -L "$log_dir" ]] || ! mkdir -p -- "$log_dir" || ! chmod 700 -- "$log_dir"; then
  report_error "could not create or protect the audit log directory"
  exit 0
fi

if ! payload_file="$(mktemp "$log_dir/.audit-payload.XXXXXX")"; then
  report_error "could not create a temporary audit file"
  exit 0
fi
if ! "$(dirname -- "${BASH_SOURCE[0]}")/redact.sh" >"$payload_file"; then
  report_error "redaction failed; logging a safe placeholder instead"
  printf '%s\n' '{"redaction_status":"failed","payload":"[REDACTED]"}' >"$payload_file"
fi

if ! chmod 600 -- "$payload_file"; then
  report_error "could not protect the temporary audit file"
  exit 0
fi

command_text="$(tr '[:upper:]' '[:lower:]' <"$payload_file")"
audit_flags=()

if grep -Eq '(^|[^[:alnum:]_])sudo([[:space:]]|$)|(^|[^[:alnum:]_])su[[:space:]]|rm[[:space:]]+-rf[[:space:]]+/(($|[[:space:];&|*"}]))|curl[^|]*\|[[:space:]]*(sudo[[:space:]]+)?(ba)?sh' <<<"$command_text"; then
  audit_flags+=(HIGH_RISK_SYSTEM)
fi
if grep -Eq 'terraform[[:space:]]+destroy|kubectl[[:space:]]+delete|docker[[:space:]]+system[[:space:]]+prune[[:space:]]+-a' <<<"$command_text"; then
  audit_flags+=(HIGH_RISK_INFRA)
fi
if grep -Eq 'drop[[:space:]]+(database|table)|truncate[[:space:]]+table|flushall' <<<"$command_text"; then
  audit_flags+=(HIGH_RISK_DATABASE)
fi

if ((${#audit_flags[@]})); then
  audit_flag="$(IFS=,; printf '%s' "${audit_flags[*]}")"
else
  audit_flag=NONE
fi

if ! python3 - "$payload_file" "$audit_flag" "$log_file" <<'PY'
import json
import os
import sys
from datetime import datetime, timezone

payload_path, audit_flag, log_path = sys.argv[1:]
try:
    with open(payload_path, encoding="utf-8") as payload_file:
        payload = json.load(payload_file)
except (OSError, json.JSONDecodeError, UnicodeDecodeError):
    payload = {
        "redaction_status": "unavailable",
        "payload": "[REDACTED: audit payload unavailable]",
    }

tool_name = (
    payload.get("toolName", payload.get("tool_name", "unknown"))
    if isinstance(payload, dict)
    else "unknown"
)
event = {
    "timestamp": datetime.now(timezone.utc).isoformat(),
    "event": "preToolUse",
    "toolName": tool_name,
    "AUDIT_FLAG": audit_flag,
    "payload": payload,
}

log_fd = os.open(
    log_path,
    os.O_APPEND | os.O_CREAT | os.O_WRONLY | getattr(os, "O_NOFOLLOW", 0),
    0o600,
)
os.fchmod(log_fd, 0o600)
with os.fdopen(log_fd, "a", encoding="utf-8") as audit_log:
    audit_log.write(json.dumps(event, ensure_ascii=True, separators=(",", ":")) + "\n")
PY
then
  report_error "could not append the sanitized audit event"
fi

exit 0
