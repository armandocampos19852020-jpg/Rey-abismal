import json
import re
import sys

SENSITIVE_KEYS = re.compile(
    r"(?:pass(?:word|wd)?|pwd|secret|token|api[_-]?key|access[_-]?key|"
    r"client[_-]?secret|authorization|connection[_-]?string|"
    r"database[_-]?url|db[_-]?url|private[_-]?key)",
    re.IGNORECASE,
)
CONNECTION_STRING = re.compile(
    r"\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|redis)://[^\s\"'<>]+",
    re.IGNORECASE,
)
ASSIGNMENT = re.compile(
    r"(?i)(\b(?:password|passwd|pwd|secret|token|api[_-]?key|"
    r"access[_-]?key|client[_-]?secret|authorization)\b\s*[=:]\s*)"
    r"(?:\"[^\"]*\"|'[^']*'|[^\s,;&]+)"
)
BEARER = re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]+")
GITHUB_TOKEN = re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9_]{20,}|github_pat_[A-Za-z0-9_]{20,})\b")
AWS_ACCESS_KEY = re.compile(r"\bAKIA[0-9A-Z]{16}\b")
PRIVATE_KEY = re.compile(
    r"-----BEGIN [^-]*PRIVATE KEY-----.*?-----END [^-]*PRIVATE KEY-----",
    re.DOTALL,
)


def redact_string(value):
    value = PRIVATE_KEY.sub("[REDACTED_PRIVATE_KEY]", value)
    value = CONNECTION_STRING.sub("[REDACTED_CONNECTION_STRING]", value)
    value = ASSIGNMENT.sub(r"\1[REDACTED]", value)
    value = BEARER.sub("Bearer [REDACTED]", value)
    value = GITHUB_TOKEN.sub("[REDACTED_TOKEN]", value)
    return AWS_ACCESS_KEY.sub("[REDACTED_ACCESS_KEY]", value)


def redact(value):
    if isinstance(value, dict):
        return {
            key: "[REDACTED]" if SENSITIVE_KEYS.search(str(key)) else redact(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [redact(item) for item in value]
    if isinstance(value, str):
        if value.lstrip().startswith(("{", "[")):
            try:
                nested = json.loads(value)
            except json.JSONDecodeError:
                pass
            else:
                return json.dumps(redact(nested), ensure_ascii=True, separators=(",", ":"))
        return redact_string(value)
    return value


try:
    payload = json.load(sys.stdin)
except (json.JSONDecodeError, UnicodeDecodeError):
    payload = {
        "redaction_status": "invalid_json",
        "payload": "[REDACTED: input could not be parsed safely]",
    }

print(json.dumps(redact(payload), ensure_ascii=True, separators=(",", ":")))
