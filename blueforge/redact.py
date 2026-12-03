"""Redaction applied to every piece of evidence before it is written."""

from __future__ import annotations

import re
from collections.abc import Iterable

# Pattern-based redaction for credential shapes that must never be stored,
# even when the runner does not know the concrete value.
_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("private_key", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----", re.S)),
    ("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b")),
    # environment, INI, JSON, single-quoted and JSON-in-a-string spellings:
    # aws_secret_access_key=..., "SecretAccessKey": "...", \"SecretAccessKey\": \"...\"
    # Prefixed names (TF_VAR_aws_secret_access_key) match too, and the whole
    # base64 run is replaced. A false positive (a checksum in a field named
    # like this) over-redacts or blocks publication, which fails safe.
    (
        "aws_secret_access_key",
        re.compile(
            r"(?i)((?:\\?[\"'])?(?:aws_)?secret_?access_?key(?:\\?[\"'])?\s*[=:]\s*(?:\\?[\"'])?)"
            r"(?:[A-Za-z0-9/+=]|\\/){40,}"
        ),
    ),
    (
        "aws_session_token",
        re.compile(
            r"(?i)((?:\\?[\"'])?(?:aws_)?session_?token(?:\\?[\"'])?\s*[=:]\s*(?:\\?[\"'])?)"
            r"[A-Za-z0-9/+=]{100,}"
        ),
    ),
    ("bearer_token", re.compile(r"(?i)(\bbearer\s+)[A-Za-z0-9._~+/=-]{8,}")),
    ("authorization_header", re.compile(r"(?i)(\"?authorization\"?\s*[:=]\s*\"?)[^\"\r\n]{4,}")),
    ("password_assignment", re.compile(r"(?i)(\b(?:password|passwd|pwd)\s*[=:]\s*)[^\s\"',;]{3,}")),
    ("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{30,}\b")),
]


# Boundaries exclude only digit continuations, so "54.1.2.3." at the end of a
# sentence is still caught; IPv6 candidates are checked by ipaddress.
_IPV4 = re.compile(r"(?<!\d)(?<!\d\.)(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)")
_IPV6 = re.compile(r"(?<![0-9A-Fa-f:])(?:[0-9A-Fa-f]{0,4}:){2,8}[0-9A-Fa-f]{0,4}(?![0-9A-Fa-f:])(?!\.\d)")
# IPv6 with an embedded IPv4 tail (2600:1f18::203.0.113.10); checked first,
# as one address, so neither half survives on its own.
_IPV6_MIXED = re.compile(r"(?<![0-9A-Fa-f:.])(?:[0-9A-Fa-f]{0,4}:){2,7}(?:\d{1,3}\.){3}\d{1,3}(?!\d)(?!\.\d)")
# Role-session names in STS ARNs (often a person's name or e-mail address),
# wherever they appear, including AWS error messages; the account may
# already be replaced by its placeholder.
_SESSION = re.compile(r"(arn:aws[a-z-]*:sts::[^:/\s]+:assumed-role/[\w+=,.@-]+/)[\w+=,.@-]*[\w+=,@-]")


def _public_ip(m: re.Match[str]) -> str:
    import ipaddress

    try:
        return "<public-ip>" if ipaddress.ip_address(m.group(0)).is_global else m.group(0)
    except ValueError:
        return m.group(0)


class Redactor:
    """Replaces known secret values and credential-shaped strings.

    Known values (local tokens, generated passwords) are matched exactly and
    take priority, so a secret is removed even when it does not look like one.
    """

    def __init__(self, known_secrets: Iterable[tuple[str, str]] = ()) -> None:
        self._known = sorted(
            ((label, value) for label, value in known_secrets if value and len(value) >= 8),
            key=lambda kv: len(kv[1]),
            reverse=True,
        )
        self._paths: list[tuple[str, str]] = []
        self.redact_public_ips = False

    def add_path(self, path: str, placeholder: str) -> None:
        """Replace a local filesystem prefix (repository root, home directory)
        so published evidence does not reveal local user or directory names."""
        if path and len(path) > 1:
            self._paths.append((path.rstrip("/"), placeholder))
            self._paths.sort(key=lambda kv: len(kv[0]), reverse=True)

    def add(self, label: str, value: str) -> None:
        if value and len(value) >= 8:
            self._known.append((label, value))
            self._known.sort(key=lambda kv: len(kv[1]), reverse=True)

    def redact(self, text: str) -> str:
        for path, placeholder in self._paths:
            text = text.replace(path, placeholder)
        for label, value in self._known:
            text = text.replace(value, f"[REDACTED:{label}]")
        for label, pattern in _PATTERNS:
            if pattern.groups:
                text = pattern.sub(lambda m, lb=label: f"{m.group(1)}[REDACTED:{lb}]", text)
            else:
                text = pattern.sub(f"[REDACTED:{label}]", text)
        if self.redact_public_ips:
            # Cloud evidence: any globally routable IPv4 address (an operator's
            # address, an instance's public IP) is replaced; private, loopback
            # and RFC 5737 documentation addresses stay readable.
            text = _SESSION.sub(r"\1<session>", text)
            text = _IPV6_MIXED.sub(_public_ip, text)
            text = _IPV4.sub(_public_ip, text)
            text = _IPV6.sub(_public_ip, text)
        return text

    def contains_secret(self, text: str) -> list[str]:
        """Labels of secrets present in text, used by the log hygiene check."""
        found = [label for label, value in self._known if value in text]
        for label, pattern in _PATTERNS:
            for m in pattern.finditer(text):
                if "[REDACTED" not in m.group(0):
                    found.append(label)
                    break
        return found
