"""Convert a honeypot event (dict or Pydantic model) into the ML feature vector."""

from __future__ import annotations

import re

_DOWNLOAD_RE = re.compile(r"\b(wget|curl|tftp|ftpget|ftp)\b")
_INJECTION_RE = re.compile(r"(;|&&|\|\||`|\$\(|/bin/sh|/bin/bash|\bnc\s|\bncat\b|\bchmod\b|\bbusybox\b)")
_RECON_RE = re.compile(
    r"(\buname\b|/proc/(cpuinfo|version|meminfo)|\bwhoami\b|\bid\b|\bifconfig\b|"
    r"/etc/passwd|\blscpu\b|\bfree\b|\bps\b|\barch\b|\bcat\s+/etc)"
)

# Credentials seen in Mirai-family dictionaries (public knowledge) — used only to
# flag "default credential" attempts against the honeypot.
DEFAULT_USERS = {"root", "admin", "user", "guest", "support", "ubnt", "pi", "default", "service", "supervisor", "tech"}
DEFAULT_PASSWORDS = {
    "", "xc3511", "vizxv", "admin", "1234", "12345", "123456", "default", "888888", "juantech",
    "anko", "54321", "pass", "password", "ikwb", "klv123", "meinsm", "root", "support", "ubnt",
    "raspberry", "7ujMko0admin", "zlxx.", "Zte521", "hi3518", "jvbzd", "tlJwpbo6",
}

MAX_COMMAND_LENGTH = 500


def extract_features(event) -> list[list[float]]:
    def get(key, default=None):
        if isinstance(event, dict):
            return event.get(key, default)
        return getattr(event, key, default)

    failed_logins = int(get("failed_logins", 0) or 0)
    unique_ports = int(get("unique_ports", 0) or 0)
    protocol = str(get("protocol", "") or "").lower()
    event_type = str(get("event_type", "") or "").lower()
    command = str(get("shell_command", "") or "").lower()
    payload_url = str(get("payload_url", "") or "").strip()
    username = str(get("username", "") or "").strip().lower()
    password = str(get("password", "") or "").strip()

    is_command = int("command" in event_type or bool(command.strip()))
    default_cred = int(
        bool(username) and username in DEFAULT_USERS and (password in DEFAULT_PASSWORDS or not password)
    )

    return [[
        failed_logins,
        unique_ports,
        int(bool(payload_url)),
        int(bool(_DOWNLOAD_RE.search(command))),
        int(bool(_INJECTION_RE.search(command))),
        int(protocol == "telnet"),
        int(protocol == "ssh"),
        int(event_type in {"authentication", "auth", "login"}),
        is_command,
        int(protocol in {"http", "https"}),
        int(protocol == "mqtt"),
        int(bool(_RECON_RE.search(command))),
        default_cred,
        min(len(command), MAX_COMMAND_LENGTH),
    ]]
