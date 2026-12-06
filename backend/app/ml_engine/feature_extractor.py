
# feature_extractor.py

import re


def extract_features(event):
    """
    Convert a honeypot event into numerical ML features.
    Works with dictionaries and Pydantic objects.
    """

    def get_value(key, default=None):
        if isinstance(event, dict):
            return event.get(key, default)
        return getattr(event, key, default)

    failed_logins = int(get_value("failed_logins", 0) or 0)
    unique_ports = int(get_value("unique_ports", 0) or 0)

    protocol = str(get_value("protocol", "") or "").lower()
    event_type = str(get_value("event_type", "") or "").lower()
    shell_command = str(get_value("shell_command", "") or "").lower()
    payload_url = str(get_value("payload_url", "") or "")

    download_pattern = r"\b(wget|curl|tftp|ftpget)\b"
    injection_pattern = r"(;|&&|\|\||/bin/sh|/bin/bash|nc\s|chmod|busybox)"

    has_payload_url = int(bool(payload_url.strip()))
    has_download_command = int(bool(
        re.search(download_pattern, shell_command)
    ))
    has_shell_injection = int(bool(
        re.search(injection_pattern, shell_command)
    ))

    is_telnet = int(protocol == "telnet")
    is_ssh = int(protocol == "ssh")
    is_authentication = int(event_type == "authentication")
    is_command_event = int(
        "command" in event_type or bool(shell_command.strip())
    )

    return [[
        failed_logins,
        unique_ports,
        has_payload_url,
        has_download_command,
        has_shell_injection,
        is_telnet,
        is_ssh,
        is_authentication,
        is_command_event
    ]]
