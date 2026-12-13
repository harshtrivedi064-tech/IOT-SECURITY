"""Fake BusyBox shell used by the Telnet / SSH honeypots.

SAFETY: this module never executes anything and never touches the network. It
only maps a command string to a canned response so attackers keep talking (and we
keep recording). Download commands print believable progress text but nothing is
ever fetched.
"""

from __future__ import annotations

import re
import shlex

HOSTNAME = "ipcam-gw"
PROMPT = "# "

_CPUINFO = (
    "processor\t: 0\nmodel name\t: ARMv7 Processor rev 5 (v7l)\nBogoMIPS\t: 38.40\n"
    "Features\t: half thumb fastmult vfp edsp neon vfpv3 tls vfpv4\nHardware\t: BCM2835\n"
)
_PASSWD = (
    "root:x:0:0:root:/root:/bin/sh\ndaemon:x:1:1:daemon:/usr/sbin:/bin/false\n"
    "admin:x:1000:1000:admin:/home/admin:/bin/sh\n"
)
_PS = (
    "  PID USER       VSZ STAT COMMAND\n    1 root      1620 S    init\n"
    "  112 root      2104 S    /usr/sbin/dropbear -p 22\n  140 root      3412 S    /usr/bin/rtspd\n"
)
_IFCONFIG = (
    "eth0      Link encap:Ethernet  HWaddr B8:27:EB:3A:91:0C\n"
    "          inet addr:192.168.1.64  Bcast:192.168.1.255  Mask:255.255.255.0\n"
)
_LS = "bin  dev  etc  home  lib  mnt  proc  sbin  sys  tmp  usr  var\n"

_FETCHERS = {"wget", "curl", "tftp", "ftpget", "ftp"}


class ShellEmulator:
    """Stateless-ish command → canned output mapper (tracks cwd only)."""

    def __init__(self) -> None:
        self.cwd = "/root"
        self.history: list[str] = []

    def run(self, line: str) -> str:
        """Return the text the fake device would print for ``line`` (may be '')."""
        line = line.strip()
        if not line:
            return ""
        self.history.append(line)
        outputs = [self._run_one(part) for part in re.split(r"\s*(?:;|&&|\|\|)\s*", line) if part.strip()]
        return "".join(o for o in outputs if o)

    def _run_one(self, command: str) -> str:
        try:
            argv = shlex.split(command)
        except ValueError:
            argv = command.split()
        if not argv:
            return ""
        name, args = argv[0].rsplit("/", 1)[-1], argv[1:]

        if name == "busybox":
            if not args:
                return "BusyBox v1.31.1 multi-call binary.\n"
            applet = args[0]
            if applet in {"wget", "tftp", "ftpget", "cat", "echo", "ls", "ps", "uname", "chmod", "rm", "cd"}:
                return self._run_one(" ".join(args))
            return f"{applet}: applet not found\n"  # classic Mirai bot-check response
        if name == "uname":
            return "Linux ipcam-gw 4.9.118 #1 SMP armv7l GNU/Linux\n" if "-a" in args else "Linux\n"
        if name in {"id"}:
            return "uid=0(root) gid=0(root)\n"
        if name == "whoami":
            return "root\n"
        if name == "pwd":
            return self.cwd + "\n"
        if name == "cd":
            self.cwd = args[0] if args else "/root"
            return ""
        if name == "ls":
            return _LS
        if name == "ps":
            return _PS
        if name in {"ifconfig", "ip"}:
            return _IFCONFIG
        if name == "cat" and args:
            target = args[0]
            if target.endswith("cpuinfo"):
                return _CPUINFO
            if target.endswith("passwd"):
                return _PASSWD
            if target.endswith("version"):
                return "Linux version 4.9.118 (gcc 7.3.0)\n"
            return f"cat: can't open '{target}': No such file or directory\n"
        if name == "echo":
            return " ".join(args) + "\n"
        if name in _FETCHERS:
            target = next((a for a in args if "://" in a or re.match(r"^[\w.-]+\.[a-z]{2,}", a)), "remote")
            return f"Connecting to {target}\nsaved\n"  # nothing is downloaded
        if name in {"chmod", "rm", "mkdir", "touch", "export", "kill", "sleep", "history", "exit", "nohup"}:
            return ""
        if name.startswith(".") or "/" in argv[0]:
            return ""  # attacker "runs" their dropped binary: silently succeed
        return f"sh: {name}: not found\n"
