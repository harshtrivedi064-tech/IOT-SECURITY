"""Embedded multi-protocol IoT honeypot (Telnet, SSH, HTTP router UI, MQTT).

Everything here is *defensive deception*: sensors present fake IoT services, record
what attackers try, and feed the events to the SOC pipeline. Nothing an attacker
sends is ever executed, and nothing they ask us to download is ever fetched.
"""

from __future__ import annotations

import asyncio
import ipaddress
import re
import time
import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any
from urllib.parse import unquote, unquote_plus

from app.collector.log_collector import process_event
from app.collector.shell_emulator import HOSTNAME, PROMPT, ShellEmulator
from app.config import settings
from app.database.db import is_ip_blocked
from app.ml_engine.feature_extractor import DEFAULT_PASSWORDS, DEFAULT_USERS
from app.utils.security import utc_now_iso

try:  # optional: real SSH credential capture
    import asyncssh
except ImportError:  # pragma: no cover - exercised when dependency absent
    asyncssh = None  # type: ignore[assignment]

_CMD_PARAM_RE = re.compile(r"(?:cmd|exec|command|url|ping|host)=([^&\s]+)", re.IGNORECASE)
_FORM_USER_RE = re.compile(r"(?:user(?:name)?|login|usr)=([^&\s]+)", re.IGNORECASE)
_FORM_PASS_RE = re.compile(r"(?:pass(?:word)?|pwd)=([^&\s]+)", re.IGNORECASE)
_SHELLY = ("wget ", "curl ", "/bin/sh", ";", "&&", "|", "`", "$(", "busybox", "tftp")

# Pattern → public CVE hints (matched on the request text, recorded for analysts).
_EXPLOIT_HINTS: tuple[tuple[re.Pattern[str], str], ...] = (
    (re.compile(r"gponform/diag_form", re.I), "CVE-2018-10562"),
    (re.compile(r"\(\)\s*\{\s*:;\s*\}\s*;", re.I), "CVE-2014-6271"),
    (re.compile(r"/cgi-bin/(?:\.%2e|\.\.)/", re.I), "CVE-2021-41773"),
)

_LOGIN_PAGE = (
    "<html><head><title>AC1200 Router</title></head><body>"
    "<h3>AC1200 Wireless Router</h3><form method='POST' action='/login.cgi'>"
    "User: <input name='username'> Pass: <input name='password' type='password'>"
    "<input type='submit' value='Login'></form></body></html>"
)

SESSION_IDLE_TIMEOUT = 8.0
MAX_COMMANDS = 30
BEHAVIOUR_WINDOW_SECONDS = 300


def _strip_telnet_iac(data: bytes) -> bytes:
    """Remove Telnet IAC negotiation bytes (0xFF cmd opt) sent by scanners/bots."""
    out, i = bytearray(), 0
    while i < len(data):
        if data[i] == 0xFF and i + 2 < len(data) + 0:
            i += 3 if data[i + 1] in (251, 252, 253, 254) else 2
            continue
        out.append(data[i])
        i += 1
    return bytes(out)


def _accept_login(username: str, password: str, attempt_index: int) -> bool:
    """Cowrie-style policy: let default IoT creds in, or give in on the 3rd try."""
    if not username:
        return False
    if username.lower() in DEFAULT_USERS and password in DEFAULT_PASSWORDS and password:
        return True
    return attempt_index >= 2


def _is_exempt(ip: str) -> bool:
    try:
        return ipaddress.ip_address(ip).is_loopback
    except ValueError:
        return False


class BehaviourTracker:
    """Sliding-window aggregation so one-shot connections still reveal scans / brute force."""

    def __init__(self, window: int = BEHAVIOUR_WINDOW_SECONDS) -> None:
        self.window = window
        self._hits: dict[str, deque[tuple[float, int, int]]] = defaultdict(deque)

    def record(self, ip: str, port: int, failed: int, now: float | None = None) -> tuple[int, int]:
        now = time.monotonic() if now is None else now
        hits = self._hits[ip]
        hits.append((now, port, failed))
        while hits and now - hits[0][0] > self.window:
            hits.popleft()
        return sum(h[2] for h in hits), len({h[1] for h in hits})


@dataclass
class SensorState:
    name: str
    protocol: str
    port: int
    running: bool = False
    connections_count: int = 0
    blocked_count: int = 0
    last_event_at: str = ""
    error: str = ""
    mode: str = "native"
    server: Any = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name, "protocol": self.protocol, "port": self.port,
            "running": self.running, "connections_count": self.connections_count,
            "blocked_count": self.blocked_count, "last_event_at": self.last_event_at,
            "error": self.error, "mode": self.mode,
        }


class _SSHSession:
    def __init__(self, ip: str) -> None:
        self.ip = ip
        self.id = uuid.uuid4().hex[:12]
        self.attempts: list[tuple[str, str]] = []
        self.commands: list[str] = []
        self.authenticated = False
        self.recorded = False


class HoneypotManager:
    """Owns the listening sockets and routes every capture into the SOC pipeline."""

    def __init__(self) -> None:
        self.host = settings.honeypot_host
        self.sensors: dict[str, SensorState] = {
            "telnet": SensorState("IoT Telnet Sensor", "telnet", settings.honeypot_telnet_port),
            "ssh": SensorState("IoT Dropbear SSH Sensor", "ssh", settings.honeypot_ssh_port),
            "http": SensorState("IoT Router HTTP Sensor", "http", settings.honeypot_http_port),
            "mqtt": SensorState("IoT MQTT Broker Sensor", "mqtt", settings.honeypot_mqtt_port),
        }
        self._lock = asyncio.Lock()
        self._active = 0
        self.tracker = BehaviourTracker()
        self._ssh_sessions: dict[int, _SSHSession] = {}
        self._pending: set[asyncio.Task] = set()

    # ------------------------------------------------------------ admission control
    def _peer_ip(self, writer: asyncio.StreamWriter) -> str:
        peer = writer.get_extra_info("peername")
        return str(peer[0]) if isinstance(peer, tuple) and peer else "127.0.0.1"

    def _drop_reason(self, ip: str) -> str:
        if self._active >= settings.honeypot_max_connections:
            return "connection-limit"
        if settings.honeypot_enforce_blocklist and not _is_exempt(ip) and is_ip_blocked(ip):
            return "blocklisted"
        return ""

    async def _guarded(self, key: str, reader, writer, handler) -> None:
        ip = self._peer_ip(writer)
        reason = self._drop_reason(ip)
        if reason:
            if reason == "blocklisted":
                self.sensors[key].blocked_count += 1
            writer.close()
            return
        self._active += 1
        try:
            await handler(reader, writer, ip)
        except Exception:  # a hostile peer must never crash a sensor
            pass
        finally:
            self._active -= 1
            try:
                writer.close()
            except Exception:
                pass

    async def _record_capture(self, sensor_key: str, payload: dict[str, Any]) -> dict[str, Any]:
        sensor = self.sensors[sensor_key]
        sensor.connections_count += 1
        sensor.last_event_at = utc_now_iso()
        failed_window, ports_window = self.tracker.record(
            payload.get("source_ip", ""), sensor.port, int(payload.get("failed_logins", 0) or 0)
        )
        payload["failed_logins"] = max(int(payload.get("failed_logins", 0) or 0), failed_window)
        payload["unique_ports"] = max(int(payload.get("unique_ports", 1) or 1), ports_window)
        return await process_event(
            {**payload, "sensor_name": sensor.name, "destination_port": sensor.port},
            write_log=True, broadcast=True,
        )

    # ------------------------------------------------------------------- Telnet
    async def _readline(self, reader: asyncio.StreamReader, timeout: float) -> str | None:
        try:
            raw = await asyncio.wait_for(reader.readline(), timeout=timeout)
        except (asyncio.TimeoutError, ConnectionError):
            return None
        if not raw:
            return None
        return _strip_telnet_iac(raw).decode("utf-8", errors="ignore").replace("\x00", "").strip()

    async def _handle_telnet(self, reader, writer, ip: str) -> None:
        session_id = uuid.uuid4().hex[:12]
        attempts: list[tuple[str, str]] = []
        commands: list[str] = []
        authenticated = False
        try:
            writer.write(f"\r\n{HOSTNAME} BusyBox v1.31.1 (IoT-Camera-GW)\r\n".encode())
            for attempt in range(3):
                writer.write(f"{HOSTNAME} login: ".encode())
                await writer.drain()
                user = await self._readline(reader, 6.0)
                if user is None:
                    break
                writer.write(b"Password: ")
                await writer.drain()
                pw = await self._readline(reader, 6.0)
                if pw is None:
                    attempts.append((user, ""))
                    break
                attempts.append((user, pw))
                if _accept_login(user, pw, attempt):
                    authenticated = True
                    break
                writer.write(b"\r\nLogin incorrect\r\n")

            if authenticated:
                shell = ShellEmulator()
                writer.write(f"\r\n\r\nBusyBox v1.31.1 built-in shell (ash)\r\n{PROMPT}".encode())
                await writer.drain()
                while len(commands) < MAX_COMMANDS:
                    line = await self._readline(reader, SESSION_IDLE_TIMEOUT)
                    if line is None or line.lower() in {"exit", "quit", "logout"}:
                        break
                    if not line:
                        writer.write(PROMPT.encode())
                        await writer.drain()
                        continue
                    commands.append(line)
                    out = shell.run(line).replace("\n", "\r\n")
                    writer.write(f"{out}{PROMPT}".encode())
                    await writer.drain()
        except (asyncio.TimeoutError, ConnectionError):
            pass

        failed = len(attempts) - (1 if authenticated else 0)
        user, pw = attempts[-1] if attempts else ("", "")
        await self._record_capture("telnet", {
            "source_ip": ip, "protocol": "telnet", "session_id": session_id,
            "event_type": "command_execution" if commands else ("authentication" if attempts else "connection"),
            "failed_logins": max(failed, 0), "unique_ports": 1,
            "username": user, "password": pw,
            "shell_command": "\n".join(commands),
            "raw_payload": "attempts=" + ",".join(f"{u}:{p}" for u, p in attempts) + f" authenticated={authenticated}",
        })

    # ---------------------------------------------------------------------- SSH
    async def _handle_ssh_banner(self, reader, writer, ip: str) -> None:
        """Fallback when asyncssh is not installed: banner + first-bytes capture only."""
        raw = ""
        try:
            writer.write(b"SSH-2.0-Dropbear_2019.78\r\n")
            await writer.drain()
            raw = (await asyncio.wait_for(reader.read(1024), timeout=2.0)).decode("utf-8", errors="ignore").strip()
        except (asyncio.TimeoutError, ConnectionError):
            pass
        cmd = raw if any(t in raw.lower() for t in ("wget", "curl", "busybox", "/bin/sh", "chmod")) else ""
        await self._record_capture("ssh", {
            "source_ip": ip, "protocol": "ssh",
            "event_type": "command_execution" if cmd else "authentication",
            "failed_logins": 4 if not cmd else 1, "shell_command": cmd, "raw_payload": raw[:1000],
        })

    def _ssh_factory(self):
        manager = self

        class Server(asyncssh.SSHServer):  # type: ignore[misc, name-defined]
            def connection_made(self, conn):
                peer = conn.get_extra_info("peername")
                ip = str(peer[0]) if peer else "127.0.0.1"
                self.session = _SSHSession(ip)
                manager._ssh_sessions[id(conn)] = self.session
                manager._active += 1

            def connection_lost(self, exc):
                manager._active = max(0, manager._active - 1)
                task = asyncio.get_running_loop().create_task(manager._finish_ssh(self.session))
                manager._pending.add(task)
                task.add_done_callback(manager._pending.discard)

            def begin_auth(self, username):
                return True

            def password_auth_supported(self):
                return True

            def validate_password(self, username, password):
                s = self.session
                s.attempts.append((username, password))
                s.authenticated = _accept_login(username, password, len(s.attempts) - 1)
                return s.authenticated

        return Server

    async def _ssh_process(self, process) -> None:
        conn = process.channel.get_connection()
        session = self._ssh_sessions.get(id(conn))
        shell = ShellEmulator()
        try:
            if process.command:
                if session:
                    session.commands.append(process.command)
                process.stdout.write(shell.run(process.command))
            else:
                process.stdout.write(f"\r\nBusyBox v1.31.1 built-in shell (ash)\r\n{PROMPT}")
                while session and len(session.commands) < MAX_COMMANDS:
                    line = await asyncio.wait_for(process.stdin.readline(), timeout=SESSION_IDLE_TIMEOUT)
                    if not line:
                        break
                    line = line.strip()
                    if line.lower() in {"exit", "quit", "logout"}:
                        break
                    if line:
                        session.commands.append(line)
                        process.stdout.write(shell.run(line).replace("\n", "\r\n"))
                    process.stdout.write(PROMPT)
        except (asyncio.TimeoutError, ConnectionError, asyncssh.Error):  # type: ignore[union-attr]
            pass
        finally:
            process.exit(0)

    async def _finish_ssh(self, session: _SSHSession) -> None:
        if session.recorded:
            return
        session.recorded = True
        failed = len(session.attempts) - (1 if session.authenticated else 0)
        user, pw = session.attempts[-1] if session.attempts else ("", "")
        await self._record_capture("ssh", {
            "source_ip": session.ip, "protocol": "ssh", "session_id": session.id,
            "event_type": "command_execution" if session.commands
            else ("authentication" if session.attempts else "connection"),
            "failed_logins": max(failed, 0), "username": user, "password": pw,
            "shell_command": "\n".join(session.commands),
            "raw_payload": "attempts=" + ",".join(f"{u}:{p}" for u, p in session.attempts)
            + f" authenticated={session.authenticated}",
        })

    def _ssh_host_key(self):
        path: Path = settings.storage_dir / "ssh_host_key"
        if not path.exists():
            path.parent.mkdir(parents=True, exist_ok=True)
            asyncssh.generate_private_key("ssh-ed25519").write_private_key(str(path))  # type: ignore[union-attr]
        return asyncssh.read_private_key(str(path))  # type: ignore[union-attr]

    async def _start_ssh(self, sensor: SensorState):
        if asyncssh is None:
            sensor.mode = "banner-only"
            return await asyncio.start_server(
                lambda r, w: self._guarded("ssh", r, w, self._handle_ssh_banner), self.host, sensor.port
            )
        sensor.mode = "asyncssh"
        return await asyncssh.create_server(  # type: ignore[union-attr]
            self._ssh_factory(), self.host, sensor.port,
            server_host_keys=[self._ssh_host_key()],
            process_factory=self._ssh_process, login_timeout=15,
            server_version="dropbear_2019.78", encoding="utf-8",
        )

    # --------------------------------------------------------------------- HTTP
    async def _handle_http(self, reader, writer, ip: str) -> None:
        raw_req, path, method, cmd, user, pw = "", "/", "GET", "", "", ""
        status, body, ctype = 401, '{"device":"IoT-Router-AC1200","status":"unauthorized"}', "application/json"
        try:
            raw_req = (await asyncio.wait_for(reader.read(8192), timeout=2.5)).decode("utf-8", errors="ignore")
            parts = (raw_req.splitlines()[0] if raw_req else "").split()
            if len(parts) >= 2:
                method, path = parts[0].upper(), unquote(parts[1])
            decoded = unquote(raw_req)
            m = _CMD_PARAM_RE.search(decoded)
            if m:
                cmd = unquote_plus(m.group(1))
            elif any(t in decoded.lower() for t in _SHELLY):
                cmd = path
            body_text = decoded.split("\r\n\r\n", 1)[1] if "\r\n\r\n" in decoded else ""
            mu, mp = _FORM_USER_RE.search(body_text), _FORM_PASS_RE.search(body_text)
            user, pw = (mu.group(1) if mu else ""), (mp.group(1) if mp else "")
            if path in {"/", "/index.html", "/login.html"} and method == "GET" and not cmd:
                status, body, ctype = 200, _LOGIN_PAGE, "text/html"
            head = (
                f"HTTP/1.1 {status} {'OK' if status == 200 else 'Unauthorized'}\r\n"
                "Server: GoAhead-Webs/2.5.0\r\n" f"Content-Type: {ctype}\r\n"
                f"Content-Length: {len(body)}\r\nConnection: close\r\n\r\n"
            )
            writer.write((head + body).encode())
            await writer.drain()
        except (asyncio.TimeoutError, ConnectionError):
            pass

        hints = [cve for rx, cve in _EXPLOIT_HINTS if rx.search(unquote(raw_req))]
        raw_payload = raw_req[:1000] + (f"\nexploit_hint={','.join(hints)}" if hints else "")
        await self._record_capture("http", {
            "source_ip": ip, "protocol": "http",
            "event_type": "command_execution" if cmd else ("authentication" if user else "http_probe"),
            "failed_logins": 1 if user else 0, "unique_ports": 1,
            "username": user, "password": pw, "shell_command": cmd, "raw_payload": raw_payload,
        })

    # --------------------------------------------------------------------- MQTT
    @staticmethod
    def parse_mqtt(data: bytes) -> dict[str, Any]:
        """Minimal MQTT 3.1.1 parser: CONNECT creds + PUBLISH/SUBSCRIBE topics."""
        info: dict[str, Any] = {"client_id": "", "username": "", "password": "", "topics": [], "payload": ""}
        i = 0
        try:
            while i < len(data):
                ptype = data[i] >> 4
                mult, rem, j = 1, 0, i + 1
                while True:
                    byte = data[j]; j += 1
                    rem += (byte & 0x7F) * mult
                    if not byte & 0x80:
                        break
                    mult *= 128
                body = data[j:j + rem]
                if ptype == 1:  # CONNECT
                    n = int.from_bytes(body[0:2], "big"); k = 2 + n
                    flags = body[k + 1]; k += 4
                    def take(pos):
                        ln = int.from_bytes(body[pos:pos + 2], "big")
                        return body[pos + 2:pos + 2 + ln].decode("utf-8", "ignore"), pos + 2 + ln
                    info["client_id"], k = take(k)
                    if flags & 0x04:  # will topic + message
                        _, k = take(k); _, k = take(k)
                    if flags & 0x80:
                        info["username"], k = take(k)
                    if flags & 0x40:
                        info["password"], k = take(k)
                elif ptype == 3:  # PUBLISH
                    ln = int.from_bytes(body[0:2], "big")
                    info["topics"].append(body[2:2 + ln].decode("utf-8", "ignore"))
                    info["payload"] += body[2 + ln:].decode("utf-8", "ignore")[:200]
                elif ptype == 8:  # SUBSCRIBE
                    ln = int.from_bytes(body[2:4], "big")
                    info["topics"].append(body[4:4 + ln].decode("utf-8", "ignore"))
                i = j + rem
        except (IndexError, ValueError):
            pass
        return info

    async def _handle_mqtt(self, reader, writer, ip: str) -> None:
        data = b""
        try:
            data = await asyncio.wait_for(reader.read(2048), timeout=2.0)
            writer.write(b"\x20\x02\x00\x00")  # CONNACK: accepted
            await writer.drain()
            try:
                data += await asyncio.wait_for(reader.read(2048), timeout=1.0)
            except asyncio.TimeoutError:
                pass
        except (asyncio.TimeoutError, ConnectionError):
            pass
        info = self.parse_mqtt(data)
        payload = info["payload"]
        cmd = payload if any(t in payload.lower() for t in _SHELLY) else ""
        has_creds = bool(info["username"])
        await self._record_capture("mqtt", {
            "source_ip": ip, "protocol": "mqtt",
            "event_type": "command_execution" if cmd else ("authentication" if has_creds else "connection"),
            "failed_logins": 1 if has_creds else 0, "unique_ports": 1,
            "username": info["username"] or info["client_id"][:64], "password": info["password"],
            "shell_command": cmd,
            "raw_payload": f"client_id={info['client_id']} topics={info['topics']} hex={data.hex()[:120]}",
        })

    # ------------------------------------------------------------ lifecycle
    async def start(self) -> dict[str, Any]:
        async with self._lock:
            handlers = {"telnet": self._handle_telnet, "http": self._handle_http, "mqtt": self._handle_mqtt}
            for key, sensor in self.sensors.items():
                if sensor.running and sensor.server is not None:
                    continue
                try:
                    if key == "ssh":
                        srv = await self._start_ssh(sensor)
                    else:
                        handler = handlers[key]
                        srv = await asyncio.start_server(
                            lambda r, w, k=key, h=handler: self._guarded(k, r, w, h),
                            host=self.host, port=sensor.port,
                        )
                    sensor.server, sensor.running, sensor.error = srv, True, ""
                except OSError as exc:
                    sensor.running, sensor.server, sensor.error = False, None, str(exc)
        return self.status()

    async def stop(self) -> dict[str, Any]:
        async with self._lock:
            for sensor in self.sensors.values():
                if sensor.server is not None:
                    sensor.server.close()
                    try:
                        await sensor.server.wait_closed()
                    except Exception:
                        pass
                sensor.server, sensor.running = None, False
            if self._pending:
                await asyncio.gather(*self._pending, return_exceptions=True)
        return self.status()

    def status(self) -> dict[str, Any]:
        sensors = [s.to_dict() for s in self.sensors.values()]
        return {
            "host": self.host,
            "active_sensors": sum(1 for s in sensors if s["running"]),
            "total_sensors": len(sensors),
            "total_connections": sum(s["connections_count"] for s in sensors),
            "total_blocked_connections": sum(s["blocked_count"] for s in sensors),
            "sensors": sensors,
        }

    # ------------------------------------------------------------------ probe
    async def probe(self, *, protocol: str, username: str = "root", password: str = "xc3511",
                    command: str = "", path: str = "/cgi-bin/luci") -> dict[str, Any]:
        """Drive a real TCP session against our own sensor to prove capture works."""
        sensor = self.sensors.get(protocol)
        if not sensor or not sensor.running:
            await self.start()
            sensor = self.sensors[protocol]
        if not sensor.running:
            raise RuntimeError(f"Sensor {protocol} failed to start: {sensor.error}")

        banner = ""
        if protocol == "ssh" and asyncssh is not None:
            try:
                async with asyncssh.connect(self.host, sensor.port, username=username, password=password,
                                            known_hosts=None, login_timeout=8) as conn:
                    result = await conn.run(command or "uname -a", check=False)
                    banner = (result.stdout or "").strip() or "ssh session ok"
            except asyncssh.PermissionDenied:
                banner = "ssh authentication rejected (credentials captured)"
        else:
            reader, writer = await asyncio.open_connection(self.host, sensor.port)
            try:
                if protocol == "telnet":
                    banner = (await asyncio.wait_for(reader.read(256), timeout=2.0)).decode(errors="ignore").strip()
                    for chunk in (username, password, command, "quit"):
                        if chunk or chunk == "quit":
                            writer.write(f"{chunk}\r\n".encode()); await writer.drain(); await asyncio.sleep(0.08)
                elif protocol == "ssh":
                    banner = (await asyncio.wait_for(reader.readline(), timeout=2.0)).decode(errors="ignore").strip()
                    writer.write(f"SSH-2.0-libssh_0.8.1 {command or username}".encode()); await writer.drain()
                elif protocol == "http":
                    enc = (command or "id").replace(" ", "%20")
                    writer.write((f"GET {path}?cmd={enc} HTTP/1.1\r\nHost: {self.host}:{sensor.port}\r\n"
                                  "User-Agent: Mirai-Scanner/1.0\r\nConnection: close\r\n\r\n").encode())
                    await writer.drain()
                    banner = (await asyncio.wait_for(reader.read(512), timeout=2.0)).decode(errors="ignore").splitlines()[0]
                elif protocol == "mqtt":
                    cid = (username or "iot-probe").encode()
                    var = b"\x00\x04MQTT\x04\x02\x00\x3c"
                    writer.write(b"\x10" + bytes([len(var) + 2 + len(cid)]) + var + len(cid).to_bytes(2, "big") + cid)
                    await writer.drain()
                    banner = f"MQTT CONNACK bytes={(await asyncio.wait_for(reader.read(16), timeout=2.0)).hex()}"
            finally:
                writer.close()
                try:
                    await writer.wait_closed()
                except Exception:
                    pass
        await asyncio.sleep(0.4 if protocol in {"mqtt", "ssh"} else 0.25)
        return {"probed": True, "protocol": protocol, "target": f"{self.host}:{sensor.port}", "banner": banner}


honeypot_manager = HoneypotManager()
