"""Real asyncio multi-protocol IoT Honeypot server (Telnet, SSH, HTTP-IoT, MQTT)."""

from __future__ import annotations

import asyncio
import re
from dataclasses import dataclass, field
from typing import Any
from urllib.parse import unquote

from app.collector.log_collector import process_event
from app.config import settings
from app.utils.security import utc_now_iso

_CMD_PARAM_RE = re.compile(r"(?:cmd|exec|command|url)=([^&\s]+)", re.IGNORECASE)


@dataclass
class SensorState:
    name: str
    protocol: str
    port: int
    running: bool = False
    connections_count: int = 0
    last_event_at: str = ""
    error: str = ""
    server: asyncio.AbstractServer | None = field(default=None, repr=False)

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "protocol": self.protocol,
            "port": self.port,
            "running": self.running,
            "connections_count": self.connections_count,
            "last_event_at": self.last_event_at,
            "error": self.error,
        }


class HoneypotManager:
    """Manages embedded TCP IoT honeypot listeners and routes live captures to the SOC pipeline."""

    def __init__(self) -> None:
        self.host = settings.honeypot_host
        self.sensors: dict[str, SensorState] = {
            "telnet": SensorState("IoT Telnet Sensor", "telnet", settings.honeypot_telnet_port),
            "ssh": SensorState("IoT Dropbear SSH Sensor", "ssh", settings.honeypot_ssh_port),
            "http": SensorState("IoT Router HTTP Sensor", "http", settings.honeypot_http_port),
            "mqtt": SensorState("IoT MQTT Broker Sensor", "mqtt", settings.honeypot_mqtt_port),
        }
        self._lock = asyncio.Lock()

    def _peer_ip(self, writer: asyncio.StreamWriter) -> str:
        peer = writer.get_extra_info("peername")
        if isinstance(peer, tuple) and peer:
            return str(peer[0])
        return "127.0.0.1"

    async def _record_capture(self, sensor_key: str, payload: dict[str, Any]) -> None:
        sensor = self.sensors[sensor_key]
        sensor.connections_count += 1
        sensor.last_event_at = utc_now_iso()
        await process_event(
            {
                **payload,
                "sensor_name": sensor.name,
                "destination_port": sensor.port,
            },
            write_log=True,
            broadcast=True,
        )

    async def _handle_telnet(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        source_ip = self._peer_ip(writer)
        username = ""
        commands: list[str] = []
        failed_logins = 0
        raw_lines: list[str] = []

        try:
            writer.write(b"\r\nRouterOS v6.48 / BusyBox v1.31.1 (IoT-Camera-GW)\r\nlogin: ")
            await writer.drain()

            line = await asyncio.wait_for(reader.readline(), timeout=3.0)
            username = line.decode("utf-8", errors="ignore").strip()
            if username:
                raw_lines.append(f"user={username}")

            writer.write(b"Password: ")
            await writer.drain()
            pw_line = await asyncio.wait_for(reader.readline(), timeout=3.0)
            password = pw_line.decode("utf-8", errors="ignore").strip()
            if password:
                failed_logins += 1
                raw_lines.append("pass=***")

            writer.write(b"\r\n# ")
            await writer.drain()

            for _ in range(3):
                try:
                    cmd_line = await asyncio.wait_for(reader.readline(), timeout=1.2)
                except asyncio.TimeoutError:
                    break
                if not cmd_line:
                    break
                cmd = cmd_line.decode("utf-8", errors="ignore").strip()
                if not cmd or cmd.lower() in {"exit", "quit"}:
                    break
                commands.append(cmd)
                raw_lines.append(f"cmd={cmd}")
                writer.write(b"/bin/sh: executed\r\n# ")
                await writer.drain()
        except (asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

        joined_cmd = " ; ".join(commands)
        event_type = "command_execution" if joined_cmd else "authentication"
        await self._record_capture(
            "telnet",
            {
                "source_ip": source_ip,
                "protocol": "telnet",
                "event_type": event_type,
                "failed_logins": max(failed_logins, 3 if username and not joined_cmd else failed_logins),
                "unique_ports": 1,
                "username": username,
                "shell_command": joined_cmd,
                "raw_payload": " | ".join(raw_lines),
            },
        )

    async def _handle_ssh(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        source_ip = self._peer_ip(writer)
        raw = ""
        try:
            writer.write(b"SSH-2.0-Dropbear_2019.78\r\n")
            await writer.drain()
            data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            raw = data.decode("utf-8", errors="ignore").strip()
        except (asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

        shell_cmd = ""
        if any(tok in raw.lower() for tok in ("wget", "curl", "busybox", "/bin/sh", "chmod")):
            shell_cmd = raw

        await self._record_capture(
            "ssh",
            {
                "source_ip": source_ip,
                "protocol": "ssh",
                "event_type": "command_execution" if shell_cmd else "authentication",
                "failed_logins": 4 if not shell_cmd else 1,
                "unique_ports": 1,
                "shell_command": shell_cmd,
                "raw_payload": raw,
            },
        )

    async def _handle_http(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        source_ip = self._peer_ip(writer)
        raw_req = ""
        path = "/"
        extracted_cmd = ""

        try:
            data = await asyncio.wait_for(reader.read(4096), timeout=2.5)
            raw_req = data.decode("utf-8", errors="ignore")
            first_line = raw_req.splitlines()[0] if raw_req else ""
            parts = first_line.split()
            if len(parts) >= 2:
                path = unquote(parts[1])

            match = _CMD_PARAM_RE.search(unquote(raw_req))
            if match:
                extracted_cmd = match.group(1)
            elif any(x in raw_req.lower() for x in ("wget ", "curl ", "/bin/sh", ";", "&&", "busybox")):
                extracted_cmd = path

            body = '{"device":"IoT-Router-AC1200","status":"unauthorized"}'
            response = (
                "HTTP/1.1 401 Unauthorized\r\n"
                "Server: GoAhead-Webs/2.5.0\r\n"
                "Content-Type: application/json\r\n"
                f"Content-Length: {len(body)}\r\n"
                "Connection: close\r\n\r\n"
                f"{body}"
            )
            writer.write(response.encode("utf-8"))
            await writer.drain()
        except (asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

        await self._record_capture(
            "http",
            {
                "source_ip": source_ip,
                "protocol": "http",
                "event_type": "command_execution" if extracted_cmd else "http_probe",
                "failed_logins": 1,
                "unique_ports": 1,
                "shell_command": extracted_cmd,
                "raw_payload": raw_req[:1000],
            },
        )

    async def _handle_mqtt(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        source_ip = self._peer_ip(writer)
        raw_hex = ""
        client_id = ""
        try:
            data = await asyncio.wait_for(reader.read(1024), timeout=2.0)
            raw_hex = data.hex()
            ascii_text = "".join(ch if 32 <= ord(ch) < 127 else " " for ch in data.decode("latin-1"))
            client_id = " ".join(ascii_text.split())
            # Send MQTT CONNACK (Return Code 0 = Connection Accepted)
            writer.write(b"\x20\x02\x00\x00")
            await writer.drain()
        except (asyncio.TimeoutError, ConnectionError):
            pass
        finally:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass

        await self._record_capture(
            "mqtt",
            {
                "source_ip": source_ip,
                "protocol": "mqtt",
                "event_type": "authentication",
                "failed_logins": 2,
                "unique_ports": 1,
                "username": client_id[:64],
                "raw_payload": f"mqtt_connect:{client_id} hex={raw_hex[:120]}",
            },
        )

    async def start(self) -> dict[str, Any]:
        async with self._lock:
            handlers = {
                "telnet": self._handle_telnet,
                "ssh": self._handle_ssh,
                "http": self._handle_http,
                "mqtt": self._handle_mqtt,
            }
            for key, sensor in self.sensors.items():
                if sensor.running and sensor.server is not None:
                    continue
                try:
                    srv = await asyncio.start_server(
                        handlers[key],
                        host=self.host,
                        port=sensor.port,
                    )
                    sensor.server = srv
                    sensor.running = True
                    sensor.error = ""
                except OSError as exc:
                    sensor.running = False
                    sensor.server = None
                    sensor.error = str(exc)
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
                sensor.server = None
                sensor.running = False
        return self.status()

    def status(self) -> dict[str, Any]:
        sensors_list = [s.to_dict() for s in self.sensors.values()]
        return {
            "host": self.host,
            "active_sensors": sum(1 for s in sensors_list if s["running"]),
            "total_sensors": len(sensors_list),
            "total_connections": sum(s["connections_count"] for s in sensors_list),
            "sensors": sensors_list,
        }

    async def probe(
        self,
        *,
        protocol: str,
        username: str = "root",
        password: str = "xc3511",
        command: str = "",
        path: str = "/cgi-bin/luci",
    ) -> dict[str, Any]:
        """Connect to a live running honeypot sensor over real TCP loopback to verify capture."""
        sensor = self.sensors.get(protocol)
        if not sensor or not sensor.running:
            await self.start()
            sensor = self.sensors[protocol]
        if not sensor.running:
            raise RuntimeError(f"Sensor {protocol} failed to start: {sensor.error}")

        banner = ""
        reader, writer = await asyncio.open_connection(self.host, sensor.port)
        try:
            if protocol == "telnet":
                banner_bytes = await asyncio.wait_for(reader.read(256), timeout=2.0)
                banner = banner_bytes.decode("utf-8", errors="ignore").strip()
                writer.write(f"{username}\r\n".encode("utf-8"))
                await writer.drain()
                await asyncio.sleep(0.05)
                writer.write(f"{password}\r\n".encode("utf-8"))
                await writer.drain()
                if command:
                    await asyncio.sleep(0.05)
                    writer.write(f"{command}\r\n".encode("utf-8"))
                    await writer.drain()
                await asyncio.sleep(0.05)
                writer.write(b"quit\r\n")
                await writer.drain()
            elif protocol == "ssh":
                banner_bytes = await asyncio.wait_for(reader.readline(), timeout=2.0)
                banner = banner_bytes.decode("utf-8", errors="ignore").strip()
                payload = f"SSH-2.0-libssh_0.8.1 {command or username}".encode("utf-8")
                writer.write(payload)
                await writer.drain()
            elif protocol == "http":
                encoded_cmd = command.replace(" ", "%20") if command else "id"
                req = (
                    f"GET {path}?cmd={encoded_cmd} HTTP/1.1\r\n"
                    f"Host: {self.host}:{sensor.port}\r\n"
                    "User-Agent: Mirai-Scanner/1.0\r\n"
                    "Connection: close\r\n\r\n"
                )
                writer.write(req.encode("utf-8"))
                await writer.drain()
                resp = await asyncio.wait_for(reader.read(512), timeout=2.0)
                banner = resp.decode("utf-8", errors="ignore").splitlines()[0]
            elif protocol == "mqtt":
                cid = (username or "iot-probe").encode("utf-8")
                var_hdr = b"\x00\x04MQTT\x04\x02\x00\x3c"
                rem_len = len(var_hdr) + 2 + len(cid)
                pkt = b"\x10" + bytes([rem_len]) + var_hdr + len(cid).to_bytes(2, "big") + cid
                writer.write(pkt)
                await writer.drain()
                ack = await asyncio.wait_for(reader.read(16), timeout=2.0)
                banner = f"MQTT CONNACK bytes={ack.hex()}"
        finally:
            writer.close()
            try:
                await writer.wait_closed()
            except Exception:
                pass

        # Give server task a brief moment to finish DB persistence
        await asyncio.sleep(0.15)
        return {
            "probed": True,
            "protocol": protocol,
            "target": f"{self.host}:{sensor.port}",
            "banner": banner,
        }


honeypot_manager = HoneypotManager()
