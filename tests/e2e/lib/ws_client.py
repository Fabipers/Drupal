"""Pure-Python stdlib HTTP JSON API client & RFC 6455 WebSocket client.

Targets the ScreenLink local Web Dashboard (`http://127.0.0.1:<ui-port>`).
Zero third-party packages.
"""

from __future__ import annotations

import base64
import dataclasses
import hashlib
import http.client
import json
import os
import socket
import struct
import time
import urllib.parse
from typing import Any, Optional

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

OP_CONT = 0x0
OP_TEXT = 0x1
OP_BINARY = 0x2
OP_CLOSE = 0x8
OP_PING = 0x9
OP_PONG = 0xA

REQUIRED_STATUS_KEYS: frozenset[str] = frozenset(
    {
        "version",
        "os",
        "host_name",
        "control_port",
        "media_port",
        "usb_only",
        "pin",
        "qr_uri",
        "qr_svg",
        "adb_status",
        "active_session",
        "display_config",
        "telemetry",
        "preflight",
        "paired_devices",
    }
)


class HttpApiError(Exception):
    """Raised on HTTP API transport or schema failures."""


@dataclasses.dataclass(frozen=True)
class HttpResponse:
    status: int
    reason: str
    headers: dict[str, str]
    body: bytes
    text: str
    json_data: Any


class HostApiClient:
    """Stdlib HTTP client for `http://127.0.0.1:<ui_port>` with `Connection: close`."""

    def __init__(
        self,
        port: int,
        host: str = "127.0.0.1",
        timeout: float = 5.0,
    ) -> None:
        self.host = host
        self.port = port
        self.timeout = timeout

    def request(
        self,
        method: str,
        path: str,
        body: Optional[bytes] = None,
        headers: Optional[dict[str, str]] = None,
        timeout: Optional[float] = None,
    ) -> HttpResponse:
        t = self.timeout if timeout is None else timeout
        req_headers = {"Connection": "close"}
        if headers:
            req_headers.update(headers)
        conn = http.client.HTTPConnection(self.host, self.port, timeout=t)
        try:
            conn.request(method, path, body=body, headers=req_headers)
            resp = conn.getresponse()
            raw = resp.read()
            hdrs = {k.lower(): v for k, v in resp.getheaders()}
            text = raw.decode("utf-8", errors="replace")
            parsed: Any = None
            if raw:
                try:
                    parsed = json.loads(text)
                except json.JSONDecodeError:
                    parsed = None
            return HttpResponse(
                status=resp.status,
                reason=resp.reason,
                headers=hdrs,
                body=raw,
                text=text,
                json_data=parsed,
            )
        finally:
            conn.close()

    def get_dashboard(self) -> HttpResponse:
        return self.request("GET", "/")

    def get_status_response(self) -> HttpResponse:
        return self.request("GET", "/api/status")

    def get_status(self) -> dict[str, Any]:
        resp = self.get_status_response()
        if resp.status != 200:
            raise HttpApiError(
                f"GET /api/status returned HTTP {resp.status} {resp.reason}: {resp.text[:300]}"
            )
        if not isinstance(resp.json_data, dict):
            raise HttpApiError(f"GET /api/status returned non-JSON-object body: {resp.text[:300]}")
        return resp.json_data

    def rotate_pin(self) -> HttpResponse:
        return self.request("POST", "/api/pin/rotate", body=b"{}", headers={"Content-Type": "application/json"})

    def update_config(self, config: dict[str, Any]) -> HttpResponse:
        payload = json.dumps(config).encode("utf-8")
        return self.request(
            "POST",
            "/api/config",
            body=payload,
            headers={"Content-Type": "application/json"},
        )

    def disconnect_session(self) -> HttpResponse:
        return self.request(
            "POST",
            "/api/session/disconnect",
            body=b"{}",
            headers={"Content-Type": "application/json"},
        )

    def revoke_device(self, device_id: str) -> HttpResponse:
        quoted = urllib.parse.quote(device_id, safe="")
        return self.request(
            "POST",
            f"/api/devices/{quoted}/revoke",
            body=b"{}",
            headers={"Content-Type": "application/json"},
        )

    def wait_until_ready(self, timeout: float = 10.0) -> dict[str, Any]:
        deadline = time.monotonic() + timeout
        last_err: Optional[Exception] = None
        while time.monotonic() < deadline:
            try:
                return self.get_status()
            except Exception as exc:  # noqa: BLE001
                last_err = exc
                time.sleep(0.05)
        raise HttpApiError(
            f"Host HTTP API on {self.host}:{self.port} not ready after {timeout:.1f}s: {last_err}"
        )


# ---------------------------------------------------------------------------
# Pure-Python RFC 6455 WebSocket Client
# ---------------------------------------------------------------------------


class WebSocketError(Exception):
    """Raised on RFC 6455 handshake or framing violations."""


class WebSocketClosed(WebSocketError):
    """Raised when the peer closes the WebSocket connection."""

    def __init__(self, code: Optional[int] = None, reason: str = "") -> None:
        self.code = code
        self.reason = reason
        super().__init__(f"WebSocket closed (code={code}, reason={reason!r})")


def compute_ws_accept(sec_ws_key: str) -> str:
    """RFC 6455 §1.3 Sec-WebSocket-Accept derivation."""
    digest = hashlib.sha1((sec_ws_key + WS_GUID).encode("ascii")).digest()
    return base64.b64encode(digest).decode("ascii")


class WebSocketClient:
    """Strict pure-Python RFC 6455 WebSocket client with leftover buffer preservation."""

    def __init__(
        self,
        port: int,
        host: str = "127.0.0.1",
        path: str = "/ws",
        *,
        timeout: float = 5.0,
        strict_unmasked: bool = True,
        max_frame_size: int = 4_194_304,
    ) -> None:
        self.host = host
        self.port = port
        self.path = path
        self.timeout = timeout
        self.strict_unmasked = strict_unmasked
        self.max_frame_size = max_frame_size

        self.sock: Optional[socket.socket] = None
        self._rx_buf = bytearray()
        self._close_sent = False
        self.response_headers: dict[str, str] = {}
        self.last_pong: Optional[bytes] = None

    def connect(self, timeout: Optional[float] = None) -> "WebSocketClient":
        t = self.timeout if timeout is None else timeout
        deadline = time.monotonic() + t
        sock = socket.create_connection((self.host, self.port), timeout=t)
        sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        self.sock = sock
        self._rx_buf.clear()
        self._close_sent = False

        key = base64.b64encode(os.urandom(16)).decode("ascii")
        req = (
            f"GET {self.path} HTTP/1.1\r\n"
            f"Host: {self.host}:{self.port}\r\n"
            f"Upgrade: websocket\r\n"
            f"Connection: Upgrade\r\n"
            f"Sec-WebSocket-Key: {key}\r\n"
            f"Sec-WebSocket-Version: 13\r\n"
            f"Origin: http://{self.host}:{self.port}\r\n"
            f"\r\n"
        ).encode("ascii")
        try:
            sock.sendall(req)

            raw_buf = bytearray()
            marker = b"\r\n\r\n"
            while marker not in raw_buf:
                rem = deadline - time.monotonic()
                if rem <= 0:
                    raise TimeoutError("Timed out reading WebSocket handshake response")
                if len(raw_buf) > 16_384:
                    raise WebSocketError("WebSocket handshake header exceeds 16 KiB")
                sock.settimeout(max(0.005, rem))
                chunk = sock.recv(4096)
                if not chunk:
                    raise WebSocketError("EOF during WebSocket handshake")
                raw_buf.extend(chunk)
        except BaseException:
            self.close_raw()
            raise

        sep_idx = raw_buf.index(marker)
        header_bytes = bytes(raw_buf[:sep_idx])
        leftover = bytes(raw_buf[sep_idx + 4 :])
        # CRITICAL: preserve any WS frames coalesced after 101 headers
        self._rx_buf.extend(leftover)

        lines = header_bytes.decode("iso-8859-1").split("\r\n")
        if not lines or not lines[0].startswith("HTTP/1.1 101"):
            self.close_raw()
            raise WebSocketError(f"Expected HTTP/1.1 101 Switching Protocols, got: {lines[:1]}")

        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()
        self.response_headers = headers

        if headers.get("upgrade", "").lower() != "websocket":
            self.close_raw()
            raise WebSocketError(f"Invalid Upgrade header: {headers.get('upgrade')!r}")
        conn_tokens = [tok.strip().lower() for tok in headers.get("connection", "").split(",")]
        if "upgrade" not in conn_tokens:
            self.close_raw()
            raise WebSocketError(f"Invalid Connection header: {headers.get('connection')!r}")
        expected_accept = compute_ws_accept(key)
        actual_accept = headers.get("sec-websocket-accept", "")
        if actual_accept != expected_accept:
            self.close_raw()
            raise WebSocketError(
                f"Sec-WebSocket-Accept mismatch: expected {expected_accept!r}, got {actual_accept!r}"
            )
        return self

    def __enter__(self) -> "WebSocketClient":
        if self.sock is None:
            self.connect()
        return self

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.close()

    def close_raw(self) -> None:
        if self.sock is not None:
            try:
                self.sock.close()
            except OSError:
                pass
            self.sock = None

    def _send_frame(self, opcode: int, payload: bytes, *, fin: bool = True) -> None:
        if self.sock is None:
            raise WebSocketError("WebSocket is not connected")
        if opcode >= 0x8:
            if not fin or len(payload) > 125:
                raise WebSocketError("RFC 6455 control frames must have FIN=1 and len <= 125")
        b0 = (0x80 if fin else 0x00) | (opcode & 0x0F)
        plen = len(payload)
        mask_key = os.urandom(4)
        out = bytearray([b0])
        if plen < 126:
            out.append(0x80 | plen)
        elif plen <= 0xFFFF:
            out.append(0x80 | 126)
            out.extend(struct.pack("!H", plen))
        else:
            out.append(0x80 | 127)
            out.extend(struct.pack("!Q", plen))
        out.extend(mask_key)
        out.extend(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        self.sock.settimeout(self.timeout)
        self.sock.sendall(bytes(out))

    def send_text(self, text: str) -> None:
        self._send_frame(OP_TEXT, text.encode("utf-8"))

    def send_binary(self, data: bytes) -> None:
        self._send_frame(OP_BINARY, data)

    def send_ping(self, payload: bytes = b"") -> None:
        self._send_frame(OP_PING, payload)

    def send_pong(self, payload: bytes = b"") -> None:
        self._send_frame(OP_PONG, payload)

    def close(self, code: int = 1000, reason: str = "") -> None:
        if self.sock is not None and not self._close_sent:
            self._close_sent = True
            payload = struct.pack("!H", code) + reason.encode("utf-8")[:123]
            try:
                self._send_frame(OP_CLOSE, payload)
            except OSError:
                pass
        self.close_raw()

    def _read_exact(self, n: int, deadline: float) -> bytes:
        assert self.sock is not None
        while len(self._rx_buf) < n:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(f"Timed out waiting for {n} WebSocket bytes")
            self.sock.settimeout(max(0.005, rem))
            try:
                chunk = self.sock.recv(max(4096, n - len(self._rx_buf)))
            except socket.timeout as exc:
                raise TimeoutError("WebSocket socket timeout") from exc
            if not chunk:
                raise WebSocketClosed(None, "EOF")
            self._rx_buf.extend(chunk)
        out = bytes(self._rx_buf[:n])
        del self._rx_buf[:n]
        return out

    def _read_single_frame(self, deadline: float) -> tuple[bool, int, bytes]:
        b0, b1 = self._read_exact(2, deadline)
        fin = bool(b0 & 0x80)
        rsv = (b0 >> 4) & 0x07
        opcode = b0 & 0x0F
        if rsv != 0:
            raise WebSocketError(f"Non-zero RSV bits in WebSocket frame: {rsv}")

        masked = bool(b1 & 0x80)
        if self.strict_unmasked and masked:
            raise WebSocketError("Server-to-client WebSocket frame MUST NOT be masked (RFC 6455 §5.1)")
        plen = b1 & 0x7F
        if plen == 126:
            plen = struct.unpack("!H", self._read_exact(2, deadline))[0]
        elif plen == 127:
            plen = struct.unpack("!Q", self._read_exact(8, deadline))[0]

        if opcode >= 0x8 and (not fin or plen > 125):
            raise WebSocketError("Invalid control frame (fragmented or payload > 125)")
        if plen > self.max_frame_size:
            raise WebSocketError(
                f"WebSocket frame size {plen} exceeds limit {self.max_frame_size}"
            )

        mask_key = self._read_exact(4, deadline) if masked else b""
        payload = self._read_exact(plen, deadline) if plen else b""
        if masked:
            payload = bytes(b ^ mask_key[i & 3] for i, b in enumerate(payload))
        return fin, opcode, payload

    def recv_message(self, timeout: Optional[float] = None) -> tuple[int, bytes]:
        """Receive one complete (possibly fragmented) TEXT or BINARY message."""
        t = self.timeout if timeout is None else timeout
        deadline = time.monotonic() + t
        msg_opcode: Optional[int] = None
        fragments = bytearray()

        while True:
            fin, opcode, payload = self._read_single_frame(deadline)
            if opcode == OP_PING:
                self.send_pong(payload)
                continue
            if opcode == OP_PONG:
                self.last_pong = payload
                continue
            if opcode == OP_CLOSE:
                code: Optional[int] = None
                reason = ""
                if len(payload) >= 2:
                    code = struct.unpack("!H", payload[:2])[0]
                    reason = payload[2:].decode("utf-8", errors="replace")
                if not self._close_sent:
                    self._close_sent = True
                    try:
                        self._send_frame(OP_CLOSE, payload[:125])
                    except OSError:
                        pass
                self.close_raw()
                raise WebSocketClosed(code, reason)

            if opcode in (OP_TEXT, OP_BINARY):
                if msg_opcode is not None:
                    raise WebSocketError("New data frame arrived before previous fragmented message finished")
                msg_opcode = opcode
                fragments.extend(payload)
                if fin:
                    return msg_opcode, bytes(fragments)
            elif opcode == OP_CONT:
                if msg_opcode is None:
                    raise WebSocketError("Unexpected continuation frame without initial data frame")
                fragments.extend(payload)
                if len(fragments) > self.max_frame_size:
                    raise WebSocketError("Reassembled WebSocket message exceeds max_frame_size")
                if fin:
                    return msg_opcode, bytes(fragments)
            else:
                raise WebSocketError(f"Unsupported WebSocket opcode: 0x{opcode:X}")

    def recv_text(self, timeout: Optional[float] = None) -> str:
        opcode, data = self.recv_message(timeout=timeout)
        if opcode != OP_TEXT:
            raise WebSocketError(f"Expected OP_TEXT frame, got opcode 0x{opcode:X}")
        return data.decode("utf-8")

    def recv_json(self, timeout: Optional[float] = None) -> Any:
        text = self.recv_text(timeout=timeout)
        try:
            return json.loads(text)
        except json.JSONDecodeError as exc:
            raise WebSocketError(f"Invalid JSON in WebSocket text message: {exc}") from exc

    def collect_json(self, count: int, timeout: float = 5.0) -> list[Any]:
        """Collect `count` JSON messages within `timeout` seconds."""
        deadline = time.monotonic() + timeout
        out: list[Any] = []
        while len(out) < count:
            rem = deadline - time.monotonic()
            if rem <= 0:
                raise TimeoutError(
                    f"Collected only {len(out)}/{count} WebSocket JSON messages within {timeout:.1f}s"
                )
            out.append(self.recv_json(timeout=rem))
        return out
