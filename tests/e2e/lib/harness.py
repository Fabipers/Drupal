"""Independent opaque-box process harness, /proc/net socket inspector, Android & static validators.

100% pure Python 3 stdlib. Zero third-party packages, zero silent skips.
"""

from __future__ import annotations

import atexit
import collections
import contextlib
import dataclasses
import ipaddress
import json
import os
import re
import shutil
import signal
import socket
import struct
import subprocess
import tempfile
import threading
import time
import xml.etree.ElementTree as ET
import zipfile
from pathlib import Path
from typing import Any, Callable, Iterable, Iterator, Optional

from . import crypto, protocol, ws_client

REPO_ROOT: Path = Path(__file__).resolve().parents[3]

ALL_36_FEATURES: tuple[str, ...] = (
    "REPO-01",
    "PROTO-01",
    "PROTO-02",
    "PROTO-03",
    "PROTO-04",
    "PROTO-05",
    "CONN-01",
    "CONN-02",
    "CONN-03",
    "CONN-04",
    "CONN-05",
    "CONN-06",
    "DISP-01",
    "DISP-02",
    "DISP-03",
    "DISP-04",
    "DISP-05",
    "DISP-06",
    "MEDIA-01",
    "AUDIO-01",
    "INPUT-01",
    "INPUT-02",
    "INPUT-03",
    "INPUT-04",
    "INPUT-05",
    "HUD-01",
    "HUD-02",
    "HUD-03",
    "HOST-01",
    "HOST-02",
    "HOST-03",
    "HOST-04",
    "SEC-01",
    "PERF-01",
    "I18N-01",
    "PKG-01",
)
assert len(ALL_36_FEATURES) == 36


# ---------------------------------------------------------------------------
# Fail-Closed Exception Hierarchy
# ---------------------------------------------------------------------------


class E2EFailure(AssertionError):
    """Base opaque-box test failure (always reported as FAIL, never SKIP)."""


class HostBinaryNotFoundError(E2EFailure):
    """Raised when screenlink-host binary is missing, a directory, or not executable."""


class HostStartupError(E2EFailure):
    """Raised when screenlink-host exits prematurely or fails readiness probes."""


class SocketBindingError(E2EFailure):
    """Raised when a host socket binds to a disallowed interface (e.g. 0.0.0.0)."""


class AndroidBuildError(E2EFailure):
    """Raised when Gradle unit tests, APK assembly, or aapt2 inspection fail."""


class DeliverableContractError(E2EFailure):
    """Raised when a required deliverable (script, workflow, vector, doc) fails validation."""


class TestTimeoutError(E2EFailure):
    """Raised when a per-test SIGALRM deadline is exceeded."""


class ForbiddenSkipError(E2EFailure):
    """Raised when a test attempts a forbidden skip (e.g. unittest.SkipTest)."""


# ---------------------------------------------------------------------------
# Strict Host Binary Discovery (Fail-Closed)
# ---------------------------------------------------------------------------


def _is_executable_file(path: Path) -> bool:
    return path.is_file() and os.access(path, os.X_OK)


def resolve_host_binary(
    explicit_path: Optional[str] = None,
    repo_root: Path = REPO_ROOT,
) -> Path:
    """Resolve `screenlink-host` strictly; fail closed with HostBinaryNotFoundError."""
    if explicit_path is not None:
        p = Path(explicit_path)
        if not _is_executable_file(p):
            raise HostBinaryNotFoundError(
                f"Explicit --host-bin is missing or not executable: {p}"
            )
        return p.resolve()

    env_val = os.environ.get("SCREENLINK_HOST_BIN", "").strip()
    if env_val:
        p = Path(env_val)
        if not _is_executable_file(p):
            raise HostBinaryNotFoundError(
                f"SCREENLINK_HOST_BIN is set but missing or not executable: {p}"
            )
        return p.resolve()

    candidates = [
        repo_root / "host" / "target" / "release" / "screenlink-host",
        repo_root / "host" / "target" / "debug" / "screenlink-host",
    ]
    for cand in candidates:
        if _is_executable_file(cand):
            return cand.resolve()

    checked = ", ".join(str(c) for c in candidates)
    raise HostBinaryNotFoundError(
        f"screenlink-host binary not found (checked: {checked}). "
        f"Build it with: cd host && cargo build --release --bin screenlink-host"
    )


# ---------------------------------------------------------------------------
# Collision-Free Ephemeral Port Allocator
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class HostPorts:
    control_port: int
    media_port: int
    ui_port: int


class PortAllocator:
    """Thread-safe ephemeral port allocator with dual TCP+UDP checking for media_port."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._issued: set[int] = set()

    def allocate_tcp_port(self, bind_ip: str = "127.0.0.1") -> int:
        with self._lock:
            for _ in range(64):
                s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                try:
                    s.bind((bind_ip, 0))
                    port = s.getsockname()[1]
                    if port >= 1024 and port not in self._issued:
                        self._issued.add(port)
                        return port
                except OSError:
                    continue
                finally:
                    s.close()
        raise HostStartupError(f"Unable to allocate free TCP port on {bind_ip}")

    def allocate_tcp_udp_port(self, bind_ip: str = "127.0.0.1") -> int:
        """Allocate a port that is simultaneously free for BOTH TCP and UDP."""
        with self._lock:
            for _ in range(96):
                s_tcp = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
                s_udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
                try:
                    s_tcp.bind((bind_ip, 0))
                    port = s_tcp.getsockname()[1]
                    if port < 1024 or port in self._issued:
                        continue
                    s_udp.bind((bind_ip, port))
                    self._issued.add(port)
                    return port
                except OSError:
                    continue
                finally:
                    s_udp.close()
                    s_tcp.close()
        raise HostStartupError(f"Unable to allocate dual TCP+UDP port on {bind_ip}")

    def allocate_host_ports(self, usb_only: bool = False) -> HostPorts:
        stream_ip = "127.0.0.1" if usb_only else "0.0.0.0"
        ctrl = self.allocate_tcp_port(stream_ip)
        media = self.allocate_tcp_udp_port(stream_ip)
        ui = self.allocate_tcp_port("127.0.0.1")
        if len({ctrl, media, ui}) != 3:
            raise HostStartupError(f"Allocated duplicate ports: {(ctrl, media, ui)}")
        return HostPorts(control_port=ctrl, media_port=media, ui_port=ui)

    @contextlib.contextmanager
    def occupy_tcp_port(
        self, host: str = "127.0.0.1", port: int = 0
    ) -> Iterator[int]:
        """Bind & listen on a TCP port to test port-conflict fallback safely."""
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        try:
            s.bind((host, port))
            s.listen(5)
            bound_port = s.getsockname()[1]
            with self._lock:
                self._issued.add(bound_port)
            yield bound_port
        finally:
            s.close()


# ---------------------------------------------------------------------------
# Pure-Python Linux /proc/<pid>/fd + /proc/net/* Socket Binding Inspector
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class BoundSocket:
    proto: str  # "tcp4" | "tcp6" | "udp4" | "udp6"
    ip: str
    port: int
    state: str  # "0A" (TCP_LISTEN) or "07" (UDP bound)
    inode: int
    pid: int


def get_pgid_pids(pgid: int) -> set[int]:
    """Return all live Linux PIDs belonging to process group `pgid`."""
    pids: set[int] = set()
    proc_root = Path("/proc")
    if not proc_root.is_dir():
        return {pgid}
    for entry in os.listdir("/proc"):
        if not entry.isdigit():
            continue
        pid = int(entry)
        try:
            stat_text = (proc_root / entry / "stat").read_text(encoding="utf-8", errors="ignore")
            after_comm = stat_text.rsplit(")", 1)[1].split()
            # proc(5): field 3=state [0], 4=ppid [1], 5=pgrp [2]
            if len(after_comm) >= 3 and int(after_comm[2]) == pgid:
                pids.add(pid)
        except (OSError, IndexError, ValueError):
            continue
    return pids


def _collect_socket_inodes(pids: Iterable[int]) -> dict[int, int]:
    inodes: dict[int, int] = {}
    for pid in pids:
        fd_dir = f"/proc/{pid}/fd"
        try:
            fds = os.listdir(fd_dir)
        except OSError:
            continue
        for fd in fds:
            try:
                target = os.readlink(f"{fd_dir}/{fd}")
            except OSError:
                continue
            if target.startswith("socket:[") and target.endswith("]"):
                try:
                    inode = int(target[8:-1])
                    inodes[inode] = pid
                except ValueError:
                    continue
    return inodes


def _decode_proc_net_addr(addr_hex: str, is_v6: bool) -> str:
    if not is_v6:
        val = int(addr_hex, 16)
        return str(ipaddress.IPv4Address(struct.pack("=I", val)))
    words = [int(addr_hex[i : i + 8], 16) for i in range(0, 32, 8)]
    return str(ipaddress.IPv6Address(struct.pack("=4I", *words)))


def list_bound_sockets_for_pids(pids: Iterable[int]) -> list[BoundSocket]:
    """Inspect `/proc/net/{tcp,tcp6,udp,udp6}` for listening/bound sockets of `pids`."""
    inode_to_pid = _collect_socket_inodes(pids)
    if not inode_to_pid:
        return []

    tables = (
        ("tcp4", "/proc/net/tcp", False, "0A"),
        ("tcp6", "/proc/net/tcp6", True, "0A"),
        ("udp4", "/proc/net/udp", False, "07"),
        ("udp6", "/proc/net/udp6", True, "07"),
    )
    results: list[BoundSocket] = []
    for proto, path, is_v6, expected_state in tables:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                lines = fh.readlines()[1:]
        except OSError:
            continue
        for line in lines:
            parts = line.split()
            if len(parts) < 10:
                continue
            state = parts[3].upper()
            if state != expected_state:
                continue
            try:
                inode = int(parts[9])
            except ValueError:
                continue
            owner_pid = inode_to_pid.get(inode)
            if owner_pid is None:
                continue
            try:
                addr_hex, port_hex = parts[1].split(":", 1)
                port = int(port_hex, 16)
                ip_str = _decode_proc_net_addr(addr_hex, is_v6)
            except (ValueError, struct.error):
                continue
            results.append(
                BoundSocket(
                    proto=proto,
                    ip=ip_str,
                    port=port,
                    state=state,
                    inode=inode,
                    pid=owner_pid,
                )
            )
    return results


def list_bound_sockets_for_pgid(pgid: int) -> list[BoundSocket]:
    pids = get_pgid_pids(pgid)
    if not pids:
        pids = {pgid}
    return list_bound_sockets_for_pids(pids)


def is_strict_loopback(ip_str: str) -> bool:
    """Return True strictly for loopback addresses (127.0.0.0/8, ::1, ::ffff:127.x)."""
    addr = ipaddress.ip_address(ip_str)
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        addr = addr.ipv4_mapped
    return bool(addr.is_loopback)


def assert_port_loopback_only(
    pid_or_pgid: int,
    port: int,
    *,
    protos: tuple[str, ...] = ("tcp4", "tcp6"),
    use_single_pid: bool = False,
) -> list[BoundSocket]:
    """Assert `port` is bound by process/pgid AND every binding is strict loopback."""
    sockets = (
        list_bound_sockets_for_pids([pid_or_pgid])
        if use_single_pid
        else list_bound_sockets_for_pgid(pid_or_pgid)
    )
    matching = [s for s in sockets if s.port == port and s.proto in protos]
    if not matching:
        raise SocketBindingError(
            f"No bound {protos} socket found on port {port} for pid/pgid {pid_or_pgid} "
            f"(observed sockets: {sockets})"
        )
    bad = [s for s in matching if not is_strict_loopback(s.ip)]
    if bad:
        raise SocketBindingError(
            f"Port {port} bound to non-loopback address(es): {bad}"
        )
    return matching


def assert_usb_only_bindings(pgid: int, ports: HostPorts, actual_ui_port: Optional[int] = None) -> None:
    """Assert control, UI, and media sockets are strictly bound to loopback in --usb-only mode."""
    ui_port = ports.ui_port if actual_ui_port is None else actual_ui_port
    assert_port_loopback_only(pgid, ports.control_port, protos=("tcp4", "tcp6"))
    assert_port_loopback_only(pgid, ui_port, protos=("tcp4", "tcp6"))
    sockets = list_bound_sockets_for_pgid(pgid)
    media_sockets = [s for s in sockets if s.port == ports.media_port]
    if not media_sockets:
        raise SocketBindingError(
            f"No media socket found on port {ports.media_port} for pgid {pgid}"
        )
    bad_media = [s for s in media_sockets if not is_strict_loopback(s.ip)]
    if bad_media:
        raise SocketBindingError(
            f"Media port {ports.media_port} bound to non-loopback in --usb-only mode: {bad_media}"
        )


# ---------------------------------------------------------------------------
# Subprocess Isolation, Ring-Buffer Log Readers & Hygiene (`HostProcess`)
# ---------------------------------------------------------------------------

_ACTIVE_HOSTS: set["HostProcess"] = set()
_ACTIVE_LOCK = threading.Lock()


def cleanup_all_active_hosts() -> int:
    """Stop any remaining HostProcess instances; returns count that had to be reaped."""
    with _ACTIVE_LOCK:
        stragglers = list(_ACTIVE_HOSTS)
    reaped = 0
    for h in stragglers:
        try:
            if h.is_running():
                reaped += 1
            h.stop()
        except Exception:  # noqa: BLE001
            pass
    return reaped


atexit.register(cleanup_all_active_hosts)


@dataclasses.dataclass(frozen=True)
class OneShotResult:
    cmd: list[str]
    returncode: int
    stdout: str
    stderr: str
    duration_ms: float


def _force_kill_pgid(
    pgid: int,
    proc: Optional[subprocess.Popen[bytes]] = None,
    wait_sec: float = 3.0,
) -> None:
    """Unconditionally SIGKILL an entire process group, reap leader, and sweep grandchildren."""
    try:
        os.killpg(pgid, signal.SIGKILL)
    except ProcessLookupError:
        pass
    if proc is not None:
        try:
            proc.wait(timeout=wait_sec)
        except (subprocess.TimeoutExpired, BaseException):
            pass
        for stream in (proc.stdout, proc.stderr):
            if stream is not None:
                try:
                    stream.close()
                except OSError:
                    pass
    for _ in range(10):
        try:
            os.killpg(pgid, 0)
        except ProcessLookupError:
            break
        try:
            os.killpg(pgid, signal.SIGKILL)
        except ProcessLookupError:
            break
        time.sleep(0.02)


def run_host_oneshot(
    binary: Path,
    args: list[str],
    *,
    timeout: float = 15.0,
    env_overrides: Optional[dict[str, str]] = None,
    cwd: Path = REPO_ROOT,
) -> OneShotResult:
    """Run a one-shot CLI invocation (`--version`, `--preflight`) with process-group cleanup."""
    env = os.environ.copy()
    if "DISPLAY" not in env and Path("/tmp/.X11-unix/X99").exists():
        env["DISPLAY"] = ":99"
    env.setdefault("RUST_BACKTRACE", "1")
    if env_overrides:
        env.update(env_overrides)

    cmd = [str(binary), *args]
    t0 = time.monotonic()
    proc = subprocess.Popen(
        cmd,
        cwd=str(cwd),
        env=env,
        stdin=subprocess.DEVNULL,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        start_new_session=True,
        close_fds=True,
    )
    try:
        out_b, err_b = proc.communicate(timeout=timeout)
    except subprocess.TimeoutExpired as exc:
        _force_kill_pgid(proc.pid, proc, wait_sec=3.0)
        raise HostStartupError(
            f"One-shot command timed out after {timeout:.1f}s: {' '.join(cmd)}"
        ) from exc
    except BaseException:
        _force_kill_pgid(proc.pid, proc, wait_sec=3.0)
        raise
    dur_ms = (time.monotonic() - t0) * 1000.0
    return OneShotResult(
        cmd=cmd,
        returncode=proc.returncode,
        stdout=out_b.decode("utf-8", errors="replace"),
        stderr=err_b.decode("utf-8", errors="replace"),
        duration_ms=dur_ms,
    )


class HostProcess:
    """Context-managed `screenlink-host` daemon with bounded log capture & clean teardown."""

    def __init__(
        self,
        binary: Path,
        ports: HostPorts,
        *,
        pin: Optional[str] = "123456",
        headless: bool = True,
        usb_only: bool = False,
        bind: Optional[str] = None,
        display: Optional[str] = "xvfb",
        extra_args: Optional[list[str]] = None,
        env_overrides: Optional[dict[str, str]] = None,
        startup_timeout: float = 12.0,
        allow_ui_port_fallback: bool = False,
        skip_control_port_check: bool = False,
        cwd: Path = REPO_ROOT,
    ) -> None:
        self.binary = Path(binary)
        self.ports = ports
        self.pin = pin
        self.headless = headless
        self.usb_only = usb_only
        self.bind = bind
        self.display = display
        self.extra_args = list(extra_args or [])
        self.env_overrides = dict(env_overrides or {})
        self.startup_timeout = startup_timeout
        self.allow_ui_port_fallback = allow_ui_port_fallback
        self.skip_control_port_check = skip_control_port_check
        self.cwd = cwd

        self.cmd: list[str] = self._build_cmd()
        self.proc: Optional[subprocess.Popen[bytes]] = None
        self.pgid: Optional[int] = None
        self.actual_ui_port: int = ports.ui_port
        self.initial_status: Optional[dict[str, Any]] = None

        self._stdout_buf: collections.deque[str] = collections.deque(maxlen=2000)
        self._stderr_buf: collections.deque[str] = collections.deque(maxlen=2000)
        self._log_lock = threading.Lock()
        self._threads: list[threading.Thread] = []

    def _build_cmd(self) -> list[str]:
        cmd = [
            str(self.binary),
            "--control-port",
            str(self.ports.control_port),
            "--media-port",
            str(self.ports.media_port),
            "--ui-port",
            str(self.ports.ui_port),
        ]
        if self.headless:
            cmd.append("--headless")
        if self.usb_only:
            cmd.append("--usb-only")
        elif self.bind is not None:
            cmd.extend(["--bind", self.bind])
        if self.pin is not None:
            cmd.extend(["--pin", self.pin])
        if self.display is not None:
            cmd.extend(["--display", self.display])
        cmd.extend(self.extra_args)
        return cmd

    def _reader_loop(self, stream: Any, buf: collections.deque[str]) -> None:
        try:
            for raw_line in iter(stream.readline, b""):
                line = raw_line.decode("utf-8", errors="replace").rstrip("\r\n")
                if len(line) > 4096:
                    line = line[:4096] + "...[truncated]"
                with self._log_lock:
                    buf.append(line)
        except OSError:
            pass

    def stdout_lines(self) -> list[str]:
        with self._log_lock:
            return list(self._stdout_buf)

    def stderr_lines(self) -> list[str]:
        with self._log_lock:
            return list(self._stderr_buf)

    def diagnostic_dump(self, tail: int = 60) -> str:
        rc = self.proc.poll() if self.proc is not None else None
        out_tail = "\n".join(self.stdout_lines()[-tail:])
        err_tail = "\n".join(self.stderr_lines()[-tail:])
        return (
            f"cmd={' '.join(self.cmd)}\n"
            f"pid={self.proc.pid if self.proc else None} pgid={self.pgid} rc={rc} "
            f"ui_port={self.actual_ui_port}\n"
            f"--- stdout (last {tail}) ---\n{out_tail}\n"
            f"--- stderr (last {tail}) ---\n{err_tail}"
        )

    def is_running(self) -> bool:
        return self.proc is not None and self.proc.poll() is None

    def _discover_candidate_ui_ports(self) -> list[int]:
        if not self.allow_ui_port_fallback:
            return [self.ports.ui_port]
        candidates: list[int] = []
        # 1. Scan logs for http://127.0.0.1:<port>
        text = "\n".join(self.stdout_lines() + self.stderr_lines())
        for m in re.finditer(r"https?://(?:127\.0\.0\.1|localhost):(\d+)", text):
            p = int(m.group(1))
            if p != self.ports.ui_port and p not in candidates:
                candidates.append(p)
        # 2. Scan /proc/net/tcp for listening loopback ports owned by pgid
        if self.pgid is not None:
            for s in list_bound_sockets_for_pgid(self.pgid):
                if (
                    s.proto in ("tcp4", "tcp6")
                    and is_strict_loopback(s.ip)
                    and s.port not in (self.ports.control_port, self.ports.media_port, self.ports.ui_port)
                    and s.port not in candidates
                ):
                    candidates.append(s.port)
        return candidates

    def _control_port_listening(self) -> bool:
        if self.skip_control_port_check or self.pgid is None:
            return True
        for s in list_bound_sockets_for_pgid(self.pgid):
            if s.proto in ("tcp4", "tcp6") and s.port == self.ports.control_port:
                return True
        return False

    def start(self) -> "HostProcess":
        env = os.environ.copy()
        if "DISPLAY" not in env and Path("/tmp/.X11-unix/X99").exists():
            env["DISPLAY"] = ":99"
        env.setdefault("RUST_BACKTRACE", "1")
        env.update(self.env_overrides)

        try:
            self.proc = subprocess.Popen(
                self.cmd,
                cwd=str(self.cwd),
                env=env,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                start_new_session=True,
                close_fds=True,
            )
        except OSError as exc:
            raise HostStartupError(f"Failed to spawn {' '.join(self.cmd)}: {exc}") from exc

        self.pgid = self.proc.pid
        with _ACTIVE_LOCK:
            _ACTIVE_HOSTS.add(self)

        assert self.proc.stdout is not None and self.proc.stderr is not None
        t_out = threading.Thread(
            target=self._reader_loop, args=(self.proc.stdout, self._stdout_buf), daemon=True
        )
        t_err = threading.Thread(
            target=self._reader_loop, args=(self.proc.stderr, self._stderr_buf), daemon=True
        )
        t_out.start()
        t_err.start()
        self._threads = [t_out, t_err]

        deadline = time.monotonic() + self.startup_timeout
        last_err = "readiness probe not attempted"
        try:
            while time.monotonic() < deadline:
                rc = self.proc.poll()
                if rc is not None:
                    time.sleep(0.1)
                    raise HostStartupError(
                        f"screenlink-host exited early with code {rc}\n{self.diagnostic_dump()}"
                    )
                for cand_port in self._discover_candidate_ui_ports():
                    api = ws_client.HostApiClient(cand_port, timeout=1.0)
                    try:
                        status = api.get_status()
                    except Exception as exc:  # noqa: BLE001
                        last_err = f"port {cand_port}: {exc}"
                        continue
                    if not self._control_port_listening():
                        last_err = f"UI ready on {cand_port} but control_port {self.ports.control_port} not listening yet"
                        continue
                    self.actual_ui_port = cand_port
                    self.initial_status = status
                    return self
                time.sleep(0.05)

            raise HostStartupError(
                f"screenlink-host did not become ready within {self.startup_timeout:.1f}s "
                f"(last error: {last_err})\n{self.diagnostic_dump()}"
            )
        except BaseException:
            self.stop()
            raise

    def stop(self, grace_sec: float = 3.0) -> Optional[int]:
        rc: Optional[int] = None
        interrupted: Optional[BaseException] = None
        try:
            if self.proc is not None and self.pgid is not None:
                if self.proc.poll() is None:
                    try:
                        os.killpg(self.pgid, signal.SIGTERM)
                    except ProcessLookupError:
                        pass
                    try:
                        self.proc.wait(timeout=grace_sec)
                    except subprocess.TimeoutExpired:
                        _force_kill_pgid(self.pgid, self.proc, wait_sec=3.0)
                    except BaseException as exc:
                        interrupted = exc
                        _force_kill_pgid(self.pgid, self.proc, wait_sec=1.0)
                rc = self.proc.returncode
        except BaseException as exc:
            if interrupted is None:
                interrupted = exc
        finally:
            if self.proc is not None and self.pgid is not None:
                # Guarantee SIGKILL + reap + grandchild extinction BEFORE discarding from _ACTIVE_HOSTS
                if self.proc.poll() is None:
                    _force_kill_pgid(self.pgid, self.proc, wait_sec=1.0)
                else:
                    try:
                        os.killpg(self.pgid, 0)
                        _force_kill_pgid(self.pgid, self.proc, wait_sec=1.0)
                    except ProcessLookupError:
                        pass
                rc = self.proc.returncode
                for t in self._threads:
                    try:
                        t.join(timeout=1.0)
                    except BaseException:
                        pass
                for s in (self.proc.stdout, self.proc.stderr):
                    if s is not None:
                        try:
                            s.close()
                        except OSError:
                            pass
            with _ACTIVE_LOCK:
                _ACTIVE_HOSTS.discard(self)
        if interrupted is not None:
            raise interrupted
        return rc

    def api(self, timeout: float = 5.0) -> ws_client.HostApiClient:
        return ws_client.HostApiClient(self.actual_ui_port, timeout=timeout)

    def ws(self, timeout: float = 5.0) -> ws_client.WebSocketClient:
        return ws_client.WebSocketClient(self.actual_ui_port, timeout=timeout)

    def client(
        self,
        *,
        timeout: float = 5.0,
        crypto_profile: Optional[crypto.CryptoProfile] = None,
    ) -> protocol.ScreenLinkClient:
        prof = crypto_profile or crypto.CryptoProfile.load_from_public_spec(self.cwd)
        return protocol.ScreenLinkClient(
            host="127.0.0.1",
            control_port=self.ports.control_port,
            media_port=self.ports.media_port,
            timeout=timeout,
            crypto_profile=prof,
        )

    def __enter__(self) -> "HostProcess":
        return self.start()

    def __exit__(self, exc_type: Any, exc_val: Any, exc_tb: Any) -> None:
        self.stop()


# ---------------------------------------------------------------------------
# Xvfb & X11 Cursor Verification Helper
# ---------------------------------------------------------------------------


class XvfbHelper:
    """Wrapper around Xvfb / xdotool / xrandr for live Linux capture & input tests."""

    def __init__(self, display: Optional[str] = None) -> None:
        self.display = display or os.environ.get("DISPLAY") or ":99"

    def _env(self) -> dict[str, str]:
        env = os.environ.copy()
        env["DISPLAY"] = self.display
        return env

    def is_available(self) -> bool:
        m = re.match(r"^:(\d+)", self.display)
        if not m:
            return False
        sock_path = Path(f"/tmp/.X11-unix/X{m.group(1)}")
        return sock_path.exists()

    def get_geometry(self) -> tuple[int, int]:
        if not self.is_available():
            raise E2EFailure(f"Xvfb display {self.display} is not available")
        if shutil.which("xdotool"):
            res = subprocess.run(
                ["xdotool", "getdisplaygeometry"],
                env=self._env(),
                capture_output=True,
                text=True,
                timeout=5.0,
            )
            if res.returncode == 0:
                parts = res.stdout.strip().split()
                if len(parts) == 2:
                    return int(parts[0]), int(parts[1])
        res = subprocess.run(
            ["xrandr", "--query"],
            env=self._env(),
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        m = re.search(r"current\s+(\d+)\s+x\s+(\d+)", res.stdout)
        if m:
            return int(m.group(1)), int(m.group(2))
        raise E2EFailure(f"Unable to query display geometry on {self.display}")

    def get_mouse_location(self) -> tuple[int, int]:
        res = subprocess.run(
            ["xdotool", "getmouselocation", "--shell"],
            env=self._env(),
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        if res.returncode != 0:
            raise E2EFailure(f"xdotool getmouselocation failed: {res.stderr}")
        vals: dict[str, int] = {}
        for line in res.stdout.splitlines():
            if "=" in line:
                k, v = line.split("=", 1)
                if k in ("X", "Y"):
                    vals[k] = int(v)
        if "X" not in vals or "Y" not in vals:
            raise E2EFailure(f"Unexpected xdotool output: {res.stdout!r}")
        return vals["X"], vals["Y"]

    def move_mouse(self, x: int, y: int) -> None:
        res = subprocess.run(
            ["xdotool", "mousemove", str(x), str(y)],
            env=self._env(),
            capture_output=True,
            text=True,
            timeout=5.0,
        )
        if res.returncode != 0:
            raise E2EFailure(f"xdotool mousemove failed: {res.stderr}")

    def mutate_screen(self, color: str = "#2266aa") -> None:
        """Mutate Xvfb display pixels (xsetroot if present, else cursor sweep)."""
        if shutil.which("xsetroot"):
            subprocess.run(
                ["xsetroot", "-solid", color],
                env=self._env(),
                capture_output=True,
                timeout=3.0,
            )
        if shutil.which("xdotool"):
            w, h = self.get_geometry()
            self.move_mouse(min(w - 10, 100 + (hash(color) % 400)), min(h - 10, 100 + (hash(color) % 300)))


# ---------------------------------------------------------------------------
# Android Gradle, JUnit XML & aapt2 APK Inspector
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class JUnitTestCase:
    classname: str
    name: str
    status: str  # "PASS" | "FAIL" | "ERROR" | "SKIPPED"


@dataclasses.dataclass(frozen=True)
class JUnitSuiteSummary:
    total: int
    failures: int
    errors: int
    skipped: int
    cases: tuple[JUnitTestCase, ...]
    xml_files: tuple[Path, ...]


@dataclasses.dataclass(frozen=True)
class ApkBadging:
    apk_path: Path
    size_bytes: int
    package_name: str
    version_code: str
    version_name: str
    min_sdk: int
    target_sdk: int
    permissions: frozenset[str]
    labels: dict[str, str]
    launchable_activities: tuple[str, ...]
    native_abis: tuple[str, ...]
    raw_output: str


@dataclasses.dataclass(frozen=True)
class AndroidBuildResult:
    apk_path: Path
    apk_size: int
    junit: JUnitSuiteSummary
    stdout: str
    stderr: str
    duration_ms: float


class AndroidHelper:
    """In-process session-cached Android Gradle + JUnit + aapt2 verifier (never persisted)."""

    def __init__(self, repo_root: Path = REPO_ROOT) -> None:
        self.repo_root = repo_root
        self.android_dir = repo_root / "android"
        self.gradlew = self.android_dir / "gradlew"
        self.debug_apk = (
            self.android_dir / "app" / "build" / "outputs" / "apk" / "debug" / "app-debug.apk"
        )
        self.junit_dir = (
            self.android_dir / "app" / "build" / "test-results" / "testDebugUnitTest"
        )
        self._cached_result: Optional[AndroidBuildResult] = None
        self._cached_error: Optional[Exception] = None
        self._cached_badging: Optional[ApkBadging] = None
        self._lock = threading.Lock()

    def find_aapt2(self) -> Path:
        preferred = Path("/opt/android-sdk/build-tools/35.0.0/aapt2")
        if _is_executable_file(preferred):
            return preferred
        sdk_root = Path(os.environ.get("ANDROID_HOME") or os.environ.get("ANDROID_SDK_ROOT") or "/opt/android-sdk")
        bt_dir = sdk_root / "build-tools"
        if bt_dir.is_dir():
            cands = sorted(bt_dir.glob("*/aapt2"), reverse=True)
            for c in cands:
                if _is_executable_file(c):
                    return c
        raise AndroidBuildError("aapt2 binary not found under /opt/android-sdk/build-tools")

    def _gradle_env(self) -> dict[str, str]:
        env = os.environ.copy()
        env.setdefault("ANDROID_HOME", "/opt/android-sdk")
        env.setdefault("ANDROID_SDK_ROOT", env["ANDROID_HOME"])
        if "JAVA_HOME" not in env and Path("/usr/lib/jvm/java-21-openjdk-amd64").is_dir():
            env["JAVA_HOME"] = "/usr/lib/jvm/java-21-openjdk-amd64"
        return env

    def parse_junit_reports(self) -> JUnitSuiteSummary:
        if not self.junit_dir.is_dir():
            raise AndroidBuildError(
                f"Android JUnit XML results directory missing: {self.junit_dir}"
            )
        xml_files = sorted(self.junit_dir.glob("TEST-*.xml"))
        if not xml_files:
            raise AndroidBuildError(f"Zero JUnit XML report files found in {self.junit_dir}")

        total = 0
        failures = 0
        errors = 0
        skipped = 0
        cases: list[JUnitTestCase] = []

        for xf in xml_files:
            try:
                tree = ET.parse(xf)
            except ET.ParseError as exc:
                raise AndroidBuildError(f"Malformed JUnit XML {xf}: {exc}") from exc
            root = tree.getroot()
            suites = [root] if root.tag == "testsuite" else list(root.findall(".//testsuite"))
            for suite in suites:
                for tc in suite.findall("testcase"):
                    total += 1
                    cls = tc.attrib.get("classname", "")
                    name = tc.attrib.get("name", "")
                    if tc.find("failure") is not None:
                        failures += 1
                        cases.append(JUnitTestCase(cls, name, "FAIL"))
                    elif tc.find("error") is not None:
                        errors += 1
                        cases.append(JUnitTestCase(cls, name, "ERROR"))
                    elif tc.find("skipped") is not None:
                        skipped += 1
                        cases.append(JUnitTestCase(cls, name, "SKIPPED"))
                    else:
                        cases.append(JUnitTestCase(cls, name, "PASS"))

        if total == 0:
            raise AndroidBuildError("Android JUnit reports contain 0 executed test cases")
        return JUnitSuiteSummary(
            total=total,
            failures=failures,
            errors=errors,
            skipped=skipped,
            cases=tuple(cases),
            xml_files=tuple(xml_files),
        )

    def ensure_verified_build(
        self,
        timeout: float = 300.0,
        force: bool = False,
    ) -> AndroidBuildResult:
        with self._lock:
            if not force:
                if self._cached_result is not None:
                    return self._cached_result
                if self._cached_error is not None:
                    raise self._cached_error

            try:
                if not self.android_dir.is_dir():
                    raise AndroidBuildError(f"Android project directory missing: {self.android_dir}")
                if not self.gradlew.is_file():
                    raise AndroidBuildError(f"Gradle wrapper missing: {self.gradlew}")
                if not os.access(self.gradlew, os.X_OK):
                    raise AndroidBuildError(f"Gradle wrapper is not executable: {self.gradlew}")

                cmd = [
                    str(self.gradlew),
                    ":app:testDebugUnitTest",
                    ":app:assembleDebug",
                    "--no-daemon",
                    "--console=plain",
                ]
                t0 = time.monotonic()
                proc = subprocess.Popen(
                    cmd,
                    cwd=str(self.android_dir),
                    env=self._gradle_env(),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                    close_fds=True,
                )
                try:
                    out_b, err_b = proc.communicate(timeout=timeout)
                except subprocess.TimeoutExpired as exc:
                    _force_kill_pgid(proc.pid, proc, wait_sec=3.0)
                    raise AndroidBuildError(
                        f"Gradle build/test timed out after {timeout:.0f}s"
                    ) from exc
                except BaseException:
                    _force_kill_pgid(proc.pid, proc, wait_sec=3.0)
                    raise

                dur_ms = (time.monotonic() - t0) * 1000.0
                stdout = out_b.decode("utf-8", errors="replace")
                stderr = err_b.decode("utf-8", errors="replace")
                if proc.returncode != 0:
                    tail = "\n".join((stdout + "\n" + stderr).splitlines()[-80:])
                    raise AndroidBuildError(
                        f"Gradle exited with code {proc.returncode}:\n{tail}"
                    )

                junit = self.parse_junit_reports()
                if junit.failures > 0 or junit.errors > 0 or junit.skipped > 0:
                    raise AndroidBuildError(
                        f"Android JUnit non-clean result: total={junit.total}, "
                        f"failures={junit.failures}, errors={junit.errors}, skipped={junit.skipped}"
                    )
                if not self.debug_apk.is_file():
                    raise AndroidBuildError(f"Expected debug APK missing: {self.debug_apk}")
                apk_size = self.debug_apk.stat().st_size
                if apk_size < 100_000:
                    raise AndroidBuildError(
                        f"Compiled debug APK suspiciously small ({apk_size} bytes): {self.debug_apk}"
                    )

                res = AndroidBuildResult(
                    apk_path=self.debug_apk,
                    apk_size=apk_size,
                    junit=junit,
                    stdout=stdout,
                    stderr=stderr,
                    duration_ms=dur_ms,
                )
                self._cached_result = res
                return res
            except Exception as exc:
                if not isinstance(exc, TestTimeoutError):
                    self._cached_error = exc
                raise

    def assert_junit_matches(
        self,
        patterns: Iterable[str],
        *,
        description: str,
        min_matches: int = 1,
    ) -> list[JUnitTestCase]:
        res = self.ensure_verified_build()
        regexes = [re.compile(p, re.IGNORECASE) for p in patterns]
        matched = [
            tc
            for tc in res.junit.cases
            if tc.status == "PASS"
            and any(r.search(f"{tc.classname}.{tc.name}") for r in regexes)
        ]
        if len(matched) < min_matches:
            sample = [f"{c.classname}.{c.name}" for c in res.junit.cases[:25]]
            raise AndroidBuildError(
                f"Expected >= {min_matches} passing Android JUnit test(s) for {description} "
                f"(patterns={list(patterns)}), found {len(matched)}. Sample cases: {sample}"
            )
        return matched

    def inspect_apk(self, apk_path: Optional[Path] = None) -> ApkBadging:
        target = apk_path or self.debug_apk
        if apk_path is None and self._cached_badging is not None and target.is_file():
            return self._cached_badging
        if not target.is_file():
            raise AndroidBuildError(f"APK file missing for aapt2 inspection: {target}")
        aapt2 = self.find_aapt2()
        res = subprocess.run(
            [str(aapt2), "dump", "badging", str(target)],
            capture_output=True,
            text=True,
            timeout=30.0,
        )
        if res.returncode != 0:
            raise AndroidBuildError(f"aapt2 dump badging failed: {res.stderr}")

        raw = res.stdout
        pkg = ""
        vcode = ""
        vname = ""
        m_pkg = re.search(
            r"package:\s+name='([^']+)'\s+versionCode='([^']*)'\s+versionName='([^']*)'",
            raw,
        )
        if m_pkg:
            pkg, vcode, vname = m_pkg.group(1), m_pkg.group(2), m_pkg.group(3)

        m_min = re.search(r"sdkVersion:'(\d+)'", raw)
        m_tgt = re.search(r"targetSdkVersion:'(\d+)'", raw)
        min_sdk = int(m_min.group(1)) if m_min else 0
        target_sdk = int(m_tgt.group(1)) if m_tgt else 0

        perms = frozenset(re.findall(r"uses-permission:\s+name='([^']+)'", raw))
        labels: dict[str, str] = {}
        for m_lbl in re.finditer(r"application-label(?:-[a-zA-Z0-9_]+)?:'([^']*)'", raw):
            key = m_lbl.group(0).split(":", 1)[0]
            labels[key] = m_lbl.group(1)
        activities = tuple(re.findall(r"launchable-activity:\s+name='([^']+)'", raw))
        abis = tuple(re.findall(r"native-code:\s+(.+)", raw))

        badging = ApkBadging(
            apk_path=target,
            size_bytes=target.stat().st_size,
            package_name=pkg,
            version_code=vcode,
            version_name=vname,
            min_sdk=min_sdk,
            target_sdk=target_sdk,
            permissions=perms,
            labels=labels,
            launchable_activities=activities,
            native_abis=abis,
            raw_output=raw,
        )
        if apk_path is None:
            self._cached_badging = badging
        return badging

    def dump_apk_configurations(self, apk_path: Optional[Path] = None) -> list[str]:
        target = apk_path or self.debug_apk
        if not target.is_file():
            raise AndroidBuildError(f"APK missing: {target}")
        aapt2 = self.find_aapt2()
        res = subprocess.run(
            [str(aapt2), "dump", "configurations", str(target)],
            capture_output=True,
            text=True,
            timeout=30.0,
        )
        if res.returncode != 0:
            raise AndroidBuildError(f"aapt2 dump configurations failed: {res.stderr}")
        return [ln.strip() for ln in res.stdout.splitlines() if ln.strip()]

    def dump_apk_xmltree(self, asset: str = "AndroidManifest.xml", apk_path: Optional[Path] = None) -> str:
        target = apk_path or self.debug_apk
        if not target.is_file():
            raise AndroidBuildError(f"APK missing: {target}")
        aapt2 = self.find_aapt2()
        res = subprocess.run(
            [str(aapt2), "dump", "xmltree", "--file", asset, str(target)],
            capture_output=True,
            text=True,
            timeout=30.0,
        )
        if res.returncode != 0:
            raise AndroidBuildError(f"aapt2 dump xmltree {asset} failed: {res.stderr}")
        return res.stdout

    def list_apk_entries(self, apk_path: Optional[Path] = None) -> list[str]:
        target = apk_path or self.debug_apk
        if not target.is_file():
            raise AndroidBuildError(f"APK missing: {target}")
        try:
            with zipfile.ZipFile(target, "r") as zf:
                return zf.namelist()
        except zipfile.BadZipFile as exc:
            raise AndroidBuildError(f"Corrupt APK zip archive {target}: {exc}") from exc


# ---------------------------------------------------------------------------
# Cargo Workspace Test Helper (Session-Cached for Hybrid Parity Tests)
# ---------------------------------------------------------------------------


class CargoHelper:
    """In-process session-cached `cargo test --workspace` helper for hybrid parity checks."""

    def __init__(self, repo_root: Path = REPO_ROOT) -> None:
        self.repo_root = repo_root
        self.host_dir = repo_root / "host"
        self._stdout: Optional[str] = None
        self._error: Optional[Exception] = None
        self._lock = threading.Lock()

    def ensure_workspace_tests_pass(self, timeout: float = 240.0) -> str:
        with self._lock:
            if self._stdout is not None:
                return self._stdout
            if self._error is not None:
                raise self._error
            try:
                cargo_toml = self.host_dir / "Cargo.toml"
                if not cargo_toml.is_file():
                    raise DeliverableContractError(f"Host workspace Cargo.toml missing: {cargo_toml}")
                proc = subprocess.Popen(
                    ["cargo", "test", "--workspace"],
                    cwd=str(self.host_dir),
                    stdin=subprocess.DEVNULL,
                    stdout=subprocess.PIPE,
                    stderr=subprocess.PIPE,
                    start_new_session=True,
                    close_fds=True,
                )
                try:
                    out_b, err_b = proc.communicate(timeout=timeout)
                except subprocess.TimeoutExpired as exc:
                    _force_kill_pgid(proc.pid, proc, wait_sec=3.0)
                    raise E2EFailure(f"cargo test --workspace timed out after {timeout:.0f}s") from exc
                except BaseException:
                    _force_kill_pgid(proc.pid, proc, wait_sec=3.0)
                    raise
                combined = (
                    out_b.decode("utf-8", errors="replace")
                    + "\n"
                    + err_b.decode("utf-8", errors="replace")
                )
                if proc.returncode != 0:
                    tail = "\n".join(combined.splitlines()[-60:])
                    raise E2EFailure(f"cargo test --workspace failed (rc={proc.returncode}):\n{tail}")
                passed_counts = [int(m.group(1)) for m in re.finditer(r"(\d+)\s+passed;", combined)]
                if sum(passed_counts) == 0:
                    raise E2EFailure("cargo test --workspace reported 0 passing tests")
                self._stdout = combined
                return combined
            except Exception as exc:
                if not isinstance(exc, TestTimeoutError):
                    self._error = exc
                raise


# ---------------------------------------------------------------------------
# Pure-Python Static Deliverable Validators (Scripts, YAML Workflows, Docs)
# ---------------------------------------------------------------------------


def check_shell_script(
    path: Path,
    required_patterns: Iterable[str] = (),
) -> str:
    """Validate shell script exists, has shebang, passes `bash -n`, and contains required markers."""
    if not path.is_file():
        raise DeliverableContractError(f"Missing shell script: {path}")
    text = path.read_text(encoding="utf-8")
    if len(text.strip()) < 40:
        raise DeliverableContractError(f"Shell script suspiciously empty: {path}")
    first_line = text.splitlines()[0] if text.splitlines() else ""
    if not first_line.startswith("#!"):
        raise DeliverableContractError(f"Shell script missing shebang (#!): {path}")

    res = subprocess.run(
        ["bash", "-n", str(path)],
        capture_output=True,
        text=True,
        timeout=10.0,
    )
    if res.returncode != 0:
        raise DeliverableContractError(f"bash -n syntax error in {path}: {res.stderr}")

    for pat in required_patterns:
        if not re.search(pat, text, re.IGNORECASE | re.MULTILINE):
            raise DeliverableContractError(
                f"Shell script {path.name} missing required pattern {pat!r}"
            )
    return text


def check_powershell_script(
    path: Path,
    required_patterns: Iterable[str] = (),
) -> str:
    """Pure-Python PowerShell structural & contract validator (zero `pwsh` dependency)."""
    if not path.is_file():
        raise DeliverableContractError(f"Missing PowerShell script: {path}")
    text = path.read_text(encoding="utf-8")
    if len(text.strip()) < 40:
        raise DeliverableContractError(f"PowerShell script suspiciously empty: {path}")

    # Balanced braces/parens/brackets outside comments and strings
    stack: list[tuple[str, int]] = []
    pairs = {"{": "}", "(": ")", "[": "]"}
    closing = {v: k for k, v in pairs.items()}
    in_single = False
    in_double = False
    in_block_comment = False
    in_line_comment = False
    line_no = 1
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        nxt = text[i + 1] if i + 1 < n else ""
        if ch == "\n":
            line_no += 1
            in_line_comment = False
            i += 1
            continue
        if in_line_comment:
            i += 1
            continue
        if in_block_comment:
            if ch == "#" and nxt == ">":
                in_block_comment = False
                i += 2
                continue
            i += 1
            continue
        if in_single:
            if ch == "'" and nxt == "'":
                i += 2
                continue
            if ch == "'":
                in_single = False
            i += 1
            continue
        if in_double:
            if ch == "`" and nxt:
                i += 2
                continue
            if ch == '"':
                in_double = False
            i += 1
            continue

        if ch == "<" and nxt == "#":
            in_block_comment = True
            i += 2
            continue
        if ch == "#":
            in_line_comment = True
            i += 1
            continue
        if ch == "'":
            in_single = True
            i += 1
            continue
        if ch == '"':
            in_double = True
            i += 1
            continue
        if ch in pairs:
            stack.append((ch, line_no))
        elif ch in closing:
            if not stack or stack[-1][0] != closing[ch]:
                raise DeliverableContractError(
                    f"Unbalanced PowerShell delimiter {ch!r} at {path.name}:{line_no}"
                )
            stack.pop()
        i += 1

    if in_single or in_double or in_block_comment:
        raise DeliverableContractError(f"Unterminated string or block comment in {path.name}")
    if stack:
        raise DeliverableContractError(
            f"Unclosed PowerShell delimiter {stack[-1][0]!r} opened at {path.name}:{stack[-1][1]}"
        )

    for pat in required_patterns:
        if not re.search(pat, text, re.IGNORECASE | re.MULTILINE):
            raise DeliverableContractError(
                f"PowerShell script {path.name} missing required pattern {pat!r}"
            )
    return text


def check_workflow_yaml(
    path: Path,
    required_patterns: Iterable[str] = (),
) -> tuple[str, list[str]]:
    """Pure-Python GitHub Actions workflow YAML structural & job validator."""
    if not path.is_file():
        raise DeliverableContractError(f"Missing GitHub Actions workflow: {path}")
    text = path.read_text(encoding="utf-8")
    lines = text.splitlines()
    if len(lines) < 10:
        raise DeliverableContractError(f"Workflow YAML too short: {path}")

    # Reject hard tabs in YAML indentation
    for idx, ln in enumerate(lines, start=1):
        stripped = ln.lstrip(" ")
        if stripped.startswith("\t"):
            raise DeliverableContractError(
                f"Illegal tab indentation in YAML {path.name}:{idx}"
            )

    # Verify top-level `on:` and `jobs:` keys exist
    top_keys: set[str] = set()
    jobs_start: Optional[int] = None
    for idx, ln in enumerate(lines):
        if not ln or ln.startswith("#") or ln.startswith(" "):
            continue
        m = re.match(r"^([A-Za-z0-9_-]+|\"on\"|'on')\s*:", ln)
        if m:
            key = m.group(1).strip("\"'")
            top_keys.add(key)
            if key == "jobs":
                jobs_start = idx

    if "on" not in top_keys:
        raise DeliverableContractError(f"Workflow {path.name} missing top-level 'on:' trigger")
    if "jobs" not in top_keys or jobs_start is None:
        raise DeliverableContractError(f"Workflow {path.name} missing top-level 'jobs:' mapping")

    # Extract job names (first indentation level under jobs:)
    job_names: list[str] = []
    job_indent: Optional[int] = None
    for ln in lines[jobs_start + 1 :]:
        if not ln.strip() or ln.lstrip().startswith("#"):
            continue
        indent = len(ln) - len(ln.lstrip(" "))
        if indent == 0:
            break
        if job_indent is None:
            job_indent = indent
        if indent == job_indent:
            m = re.match(r"^\s+([A-Za-z0-9_-]+)\s*:", ln)
            if m:
                job_names.append(m.group(1))

    if not job_names:
        raise DeliverableContractError(f"Workflow {path.name} defines 0 jobs under 'jobs:'")

    for pat in required_patterns:
        if not re.search(pat, text, re.IGNORECASE | re.MULTILINE):
            raise DeliverableContractError(
                f"Workflow {path.name} missing required pattern {pat!r}"
            )
    return text, job_names


def check_bilingual_doc(
    path: Path,
    *,
    min_bytes: int = 300,
    required_patterns: Iterable[str] = (),
) -> str:
    """Verify documentation file exists, is non-trivial, and contains authentic ES + EN text."""
    if not path.is_file():
        raise DeliverableContractError(f"Missing documentation file: {path}")
    text = path.read_text(encoding="utf-8")
    if len(text.encode("utf-8")) < min_bytes:
        raise DeliverableContractError(
            f"Documentation {path.name} too short ({len(text)} chars < {min_bytes})"
        )

    # Check authentic Spanish indicators
    es_hits = len(
        re.findall(
            r"\b(instalaci[oó]n|configuraci[oó]n|pantalla|tableta|conexi[oó]n|requisitos|"
            r"espa[nñ]ol|permisos|escritorio|gu[ií]a|puerto|dispositivo|latencia|inicio)\b",
            text,
            re.IGNORECASE,
        )
    )
    en_hits = len(
        re.findall(
            r"\b(installation|setup|display|tablet|connection|requirements|english|"
            r"permissions|desktop|guide|port|device|latency|quick\s*start|troubleshooting)\b",
            text,
            re.IGNORECASE,
        )
    )
    if es_hits < 3:
        raise DeliverableContractError(
            f"Documentation {path.name} lacks sufficient Spanish (ES) content (hits={es_hits})"
        )
    if en_hits < 3:
        raise DeliverableContractError(
            f"Documentation {path.name} lacks sufficient English (EN) content (hits={en_hits})"
        )

    for pat in required_patterns:
        if not re.search(pat, text, re.IGNORECASE | re.MULTILINE):
            raise DeliverableContractError(
                f"Documentation {path.name} missing required pattern {pat!r}"
            )
    return text


# ---------------------------------------------------------------------------
# Test Registry & Per-Test Execution Context
# ---------------------------------------------------------------------------


@dataclasses.dataclass(frozen=True)
class TestSpec:
    test_id: str
    name: str
    tier: int  # 0 = self-test, 1..4 = E2E tiers
    features: tuple[str, ...]
    mode: str  # "SELF_TEST" | "LIVE_HOST" | "ANDROID_BUILD_UNIT" | "DELIVERABLE_CONTRACT" | "HYBRID"
    fn: Callable[["TestContext"], None]
    default_timeout: float = 60.0


class TestContext:
    """Per-test isolated context passed to every test function."""

    def __init__(
        self,
        *,
        spec: TestSpec,
        repo_root: Path,
        tmp_dir: Path,
        ports: PortAllocator,
        android: AndroidHelper,
        cargo: CargoHelper,
        xvfb: XvfbHelper,
        host_bin_override: Optional[str],
        deadline: float,
    ) -> None:
        self.spec = spec
        self.repo_root = repo_root
        self.tmp_dir = tmp_dir
        self.ports = ports
        self.android = android
        self.cargo = cargo
        self.xvfb = xvfb
        self.host_bin_override = host_bin_override
        self.deadline = deadline
        self.notes: list[str] = []
        self.metrics: dict[str, Any] = {}

    def note(self, msg: str) -> None:
        self.notes.append(msg)

    def metric(self, key: str, value: Any) -> None:
        self.metrics[key] = value

    def remaining_timeout(self) -> float:
        return max(0.5, self.deadline - time.monotonic())

    def resolve_host_bin(self) -> Path:
        return resolve_host_binary(self.host_bin_override, repo_root=self.repo_root)

    def crypto_profile(self) -> crypto.CryptoProfile:
        return crypto.CryptoProfile.load_from_public_spec(self.repo_root)

    def screen_mutator(self) -> Optional[Callable[[int], None]]:
        """Return a periodic Xvfb screen-mutation callback for static-skip CaptureBackends."""
        if not self.xvfb.is_available():
            return None
        colors = ("#1a3355", "#55331a", "#1e5533", "#551e44", "#2c4466", "#445c1e")

        def _mutate(step: int) -> None:
            self.xvfb.mutate_screen(colors[step % len(colors)])

        return _mutate

    def start_host(
        self,
        *,
        pin: Optional[str] = "123456",
        headless: bool = True,
        usb_only: bool = False,
        bind: Optional[str] = None,
        display: Optional[str] = "xvfb",
        extra_args: Optional[list[str]] = None,
        env_overrides: Optional[dict[str, str]] = None,
        startup_timeout: float = 12.0,
        ports: Optional[HostPorts] = None,
        allow_ui_port_fallback: bool = False,
        skip_control_port_check: bool = False,
    ) -> HostProcess:
        binary = self.resolve_host_bin()
        allocated = ports or self.ports.allocate_host_ports(usb_only=usb_only)
        capped_startup = max(1.0, min(startup_timeout, self.remaining_timeout() - 1.5))
        return HostProcess(
            binary=binary,
            ports=allocated,
            pin=pin,
            headless=headless,
            usb_only=usb_only,
            bind=bind,
            display=display,
            extra_args=extra_args,
            env_overrides=env_overrides,
            startup_timeout=capped_startup,
            allow_ui_port_fallback=allow_ui_port_fallback,
            skip_control_port_check=skip_control_port_check,
            cwd=self.repo_root,
        )


class TestRegistry:
    """Ordered test specification registry with uniqueness & Feature ID validation."""

    def __init__(self) -> None:
        self._specs: list[TestSpec] = []
        self._by_id: dict[str, TestSpec] = {}

    def register(
        self,
        test_id: str,
        name: str,
        tier: int,
        features: Iterable[str],
        mode: str,
        default_timeout: float = 60.0,
    ) -> Callable[[Callable[[TestContext], None]], Callable[[TestContext], None]]:
        feat_tuple = tuple(features)
        if tier in (1, 2, 3, 4):
            unknown = [f for f in feat_tuple if f not in ALL_36_FEATURES]
            if unknown:
                raise ValueError(f"Test {test_id} references unknown Feature ID(s): {unknown}")

        def _decorator(fn: Callable[[TestContext], None]) -> Callable[[TestContext], None]:
            if test_id in self._by_id:
                raise ValueError(f"Duplicate test_id registered: {test_id}")
            spec = TestSpec(
                test_id=test_id,
                name=name,
                tier=tier,
                features=feat_tuple,
                mode=mode,
                fn=fn,
                default_timeout=default_timeout,
            )
            self._specs.append(spec)
            self._by_id[test_id] = spec
            return fn

        return _decorator

    def specs(self, tier: Optional[int] = None) -> list[TestSpec]:
        if tier is None:
            return list(self._specs)
        return [s for s in self._specs if s.tier == tier]
