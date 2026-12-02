#!/usr/bin/env python3
"""M12.7 installed-system acceptance helpers.

The script talks to the real HTTPS panel, the real public writer socket and
the web process selected by systemd.  It deliberately uses only the standard
library so it can run on a clean Ubuntu stand with python3 and the test CA.

Subcommands:
    conflict  B07: concurrent writer/panel write, stale web request and the
              applied-to-SSE delivery time.
    load      B11: bounded web sessions, SSE streams, API latency and web
              process RSS/FD usage.
"""

from __future__ import annotations

import argparse
import http.client
import json
import os
import queue
import re
import socket
import ssl
import statistics
import subprocess
import sys
import threading
import time
from pathlib import Path
from typing import Callable, Iterable, Iterator
from urllib.parse import urlencode, urlsplit

CSRF_RE = re.compile(r'name="csrf" value="([^"]+)"')
LOGIN_COOKIE = "__Host-angara_login"
SESSION_COOKIE = "__Host-angara_session"
SSE_QUEUE_LIMIT = 256


class AcceptanceError(RuntimeError):
    """A failed acceptance assertion."""


def require(condition: bool, message: str) -> None:
    if not condition:
        raise AcceptanceError(message)


def cookie_values(headers: Iterable[str]) -> dict[str, str]:
    values: dict[str, str] = {}
    for header in headers:
        first = header.split(";", 1)[0]
        if "=" not in first:
            continue
        name, value = first.split("=", 1)
        values[name.strip()] = value
    return values


class WebClient:
    """One HTTPS panel session with a reusable connection."""

    def __init__(
        self,
        base_url: str,
        ca: Path,
        username: str,
        password: str,
        timeout: float = 10.0,
    ) -> None:
        parsed = urlsplit(base_url)
        require(parsed.scheme == "https", "web base URL must use https")
        require(parsed.hostname is not None, "web base URL has no host")
        self.host = parsed.hostname
        self.port = parsed.port or 443
        self.origin = f"https://{self.host}:{self.port}"
        self.context = ssl.create_default_context(cafile=str(ca))
        self.timeout = timeout
        self.username = username
        self.password = password
        self.session: str | None = None
        self.csrf: str | None = None
        self.connection: http.client.HTTPSConnection | None = None

    def _new_connection(self) -> http.client.HTTPSConnection:
        return http.client.HTTPSConnection(
            self.host,
            self.port,
            context=self.context,
            timeout=self.timeout,
        )

    def _connection(self) -> http.client.HTTPSConnection:
        if self.connection is None:
            self.connection = self._new_connection()
        return self.connection

    def close(self) -> None:
        if self.connection is not None:
            self.connection.close()
            self.connection = None

    def _request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
        *,
        connection: http.client.HTTPSConnection | None = None,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        conn = connection or self._connection()
        request_headers = {"Connection": "keep-alive"}
        if headers:
            request_headers.update(headers)
        try:
            conn.request(method, path, body=body, headers=request_headers)
            response = conn.getresponse()
            data = response.read()
            return response.status, response.getheaders(), data
        except (ConnectionError, OSError, http.client.HTTPException):
            if connection is None:
                self.close()
            raise

    def login(self) -> None:
        status, headers, page = self._request("GET", "/login")
        require(status == 200, f"login page returned {status}")
        text = page.decode("utf-8", "replace")
        match = CSRF_RE.search(text)
        require(match is not None, "login page has no CSRF token")
        login_cookies = cookie_values(
            value for name, value in headers if name.lower() == "set-cookie"
        )
        login_value = login_cookies.get(LOGIN_COOKIE)
        require(login_value is not None, "login page has no login cookie")
        form = urlencode(
            {
                "csrf": match.group(1),
                "username": self.username,
                "password": self.password,
            }
        ).encode()
        status, headers, _ = self._request(
            "POST",
            "/login",
            body=form,
            headers={
                "Origin": self.origin,
                "Content-Type": "application/x-www-form-urlencoded",
                f"Cookie": f"{LOGIN_COOKIE}={login_value}",
            },
        )
        require(status == 303, f"login returned {status}, expected 303")
        cookies = cookie_values(
            value for name, value in headers if name.lower() == "set-cookie"
        )
        session = cookies.get(SESSION_COOKIE)
        require(session is not None, "login response has no session cookie")
        self.session = session
        status, _, body = self._request(
            "GET",
            "/api/session",
            headers={"Cookie": f"{SESSION_COOKIE}={session}"},
        )
        require(status == 200, f"/api/session returned {status}")
        value = json.loads(body)
        csrf = value.get("csrf")
        require(isinstance(csrf, str) and csrf, "/api/session has no CSRF token")
        self.csrf = csrf

    def request(
        self,
        method: str,
        path: str,
        body: bytes | None = None,
        headers: dict[str, str] | None = None,
    ) -> tuple[int, list[tuple[str, str]], bytes]:
        request_headers = {"Cookie": f"{SESSION_COOKIE}={self.session}"}
        if headers:
            request_headers.update(headers)
        return self._request(method, path, body=body, headers=request_headers)

    def get(self, path: str) -> tuple[int, list[tuple[str, str]], bytes]:
        return self.request("GET", path)

    def get_json(self, path: str) -> tuple[int, object, bytes]:
        status, headers, body = self.get(path)
        try:
            value = json.loads(body)
        except json.JSONDecodeError:
            value = None
        return status, value, body

    def post_json(self, path: str, value: object) -> tuple[int, object, bytes]:
        body = json.dumps(value, separators=(",", ":")).encode()
        status, _, raw = self.request(
            "POST",
            path,
            body=body,
            headers={
                "Origin": self.origin,
                "Content-Type": "application/json",
                "X-CSRF-Token": self.csrf or "",
            },
        )
        try:
            decoded = json.loads(raw)
        except json.JSONDecodeError:
            decoded = None
        return status, decoded, raw

    def open_sse(self) -> "SSEStream":
        # The panel sends a heartbeat every 15 s; the SSE connection must not
        # inherit the short request timeout and disconnect between beats.
        connection = http.client.HTTPSConnection(
            self.host,
            self.port,
            context=self.context,
            timeout=max(self.timeout, 60.0),
        )
        connection.request(
            "GET",
            "/api/events",
            headers={
                "Accept": "text/event-stream",
                "Cache-Control": "no-store",
                "Cookie": f"{SESSION_COOKIE}={self.session}",
            },
        )
        response = connection.getresponse()
        require(response.status == 200, f"SSE returned {response.status}")
        return SSEStream(connection, response)


class SSEStream:
    def __init__(
        self,
        connection: http.client.HTTPSConnection,
        response: http.client.HTTPResponse,
    ) -> None:
        self.connection = connection
        self.response = response

    def events(self) -> Iterator[dict[str, object]]:
        event: dict[str, str] = {}
        while True:
            line = self.response.readline()
            if not line:
                return
            text = line.decode("utf-8", "replace").rstrip("\r\n")
            if not text:
                data = event.get("data")
                if data:
                    try:
                        value = json.loads(data)
                    except json.JSONDecodeError:
                        value = None
                    if isinstance(value, dict):
                        yield value
                event = {}
                continue
            if text.startswith(":"):
                continue
            name, separator, value = text.partition(":")
            if separator:
                event[name] = value.lstrip()

    def close(self) -> None:
        try:
            self.response.close()
        finally:
            self.connection.close()


class ControlClient:
    """Minimal JSONL client for the public writer socket (TUI transport)."""

    def __init__(self, path: Path) -> None:
        self.path = path
        self.next_id = 1

    def request(self, op: str, payload: dict[str, object] | None = None) -> dict[str, object]:
        request: dict[str, object] = {"v": 1, "id": self.next_id, "op": op}
        self.next_id += 1
        if payload:
            request.update(payload)
        with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
            sock.settimeout(15)
            sock.connect(str(self.path))
            sock.sendall(json.dumps(request, separators=(",", ":")).encode() + b"\n")
            data = b""
            while b"\n" not in data:
                chunk = sock.recv(65536)
                if not chunk:
                    break
                data += chunk
        require(b"\n" in data, f"control response for {op} is incomplete")
        response = json.loads(data.split(b"\n", 1)[0])
        require(response.get("ok") is True, f"control {op} failed: {response}")
        return response


def snapshot(control: ControlClient) -> dict[str, object]:
    response = control.request("snapshot")
    result = response.get("result")
    require(isinstance(result, dict), "snapshot result is not an object")
    return result


def applied_version(control: ControlClient, op: str, payload: dict[str, object]) -> str:
    response = control.request(op, payload)
    result = response.get("result")
    require(isinstance(result, dict), f"{op} result is not an object")
    require(result.get("state") == "applied", f"{op} state is {result.get('state')}")
    require(result.get("applied") is True, f"{op} did not confirm apply")
    version = result.get("version")
    require(isinstance(version, str) and version, f"{op} has no version")
    return version


def wait_event(
    events: "queue.Queue[tuple[float, dict[str, object]]]",
    predicate: Callable[[dict[str, object]], bool],
    timeout: float,
) -> tuple[float, dict[str, object]]:
    deadline = time.monotonic() + timeout
    while True:
        remaining = deadline - time.monotonic()
        require(remaining > 0, "timed out waiting for a writer event")
        try:
            received, event = events.get(timeout=remaining)
        except queue.Empty:
            raise AcceptanceError("timed out waiting for a writer event") from None
        if predicate(event):
            return received, event


def drain_events(events: "queue.Queue[tuple[float, dict[str, object]]]") -> None:
    while True:
        try:
            events.get_nowait()
        except queue.Empty:
            return


def sse_stream_reader(
    stream: SSEStream,
    events: "queue.Queue[tuple[float, dict[str, object]]]",
    stop: threading.Event,
) -> None:
    try:
        for event in stream.events():
            if stop.is_set():
                break
            if events.qsize() < SSE_QUEUE_LIMIT:
                events.put((time.monotonic(), event))
    except Exception:  # noqa: BLE001 - closed stream/race is not a result
        pass
    finally:
        stream.close()


def require_active_user(client: WebClient, username: str) -> None:
    status, value, _ = client.get_json("/api/users?limit=100")
    require(status == 200 and isinstance(value, dict), "cannot list proxy users")
    users = value.get("users")
    require(isinstance(users, list), "proxy users response is not a list")
    target = next(
        (
            user
            for user in users
            if isinstance(user, dict) and user.get("username") == username
        ),
        None,
    )
    require(target is not None, f"proxy user does not exist: {username}")
    require(
        target.get("block") == "active",
        f"refusing to use blocked proxy user: {username}",
    )


def run_first_user(args: argparse.Namespace) -> int:
    require(args.password, "--password is required for first-user")
    client = WebClient(args.base_url, Path(args.ca), args.username, args.password)
    client.login()
    status, value, _ = client.get_json("/api/users?limit=100")
    client.close()
    require(status == 200 and isinstance(value, dict), "cannot list proxy users")
    users = value.get("users")
    require(isinstance(users, list), "proxy users response is not a list")
    for user in users:
        if isinstance(user, dict) and user.get("block") == "active":
            username = user.get("username")
            if isinstance(username, str) and username:
                print(username)
                return 0
    raise AcceptanceError("no active proxy user is available")


def run_conflict(args: argparse.Namespace) -> int:
    require(args.password, "--password is required for conflict")
    client = WebClient(args.base_url, Path(args.ca), args.username, args.password)
    client.login()
    require_active_user(client, args.target)
    control = ControlClient(Path(args.control_socket))
    events: queue.Queue[tuple[float, dict[str, object]]] = queue.Queue()
    stop = threading.Event()
    stream = client.open_sse()
    reader = threading.Thread(
        target=sse_stream_reader,
        args=(stream, events, stop),
        daemon=True,
    )
    reader.start()
    request_samples: list[float] = []
    applied = 0
    current_version = ""
    dirty = False
    cleanup_error: Exception | None = None
    try:
        drain_events(events)

        for sample in range(args.samples):
            current = snapshot(control)
            version = current.get("users_version")
            require(isinstance(version, str) and version, "snapshot has no users_version")
            started = time.monotonic()
            current_version = applied_version(
                control,
                "block.set",
                {
                    "username": args.target,
                    "permanent": True,
                    "expected_version": version,
                },
            )
            dirty = True
            received, event = wait_event(
                events,
                lambda value: value.get("kind") == "users_saved"
                and value.get("username") == args.target
                and value.get("users_version") == current_version,
                args.event_timeout,
            )
            request_samples.append(max(0.0, (received - started) * 1000.0))
            applied += 1
            clear_version = applied_version(
                control,
                "block.clear",
                {"username": args.target, "expected_version": current_version},
            )
            dirty = False
            wait_event(
                events,
                lambda value: value.get("kind") == "users_saved"
                and value.get("username") == args.target
                and value.get("users_version") == clear_version,
                args.event_timeout,
            )
            drain_events(events)

        # A panel request built from the pre-TUI version must be a conflict,
        # not a second applied write.
        current = snapshot(control)
        stale_version = current.get("users_version")
        require(isinstance(stale_version, str) and stale_version, "snapshot has no users_version")
        current_version = applied_version(
            control,
            "block.set",
            {
                "username": args.target,
                "permanent": True,
                "expected_version": stale_version,
            },
        )
        dirty = True
        status, value, raw = client.post_json(
            "/api/blocks",
            {
                "username": args.target,
                "permanent": True,
                "expected_version": stale_version,
            },
        )
        require(status == 409, f"stale panel write returned {status}, expected 409")
        require(isinstance(value, dict), "stale panel response is not JSON")
        require(value.get("code") == "conflict", f"stale panel code is {value.get('code')}")
        text = raw.decode("utf-8", "replace")
        require("argon2" not in text.lower(), "stale panel response leaked a PHC")
        require(args.password not in text, "stale panel response leaked the password")
        applied_version(
            control,
            "block.clear",
            {"username": args.target, "expected_version": current_version},
        )
        dirty = False
    finally:
        if dirty:
            try:
                current = snapshot(control)
                version = current.get("users_version")
                require(isinstance(version, str) and version, "snapshot has no users_version")
                control.request(
                    "block.clear",
                    {"username": args.target, "expected_version": version},
                )
            except Exception as error:  # noqa: BLE001 - reported after cleanup
                cleanup_error = error
        stop.set()
        stream.close()
        reader.join(timeout=5)
        client.close()

    if cleanup_error is not None:
        raise AcceptanceError(
            f"cannot restore proxy user {args.target}: {cleanup_error}"
        )

    request_p95 = percentile(request_samples, 0.95)
    report = {
        "result": "pass" if applied == args.samples and request_p95 <= args.max_p95_ms else "fail",
        "kind": "B07",
        "samples": args.samples,
        "applied": applied,
        "target": args.target,
        "request_to_event_ms": {
            "p50": round(statistics.median(request_samples), 3),
            "p95": round(request_p95, 3),
            "max": round(max(request_samples), 3),
        },
        "max_p95_ms": args.max_p95_ms,
        "stale_write_status": status,
        "stale_write_code": value.get("code") if isinstance(value, dict) else None,
    }
    write_report(args.report, report)
    print(json.dumps(report, indent=2))
    return 0 if report["result"] == "pass" else 1


def read_process(pid: int) -> dict[str, int] | None:
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8")
        fds = len(os.listdir(f"/proc/{pid}/fd"))
    except (OSError, ValueError):
        return None
    rss = 0
    for line in status.splitlines():
        if line.startswith("VmRSS:"):
            try:
                rss = int(line.split()[1])
            except (IndexError, ValueError):
                rss = 0
            break
    return {"rss_kib": rss, "fds": fds}


def web_pid_from_systemd(unit: str) -> int:
    output = subprocess.check_output(
        ["systemctl", "show", "-p", "MainPID", "--value", unit],
        text=True,
    ).strip()
    try:
        pid = int(output)
    except ValueError:
        pid = 0
    if pid <= 0:
        raise AcceptanceError(f"{unit} has no MainPID")
    return pid


def percentile(values: list[float], fraction: float) -> float:
    if not values:
        return 0.0
    ordered = sorted(values)
    index = min(len(ordered) - 1, max(0, int(round((len(ordered) - 1) * fraction))))
    return ordered[index]


def run_load(args: argparse.Namespace) -> int:
    if args.account:
        accounts = [item.split(":", 1) for item in args.account]
    else:
        require(args.password, "--password or --account is required for load")
        accounts = [(args.username, args.password)]
    for account in accounts:
        require(len(account) == 2 and account[0] and account[1], "invalid --account")
    pid = args.web_pid or web_pid_from_systemd(args.unit)
    baseline = read_process(pid)
    require(baseline is not None, f"cannot read web process {pid}")

    sse_streams: list[SSEStream] = []
    events: queue.Queue[tuple[float, dict[str, object]]] = queue.Queue()
    stop = threading.Event()
    api_latencies: list[float] = []
    api_errors = 0
    api_requests = 0
    sse_ready = 0
    errors: list[str] = []
    api_lock = threading.Lock()
    resource_lock = threading.Lock()
    peak = baseline

    def sample_resources() -> None:
        nonlocal peak
        while not stop.is_set():
            sample = read_process(pid)
            if sample is not None:
                with resource_lock:
                    peak = {
                        "rss_kib": max(peak["rss_kib"], sample["rss_kib"]),
                        "fds": max(peak["fds"], sample["fds"]),
                    }
            time.sleep(0.1)

    sampler = threading.Thread(target=sample_resources, daemon=True)
    sampler.start()

    sse_clients: list[WebClient] = []
    for index in range(args.sessions):
        account = accounts[index % len(accounts)]
        client = WebClient(args.base_url, Path(args.ca), account[0], account[1])
        try:
            client.login()
        except Exception as error:  # noqa: BLE001 - accumulated in errors
            errors.append(f"session {index}: {error}")
            client.close()
            continue
        sse_clients.append(client)

    def prepared_sse(index: int) -> None:
        nonlocal sse_ready
        client = sse_clients[index]
        try:
            stream = client.open_sse()
            sse_streams.append(stream)
            sse_ready += 1
            for event in stream.events():
                if stop.is_set():
                    break
                if events.qsize() < SSE_QUEUE_LIMIT:
                    events.put((time.monotonic(), event))
        except Exception as error:  # noqa: BLE001 - accumulated in errors
            if not stop.is_set():
                errors.append(f"session {index}: {error}")
        finally:
            client.close()

    sse_threads = [
        threading.Thread(target=prepared_sse, args=(index,), daemon=True)
        for index in range(len(sse_clients))
    ]
    for thread in sse_threads:
        thread.start()

    api_clients: list[WebClient] = []
    for index in range(args.api_clients):
        account = accounts[index % len(accounts)]
        client = WebClient(args.base_url, Path(args.ca), account[0], account[1])
        client.login()
        api_clients.append(client)

    def api_worker(index: int, deadline: float) -> None:
        nonlocal api_errors, api_requests
        client = api_clients[index]
        paths = ["/api/snapshot", "/api/connections?limit=100", "/api/config"]
        position = 0
        while time.monotonic() < deadline and not stop.is_set():
            path = paths[position % len(paths)]
            position += 1
            started = time.monotonic()
            try:
                status, _, _ = client.get(path)
                elapsed = (time.monotonic() - started) * 1000.0
                with api_lock:
                    api_requests += 1
                    api_latencies.append(elapsed)
                    if status != 200:
                        api_errors += 1
            except Exception:  # noqa: BLE001 - connection failures count as errors
                with api_lock:
                    api_errors += 1
            time.sleep(0.02)

    ready_deadline = time.monotonic() + max(20.0, args.duration)
    while sse_ready < args.sessions and not errors and time.monotonic() < ready_deadline:
        time.sleep(0.1)
    require(
        sse_ready == args.sessions,
        f"only {sse_ready}/{args.sessions} SSE sessions opened: {errors[:3]}",
    )
    after_login = read_process(pid) or baseline

    deadline = time.monotonic() + args.duration
    workers = [
        threading.Thread(target=api_worker, args=(index, deadline), daemon=True)
        for index in range(len(api_clients))
    ]
    for thread in workers:
        thread.start()

    while time.monotonic() < deadline:
        time.sleep(0.25)
    for thread in workers:
        thread.join(timeout=args.duration + 5)
    stop.set()
    sampler.join(timeout=5)
    for stream in sse_streams:
        stream.close()
    for thread in sse_threads:
        thread.join(timeout=5)
    for client in api_clients:
        client.close()
    after = read_process(pid) or baseline

    api_p95 = percentile(api_latencies, 0.95)
    result = (
        sse_ready == args.sessions
        and not errors
        and api_requests > 0
        and api_errors == 0
        and api_p95 <= args.max_api_p95_ms
        and peak["rss_kib"] <= args.max_rss_kib
        and peak["fds"] <= args.max_fds
    )
    report = {
        "result": "pass" if result else "fail",
        "kind": "B11",
        "pid": pid,
        "duration_s": args.duration,
        "sessions_requested": args.sessions,
        "sse_ready": sse_ready,
        "api_clients": len(api_clients),
        "api_requests": api_requests,
        "api_errors": api_errors,
        "api_latency_ms": {
            "p50": round(percentile(api_latencies, 0.50), 3),
            "p95": round(api_p95, 3),
            "max": round(max(api_latencies), 3) if api_latencies else 0.0,
        },
        "max_api_p95_ms": args.max_api_p95_ms,
        "resources": {
            "baseline": baseline,
            "after_login": after_login,
            "peak": peak,
            "after": after,
            "max_rss_kib": args.max_rss_kib,
            "max_fds": args.max_fds,
        },
        "errors": errors[:8],
    }
    write_report(args.report, report)
    print(json.dumps(report, indent=2))
    return 0 if result else 1


def run_compare(args: argparse.Namespace) -> int:
    baseline_reports = [json.loads(Path(path).read_text(encoding="utf-8")) for path in args.baseline_report]
    loaded_reports = [json.loads(Path(path).read_text(encoding="utf-8")) for path in args.loaded_report]
    require(
        len(baseline_reports) >= 3 and len(loaded_reports) >= 3,
        "compare needs at least three baseline and three loaded reports",
    )

    def metric(report: dict[str, object], name: str) -> float:
        if name == "throughput":
            value = report.get("throughput_rps")
        else:
            latency = report.get("latency_ms")
            value = latency.get("p95") if isinstance(latency, dict) else None
        require(isinstance(value, (int, float)), f"report has no {name}")
        return float(value)

    baseline_throughput = statistics.median(metric(report, "throughput") for report in baseline_reports)
    loaded_throughput = statistics.median(metric(report, "throughput") for report in loaded_reports)
    baseline_p95 = statistics.median(metric(report, "latency") for report in baseline_reports)
    loaded_p95 = statistics.median(metric(report, "latency") for report in loaded_reports)
    require(baseline_throughput > 0 and baseline_p95 > 0, "baseline metric is zero")
    throughput_ratio = loaded_throughput / baseline_throughput
    latency_ratio = loaded_p95 / baseline_p95
    result = throughput_ratio >= 0.95 and latency_ratio <= 1.10
    report = {
        "result": "pass" if result else "fail",
        "kind": "B11-proxy",
        "baseline_reports": len(baseline_reports),
        "loaded_reports": len(loaded_reports),
        "baseline": {
            "throughput_rps": round(baseline_throughput, 3),
            "p95_ms": round(baseline_p95, 3),
        },
        "loaded": {
            "throughput_rps": round(loaded_throughput, 3),
            "p95_ms": round(loaded_p95, 3),
        },
        "throughput_ratio": round(throughput_ratio, 4),
        "latency_ratio": round(latency_ratio, 4),
        "thresholds": {"throughput_ratio": 0.95, "latency_ratio": 1.10},
    }
    write_report(args.report, report)
    print(json.dumps(report, indent=2))
    return 0 if result else 1


def write_report(path: str, report: dict[str, object]) -> None:
    if not path:
        return
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    output.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")


def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser()
    subparsers = parser.add_subparsers(dest="command", required=True)

    def common(sub: argparse.ArgumentParser) -> None:
        sub.add_argument("--base-url", default="https://127.0.0.1:7029")
        sub.add_argument("--ca", required=True)
        sub.add_argument("--username", default="operator")
        sub.add_argument("--password", default="")
        sub.add_argument("--report", default="")

    first_user = subparsers.add_parser("first-user")
    common(first_user)

    conflict = subparsers.add_parser("conflict")
    common(conflict)
    conflict.add_argument("--control-socket", default="/run/angara/control.sock")
    conflict.add_argument("--target", required=True)
    conflict.add_argument("--samples", type=int, default=20)
    conflict.add_argument("--event-timeout", type=float, default=5.0)
    conflict.add_argument("--max-p95-ms", type=float, default=3000.0)

    load = subparsers.add_parser("load")
    common(load)
    load.add_argument("--account", action="append", default=[])
    load.add_argument("--unit", default="angara-web.service")
    load.add_argument("--web-pid", type=int, default=0)
    load.add_argument("--sessions", type=int, default=16)
    load.add_argument("--api-clients", type=int, default=4)
    load.add_argument("--duration", type=float, default=30.0)
    load.add_argument("--max-api-p95-ms", type=float, default=100.0)
    load.add_argument("--max-rss-kib", type=int, default=65536)
    load.add_argument("--max-fds", type=int, default=256)

    compare = subparsers.add_parser("compare")
    compare.add_argument("--baseline-report", action="append", default=[])
    compare.add_argument("--loaded-report", action="append", default=[])
    compare.add_argument("--report", default="")
    return parser.parse_args()


def main() -> int:
    args = parse_args()
    try:
        if args.command == "conflict":
            return run_conflict(args)
        if args.command == "first-user":
            return run_first_user(args)
        if args.command == "compare":
            return run_compare(args)
        return run_load(args)
    except AcceptanceError as error:
        print(f"M12 acceptance failed: {error}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
