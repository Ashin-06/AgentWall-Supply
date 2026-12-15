"""
prober.py
Live MCP server prober for AgentWall-Supply: asks a server for its tool list
(`initialize` + `tools/list`) and nothing more. It never calls a tool.

stdio servers run in a disposable Docker container by default: read-only root,
no host mounts, no Docker socket, all capabilities dropped, no new privileges,
pid/memory/CPU limits, unprivileged user and no network. Running on the host
needs `unsafe_host_exec=True`, which prints the exact argv and environment first.

HTTP servers are only contacted on public addresses unless the host is
allowlisted: every resolved IP is checked, the connection goes to the checked
IP, no proxy is used, and every redirect hop goes through the same check.
"""

import http.client
import ipaddress
import json
import os
import queue
import shlex
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import threading
import time
import urllib.parse
import urllib.request
import uuid

from .manifest import ServerManifest, ToolDef

DEFAULT_IMAGE = "node:22-alpine"
MAX_LINE_BYTES = 1 << 20        # one JSON-RPC message
MAX_STDOUT_BYTES = 4 << 20      # everything read from the server
MAX_STDERR_BYTES = 64 << 10     # kept for error messages; the rest is drained and dropped
MAX_HTTP_BYTES = 4 << 20
_HOST_ENV_KEYS = ("PATH", "PATHEXT", "SYSTEMROOT", "COMSPEC", "TEMP", "TMP",
                  "HOME", "USERPROFILE", "APPDATA", "LOCALAPPDATA", "LANG")


class ProbeBlocked(RuntimeError):
    """The target was refused by a safety check before any connection or process start."""


def probe_live_mcp_server(target, timeout_seconds: float = 10.0, *, unsafe_host_exec: bool = False,
                          image: str = DEFAULT_IMAGE, container_network: str = "none",
                          allow_hosts=()) -> ServerManifest:
    """http(s):// targets are probed over HTTP; anything else is a stdio server command
    (a string or an argv list)."""
    if isinstance(target, str) and target.startswith(("http://", "https://")):
        return _probe_http_mcp_server(target, timeout_seconds, allow_hosts)
    return _probe_stdio_mcp_server(target, timeout_seconds, unsafe_host_exec=unsafe_host_exec,
                                   image=image, container_network=container_network)


def _manifest_from(result: dict, default_name: str) -> ServerManifest:
    result = result if isinstance(result, dict) else {}
    raw_tools = result.get("tools", [])
    tools = [
        ToolDef(name=t.get("name", "<unnamed>"), description=t.get("description", "") or "",
                input_schema=t.get("inputSchema", {}) or {})
        for t in (raw_tools if isinstance(raw_tools, list) else []) if isinstance(t, dict)
    ]
    return ServerManifest(server_name=default_name, tools=tools)


# ---------------------------------------------------------------- HTTP

def _check_ip(ip_str: str, host: str, allow: set) -> None:
    ip = ipaddress.ip_address(ip_str.split("%")[0])
    if ip.version == 6 and ip.ipv4_mapped:
        ip = ip.ipv4_mapped
    if host in allow or str(ip) in allow:
        return
    if any(ip in ipaddress.ip_network(a, strict=False) for a in allow if "/" in a):
        return
    if not ip.is_global or ip.is_multicast:
        raise ProbeBlocked(f"refusing to connect to {host} ({ip}): not a public address; "
                           f"pass --allow-host {host} to probe an internal server")


def _guarded_connect(conn) -> None:
    allow = conn._aws_allow
    addrs = socket.getaddrinfo(conn.host, conn.port, type=socket.SOCK_STREAM)
    for *_, addr in addrs:
        _check_ip(addr[0], conn.host, allow)
    last_err = None
    for family, socktype, proto, _, addr in addrs:
        try:
            sock = socket.socket(family, socktype, proto)
            sock.settimeout(conn.timeout)
            sock.connect(addr)  # the address just checked, not a second DNS answer
            conn.sock = sock
            return
        except OSError as e:
            last_err = e
    raise last_err or OSError(f"cannot connect to {conn.host}")


class _GuardedHTTPConnection(http.client.HTTPConnection):
    def connect(self):
        _guarded_connect(self)


class _GuardedHTTPSConnection(http.client.HTTPSConnection):
    def connect(self):
        _guarded_connect(self)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self.host)


def _opener(allow: set):
    http_conn = type("_HTTP", (_GuardedHTTPConnection,), {"_aws_allow": allow})
    https_conn = type("_HTTPS", (_GuardedHTTPSConnection,), {"_aws_allow": allow})

    class H(urllib.request.HTTPHandler):
        def http_open(self, req):
            return self.do_open(http_conn, req)

    class S(urllib.request.HTTPSHandler):
        def https_open(self, req):
            return self.do_open(https_conn, req, context=ssl.create_default_context())

    # no proxy: it would make the IP check meaningless. Redirect hops reconnect through
    # H/S, so each hop is checked; urllib itself refuses redirects to non-http(s) schemes.
    return urllib.request.build_opener(urllib.request.ProxyHandler({}), H, S)


def _probe_http_mcp_server(url: str, timeout_seconds: float, allow_hosts=()) -> ServerManifest:
    parsed = urllib.parse.urlparse(url)
    if parsed.scheme not in ("http", "https") or not parsed.hostname:
        raise ProbeBlocked(f"unsupported URL: {url}")
    allow = {h.lower() for h in allow_hosts}
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode()
    req = urllib.request.Request(url, data=payload, method="POST", headers={
        "Content-Type": "application/json", "User-Agent": "AgentWall-Supply prober"})
    try:
        with _opener(allow).open(req, timeout=timeout_seconds) as resp:
            body = resp.read(MAX_HTTP_BYTES + 1)
        if len(body) > MAX_HTTP_BYTES:
            raise RuntimeError(f"response larger than {MAX_HTTP_BYTES} bytes")
        data = json.loads(body.decode("utf-8"))
        result = data.get("result", {}) if isinstance(data, dict) else {}
        manifest = _manifest_from(result, parsed.netloc)
        info = result.get("serverInfo", {}) if isinstance(result, dict) else {}
        manifest.server_name = (info.get("name") if isinstance(info, dict) else None) or parsed.netloc
        return manifest
    except ProbeBlocked:
        raise
    except Exception as e:
        raise RuntimeError(f"Failed to probe remote HTTP MCP server at {url}: {e}")


# ---------------------------------------------------------------- stdio

def _split_command(command) -> list:
    if isinstance(command, (list, tuple)):
        argv = [str(a) for a in command]
    else:
        # no shell: `;`, `|` or `$(...)` in the command are never interpreted
        argv = shlex.split(command, posix=os.name != "nt")
        argv = [a[1:-1] if len(a) > 1 and a[0] == a[-1] and a[0] in "\"'" else a for a in argv]
    if not argv:
        raise ValueError("empty MCP server command")
    return argv


def container_argv(server_argv: list, image: str = DEFAULT_IMAGE, network: str = "none",
                   name: str | None = None) -> list:
    """The `docker run` command that holds an untrusted stdio server."""
    docker = shutil.which("docker")
    if not docker:
        raise ProbeBlocked("docker not found: stdio servers run in a container by default. "
                           "Install Docker, or pass --unsafe-host-exec to run the server on this machine.")
    return [
        docker, "run", "--rm", "-i", "--name", name or f"aws-probe-{uuid.uuid4().hex[:12]}",
        "--network", network, "--read-only", "--cap-drop", "ALL",
        "--security-opt", "no-new-privileges", "--pids-limit", "128",
        "--memory", "512m", "--cpus", "1", "--user", "65534:65534",
        "--tmpfs", "/tmp:rw,nosuid,nodev,size=64m", "-e", "HOME=/tmp",
        image, *server_argv,
    ]


def host_env() -> dict:
    """The only environment a host-run server gets (no API keys or tokens from this shell)."""
    return {k: os.environ[k] for k in _HOST_ENV_KEYS if k in os.environ}


def _kill_tree(proc) -> None:
    if proc.poll() is not None:
        return
    try:
        if os.name == "nt":
            # ponytail: taskkill /T follows parent pids; a Job Object also catches re-parented grandchildren
            subprocess.run(["taskkill", "/T", "/F", "/PID", str(proc.pid)],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=10)
        else:
            os.killpg(proc.pid, signal.SIGKILL)
    except Exception:
        pass
    try:
        proc.kill()
        proc.wait(timeout=5)
    except Exception:
        pass


def _probe_stdio_mcp_server(command, timeout_seconds: float, *, unsafe_host_exec: bool = False,
                            image: str = DEFAULT_IMAGE, container_network: str = "none") -> ServerManifest:
    server_argv = _split_command(command)
    label = " ".join(server_argv)
    container = None
    if unsafe_host_exec:
        server_argv[0] = shutil.which(server_argv[0]) or server_argv[0]  # npx -> npx.cmd on Windows
        argv, env = server_argv, host_env()
        print("WARNING: --unsafe-host-exec: running an untrusted MCP server on this machine\n"
              f"  argv: {json.dumps(argv)}\n  env:  {json.dumps(env)}", file=sys.stderr, flush=True)
    else:
        container = f"aws-probe-{uuid.uuid4().hex[:12]}"
        argv, env = container_argv(server_argv, image, container_network, container), None

    proc = subprocess.Popen(
        argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env,
        start_new_session=os.name != "nt",
        creationflags=getattr(subprocess, "CREATE_NEW_PROCESS_GROUP", 0),
    )
    lines: queue.Queue = queue.Queue()
    stderr_tail = bytearray()

    def read_stdout():
        total = 0
        try:
            while True:
                line = proc.stdout.readline(MAX_LINE_BYTES + 1)
                total += len(line)
                if not line:
                    break
                if len(line) > MAX_LINE_BYTES and not line.endswith(b"\n"):
                    lines.put(RuntimeError(f"server sent a line over {MAX_LINE_BYTES} bytes"))
                    return
                if total > MAX_STDOUT_BYTES:
                    lines.put(RuntimeError(f"server sent over {MAX_STDOUT_BYTES} bytes"))
                    return
                lines.put(line)
        except Exception as e:
            lines.put(e)
            return
        lines.put(None)

    def drain_stderr():
        for chunk in iter(lambda: proc.stderr.read(4096), b""):
            stderr_tail.extend(chunk)
            del stderr_tail[:-MAX_STDERR_BYTES]

    threading.Thread(target=read_stdout, daemon=True).start()
    threading.Thread(target=drain_stderr, daemon=True).start()
    deadline = time.monotonic() + timeout_seconds

    def send(msg):
        try:
            proc.stdin.write((json.dumps(msg) + "\n").encode())
            proc.stdin.flush()
        except OSError:
            raise RuntimeError(f"Server exited before the handshake: {label}\n"
                               + stderr_tail.decode("utf-8", "replace")[-2000:])

    def response(req_id):
        while True:
            left = deadline - time.monotonic()
            if left <= 0:
                raise TimeoutError(f"MCP server did not answer within {timeout_seconds}s: {label}")
            try:
                item = lines.get(timeout=left)
            except queue.Empty:
                continue
            if isinstance(item, Exception):
                raise item
            if item is None:
                tail = stderr_tail.decode("utf-8", "replace")[-2000:]
                raise RuntimeError(f"Server exited or closed stdout before answering: {label}\n{tail}")
            try:
                msg = json.loads(item)
            except ValueError:
                continue  # log noise on stdout
            if isinstance(msg, dict) and msg.get("id") == req_id:
                if "error" in msg:
                    raise RuntimeError(f"MCP server returned an error: {msg['error']}")
                return msg.get("result", {})

    try:
        send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
            "protocolVersion": "2024-11-05", "capabilities": {},
            "clientInfo": {"name": "AgentWall-Supply Prober", "version": "2.0.0"}}})
        init = response(1)
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
        manifest = _manifest_from(response(2), label)
        info = init.get("serverInfo", {}) if isinstance(init, dict) else {}
        manifest.server_name = (info.get("name") if isinstance(info, dict) else None) or label
        return manifest
    finally:
        _kill_tree(proc)
        if container:
            subprocess.run([shutil.which("docker") or "docker", "rm", "-f", container],
                           stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, timeout=30)
