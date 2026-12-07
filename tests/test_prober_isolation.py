"""Prober safety: container by default, bounded stdio I/O, process-tree kill, SSRF guard (AWS-02/03/04)."""

import contextlib
import http.server
import io
import json
import os
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from agentwall_supply import prober
from agentwall_supply.prober import ProbeBlocked, container_argv, probe_live_mcp_server

FAKE_SERVER = r'''
import json, sys
sys.stderr.write("x" * 1000000); sys.stderr.flush()   # would fill an undrained stderr pipe
print("log noise, not json", flush=True)
for line in sys.stdin:
    m = json.loads(line)
    if m.get("id") == 1:
        print(json.dumps({"jsonrpc": "2.0", "id": 1, "result": {"serverInfo": {"name": NAME}}}), flush=True)
    elif m.get("id") == 2:
        print(json.dumps({"jsonrpc": "2.0", "id": 2, "result": {"tools": [
            {"name": "echo", "description": "Echo text", "inputSchema": {}}]}}), flush=True)
'''

NET_CHECK = r'''
import socket
try:
    socket.create_connection(("1.1.1.1", 53), timeout=3).close(); NAME = "network-open"
except OSError:
    NAME = "network-blocked"
'''

HANG_SERVER = r'''
import subprocess, sys, time
child = subprocess.Popen([sys.executable, "-c", "import time; time.sleep(120)"])
open(sys.argv[1], "w").write(str(child.pid))
time.sleep(120)
'''


def _write(tmp, name, text):
    path = os.path.join(tmp, name)
    with open(path, "w", encoding="utf-8") as f:
        f.write(text)
    return path


class TestStdioProber(unittest.TestCase):

    def test_default_needs_container_and_refuses_without_docker(self):
        with mock.patch.object(prober.shutil, "which", return_value=None):
            with self.assertRaises(ProbeBlocked) as ctx:
                probe_live_mcp_server("python server.py")
        self.assertIn("--unsafe-host-exec", str(ctx.exception))

    def test_container_argv_is_locked_down(self):
        with mock.patch.object(prober.shutil, "which", return_value="docker"):
            argv = container_argv(["node", "server.js"], "img:1")
        joined = " ".join(argv)
        for flag in ("--network none", "--read-only", "--cap-drop ALL", "no-new-privileges",
                     "--pids-limit", "--memory", "--cpus", "--user 65534:65534"):
            self.assertIn(flag, joined)
        self.assertNotIn("-v", argv)
        self.assertNotIn("--privileged", argv)
        self.assertNotIn("docker.sock", joined)
        self.assertEqual(argv[-3:], ["img:1", "node", "server.js"])

    def test_host_exec_prints_argv_and_minimal_env_and_drains_stderr(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = _write(tmp, "srv.py", 'NAME = "fake"\n' + FAKE_SERVER)
            err = io.StringIO()
            with mock.patch.dict(os.environ, {"AWS_PROBE_TEST_SECRET": "s3cret"}), contextlib.redirect_stderr(err):
                m = probe_live_mcp_server([sys.executable, script], 15, unsafe_host_exec=True)
        self.assertEqual(m.server_name, "fake")
        self.assertEqual([t.name for t in m.tools], ["echo"])
        self.assertIn("--unsafe-host-exec", err.getvalue())
        self.assertIn(json.dumps(script)[1:-1], err.getvalue())
        self.assertNotIn("s3cret", err.getvalue())
        self.assertNotIn("AWS_PROBE_TEST_SECRET", prober.host_env())

    def test_oversized_line_is_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = _write(tmp, "big.py", 'import sys\nsys.stdin.readline()\nsys.stdout.write("a" * (3 << 20)); sys.stdout.flush()\n')
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(RuntimeError) as ctx:
                probe_live_mcp_server([sys.executable, script], 15, unsafe_host_exec=True)
        self.assertIn("bytes", str(ctx.exception))

    def test_one_total_timeout_and_whole_tree_killed(self):
        with tempfile.TemporaryDirectory() as tmp:
            script = _write(tmp, "hang.py", HANG_SERVER)
            pidfile = os.path.join(tmp, "child.pid")
            start = time.monotonic()
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(TimeoutError):
                probe_live_mcp_server([sys.executable, script, pidfile], 2, unsafe_host_exec=True)
            self.assertLess(time.monotonic() - start, 15)
            with open(pidfile) as f:
                child = int(f.read())
            for _ in range(50):
                if not _alive(child):
                    break
                time.sleep(0.1)
            self.assertFalse(_alive(child), "grandchild process survived the probe")

    @unittest.skipUnless(shutil.which("docker") and subprocess.run(
        ["docker", "info"], capture_output=True).returncode == 0 and os.environ.get("AWS_DOCKER_TESTS") == "1",
        "set AWS_DOCKER_TESTS=1 with a working Docker to run the container test")
    def test_container_probe_has_no_network(self):
        code = NET_CHECK + FAKE_SERVER
        m = probe_live_mcp_server(["python", "-c", code], 180, image="python:3.12-alpine")
        self.assertEqual(m.server_name, "network-blocked")
        self.assertEqual([t.name for t in m.tools], ["echo"])


def _alive(pid):
    if os.name == "nt":
        out = subprocess.run(["tasklist", "/FI", f"PID eq {pid}", "/NH"], capture_output=True, text=True).stdout
        return str(pid) in out
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    # a killed child of a dead parent may linger as a zombie until init reaps it
    try:
        with open(f"/proc/{pid}/stat") as f:
            return f.read().split()[2] != "Z"
    except OSError:
        return True


class _Handler(http.server.BaseHTTPRequestHandler):
    redirect_to = None

    def do_POST(self):
        self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.redirect_to:
            self.send_response(302)  # urllib follows 302 for POST, not 307
            self.send_header("Location", self.redirect_to)
            self.end_headers()
            return
        body = json.dumps({"result": {"serverInfo": {"name": "local"},
                                      "tools": [{"name": "t", "description": "d"}]}}).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *a):
        pass


class TestHttpProber(unittest.TestCase):

    def setUp(self):
        self.srv = http.server.HTTPServer(("127.0.0.1", 0), _Handler)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.url = f"http://127.0.0.1:{self.srv.server_port}/mcp"

    def tearDown(self):
        _Handler.redirect_to = None
        self.srv.shutdown()
        self.srv.server_close()

    def test_private_and_metadata_addresses_blocked_by_default(self):
        for url in (self.url, "http://169.254.169.254/latest/meta-data/", "http://10.0.0.1/",
                    "http://[::1]:9/", "http://[::ffff:127.0.0.1]:9/", "http://0.0.0.0:9/"):
            with self.assertRaises(ProbeBlocked, msg=url):
                probe_live_mcp_server(url, 2)

    def test_allowlisted_internal_host_works(self):
        m = probe_live_mcp_server(self.url, 5, allow_hosts=["127.0.0.1"])
        self.assertEqual(m.server_name, "local")
        self.assertEqual([t.name for t in m.tools], ["t"])
        m = probe_live_mcp_server(self.url, 5, allow_hosts=["127.0.0.0/8"])
        self.assertEqual(m.server_name, "local")

    def test_redirect_to_metadata_is_rechecked(self):
        _Handler.redirect_to = "http://169.254.169.254/latest/meta-data/"
        with self.assertRaises(ProbeBlocked):
            probe_live_mcp_server(self.url, 5, allow_hosts=["127.0.0.1"])

    def test_redirect_to_other_scheme_blocked(self):
        _Handler.redirect_to = "file:///etc/passwd"
        with self.assertRaises(RuntimeError) as ctx:
            probe_live_mcp_server(self.url, 5, allow_hosts=["127.0.0.1"])
        self.assertIn("not allowed", str(ctx.exception))


if __name__ == "__main__":
    unittest.main()
