import http.client
import json
import os
import socketserver
import tempfile
import threading
import unittest
from pathlib import Path
from unittest.mock import patch
from urllib.parse import parse_qs, urlsplit

import server

TOKEN = b"test-secret-" + b"a" * 40

class LogApi(unittest.TestCase):
    def setUp(self):
        state = tempfile.TemporaryDirectory()
        self.addCleanup(state.cleanup)
        self.dir = Path(state.name)
        self.log = self.dir / "app.log"
        self.log.write_bytes(b"first\r\n\n" + b"".join(f"row {i}\n".encode() for i in range(2500)) + b"last")
        self.sock = server.Server(("127.0.0.1", 0), TOKEN, {
            "file": ("file", str(self.log)),
            "docker": ("docker", "allowed-container"),
        })
        worker = threading.Thread(target=self.sock.serve_forever, kwargs={"poll_interval": 0.01})
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(self.sock.server_close)
        self.addCleanup(self.sock.shutdown)

    def get(self, path, token=TOKEN):
        headers = {} if token is None else {"Authorization": "Bearer " + token.decode()}
        conn = http.client.HTTPConnection(*self.sock.server_address, timeout=3)
        try:
            conn.request("GET", path, headers=headers)
            res = conn.getresponse()
            return res.status, json.loads(res.read())
        finally:
            conn.close()

    def lines(self, name, params):
        return self.get(f"/v1/sources/{name}/lines?{params}")

    def test_scoped_docker_memory_and_processes_over_http(self):
        requests = []
        token_like = "never return these arguments or environment"

        class FakeEngine(http.server.BaseHTTPRequestHandler):
            def do_GET(handler):
                requests.append(handler.path)
                path = urlsplit(handler.path)
                if path.path == "/containers/allowed-container/stats":
                    if parse_qs(path.query) != {"stream": ["false"], "one-shot": ["true"]}:
                        return handler.send_error(400)
                    result = {"memory_stats": {"usage": 2000, "limit": 4000, "stats": {
                        "anon": 1000, "file": 800, "inactive_file": 700, "active_file": 100,
                        "shmem": 0, "other": token_like}}, "env": token_like}
                elif path.path == "/containers/allowed-container/top":
                    if parse_qs(path.query) != {"ps_args": ["-o pid,ppid,rss,comm"]}:
                        return handler.send_error(400)
                    result = {"Titles": ["PID", "PPID", "RSS", "COMMAND"], "Processes": [
                        ["10", "0", "7", "bash"], ["20", "10", "99", token_like],
                        ["21", "10", "50", "ckbadger"]]}
                else:
                    return handler.send_error(404)
                raw = json.dumps(result).encode()
                handler.send_response(200)
                handler.send_header("Content-Length", str(len(raw)))
                handler.end_headers()
                handler.wfile.write(raw)

            def log_message(handler, *_args):
                pass

        # CI exercises the Unix socket against a real Docker daemon. This
        # loopback fixture also works on hosts that sandbox Unix sockets.
        daemon = socketserver.TCPServer(("127.0.0.1", 0), FakeEngine)
        worker = threading.Thread(target=daemon.serve_forever, kwargs={"poll_interval": 0.01})
        worker.start()
        self.addCleanup(worker.join, 2)
        self.addCleanup(daemon.server_close)
        self.addCleanup(daemon.shutdown)
        def fake_connection(_host, *, timeout):
            return http.client.HTTPConnection(*daemon.server_address, timeout=timeout)

        with patch.object(server, "DockerConnection", fake_connection):
            for path, code in (
                ("/v1/sources/allowed-container/memory", 404),
                ("/v1/sources/file/processes", 404),
                ("/v1/sources/docker/memory?container=other", 400),
                ("/v1/sources/docker/processes?limit=101", 400),
                ("/v1/sources/docker/processes?ps_args=aux", 400),
            ):
                self.assertEqual(self.get(path)[0], code)
            self.assertEqual(self.get("/v1/sources/docker/memory", None)[0], 401)
            self.assertEqual(requests, [])
            status, mem = self.get("/v1/sources/docker/memory")
            self.assertEqual(status, 200)
            self.assertEqual((mem["usage_bytes"], mem["docker_cli_usage_bytes"],
                              mem["anon_bytes"], mem["inactive_file_bytes"], mem["kernel_bytes"]),
                             (2000, 1300, 1000, 700, None))
            self.assertNotIn(token_like, json.dumps(mem))
            result = server.mcp_dispatch("tools/call", {
                "name": "list_container_processes", "arguments": {"source_id": "docker", "limit": 2},
            }, self.sock)["structuredContent"]
            self.assertEqual(result["processes"], [
                {"pid": 20, "ppid": 10, "rss_bytes": 99 * 1024, "comm": None},
                {"pid": 21, "ppid": 10, "rss_bytes": 50 * 1024, "comm": "ckbadger"},
            ])
            self.assertTrue(result["truncated"])
            self.assertEqual(len(requests), 2)
            with patch.object(server, "DIAGNOSTICS_MAX_BYTES", 8):
                self.assertEqual(self.get("/v1/sources/docker/memory"),
                                 (413, {"error": "docker_diagnostic_too_large"}))

    def test_memory_v1_and_stopped_container(self):
        with patch.object(server, "docker_diagnostic", return_value={"memory_stats": {
            "usage": 500, "stats": {"total_rss": 250, "total_inactive_file": 200,
                                    "inactive_file": 10, "anon": True}}}):
            mem = server.container_memory(self.sock.sources, "docker")
            self.assertEqual(mem["docker_cli_usage_bytes"], 300)
            self.assertEqual(mem["v1_total_rss_bytes"], 250)
            self.assertIsNone(mem["anon_bytes"])
            self.assertIsNone(mem["limit_bytes"])
        with patch.object(server, "docker_diagnostic", return_value={"memory_stats": {}}):
            self.assertEqual(self.get("/v1/sources/docker/memory"),
                             (502, {"error": "container_memory_unavailable"}))
        with patch.object(server, "docker_diagnostic", return_value={
            "Titles": ["PID", "PPID", "RSS", "ARGS"], "Processes": [["1", "0", "5", "private"]]}):
            self.assertEqual(self.get("/v1/sources/docker/processes"),
                             (502, {"error": "container_processes_unavailable"}))

    def test_auth_sources_and_unknown_id(self):
        self.assertEqual(self.get("/v1/sources", None)[0], 401)
        self.assertEqual(self.get("/v1/sources", b"wrong")[0], 401)
        s, result = self.get("/v1/sources")
        self.assertEqual(s, 200)
        self.assertEqual(result, {"sources": [{"id":"file","kind":"file"},{"id":"docker","kind":"docker"}]})
        self.assertEqual(self.lines("unconfigured", "limit=1")[0], 404)
        for params in ("path=/etc/passwd", "container=other", "offset=3&offset=0",
                       "mode=tail&offset=1", "limit=1001", "limit=0", "offset=-1"):
            self.assertEqual(self.lines("file", params)[0], 400)

    def test_head_offset_and_tail(self):
        self.assertEqual(self.lines("file", "limit=3")[1]["lines"], ["first", "", "row 0"])
        result = self.lines("file", "offset=1000&limit=1000")[1]
        self.assertEqual((result["offset"], len(result["lines"]), result["lines"][:1], result["lines"][-1:]),
                         (1000, 1000, ["row 998"], ["row 1997"]))
        self.assertEqual(self.lines("file", "mode=tail&limit=3")[1]["lines"], ["row 2498", "row 2499", "last"])
        self.assertEqual(self.lines("file", "offset=3000")[1]["lines"], [])
        self.log.write_bytes(b"\n\n")
        self.assertEqual(self.lines("file", "mode=tail")[1]["lines"], ["", ""])
        self.log.write_bytes(b"")
        self.assertEqual(self.lines("file", "mode=tail")[1]["lines"], [])

    def test_path_auth_for_listing_and_reading(self):
        key = TOKEN.decode()
        base = f"/t/{key}/v1/sources"
        status, payload = self.get(base, None)
        self.assertEqual(status, 200)
        self.assertNotIn(key, json.dumps(payload))
        status, payload = self.get(base + "/file/lines?mode=tail&limit=1", None)
        self.assertEqual((status, payload["lines"]), (200, ["last"]))
        self.assertEqual(self.get(base + "/unconfigured/lines", None)[0], 404)
        for wrong in ("b"*64, key[:-1], "%61" + key[1:]):
            with self.subTest(wrong=wrong):
                self.assertEqual(self.get(f"/t/{wrong}/v1/sources"),
                                 (401, {"error": "unauthorized"}))
        self.assertEqual(self.get(f"/v1/sources?token={key}", None)[0], 401)

    def test_container_inventory_has_fixed_fields_and_does_not_grant_log_access(self):
        cli = self.dir / "docker"
        cli.write_text("""#!/bin/sh
set -eu
[ "$1,$2,$3,$4" = '--host,unix:///var/run/docker.sock,ps,--format' ]
[ "$#" = 5 ] || [ "$6" = '--all' ]
printf '%s\\n' '{"id":"abc","name":"outside","image":"app:1","state":"running","status":"Up","ports":"127.0.0.1:8100->8080/tcp"}'
if [ "$#" = 6 ]; then
  printf '%s\\n' '{"id":"def","name":"stopped","image":"app:1","state":"exited","status":"Exited","ports":""}'
fi
""")
        cli.chmod(0o700)
        with patch.dict(os.environ, PATH=f"{self.dir}:{os.environ['PATH']}"):
            self.assertEqual(self.get("/v1/containers", None)[0], 401)
            status, result = self.get("/v1/containers")
            self.assertEqual((status, len(result["containers"])), (200, 1))
            self.assertEqual(result["containers"][0]["ports"], "127.0.0.1:8100->8080/tcp")
            self.assertEqual(self.get(f"/t/{TOKEN.decode()}/v1/containers?all=1", None)[1]["containers"][1]["state"], "exited")
            self.assertEqual(self.get("/v1/containers?all=1&all=0")[0], 400)
            self.assertEqual(self.get("/v1/containers?format=labels")[0], 400)
            self.assertEqual(self.get("/v1/sources/outside/lines")[0], 404)
            cli.write_text("#!/bin/sh\nprintf 'secret Docker error\\n' >&2\nexit 1\n")
            self.assertEqual(self.get("/v1/containers"), (502, {"error": "source_unavailable"}))

    def test_docker_inventory_and_container_details(self):
        image_id = "sha256:" + "a" * 64
        digest = "registry.example/app@sha256:" + "b" * 64
        image = {"id": image_id, "repository": "registry.example/app", "tag": "latest",
                 "digest": digest.split("@")[1], "size": "7MB", "created_at": "2026-11-29"}
        networks = [{"id": "abc", "name": "bridge", "driver": "bridge", "scope": "local"},
                    {"id": "def", "name": "peer", "driver": "bridge", "scope": "local"}]
        detail = {"id": "abc", "name": "/outside", "image": "registry.example/app:latest",
                  "image_id": image_id, "state": "exited", "started_at": "2026-11-29T08:00:00Z",
                  "finished_at": "2026-11-29T08:02:00Z", "restart_count": 3,
                  "exit_code": 137, "oom_killed": True, "health": None, "networks": ["bridge", "peer"]}
        calls = []

        @server.contextlib.contextmanager
        def output(args, _deadline):
            calls.append(args)
            command, template = tuple(args[:2]), args[args.index("--format") + 1]
            for forbidden in (".Env", ".Labels", ".Mounts", ".Health.Log", ".IPAddress"):
                self.assertNotIn(forbidden, template)
            if command == ("image", "ls"):
                self.assertIn("--digests", args)
                self.assertIn("--no-trunc", args)
                values = [image]
            elif command == ("network", "ls"):
                values = networks
            elif command == ("container", "inspect"):
                self.assertEqual(args[-2:], ["--", "outside"])
                self.assertIn("{{json .ID}}", template)
                values = [detail]
            elif command == ("image", "inspect"):
                self.assertEqual(args[-2:], ["--", image_id])
                self.assertEqual(template, "{{json .RepoDigests}}")
                values = [[digest]]
            else:
                self.fail(command)
            yield iter((json.dumps(value) + "\n").encode() for value in values)

        with patch.object(server, "docker_output", output):
            for path in ("/v1/images", "/v1/networks", "/v1/containers/outside"):
                self.assertEqual(self.get(path, None)[0], 401)
            self.assertEqual(self.mcp("tools/call", {"name": "get_container_details",
                "arguments": {"container": "outside"}}, token=None)[0], 401)
            self.assertEqual(calls, [])
            self.assertEqual(self.get("/v1/images"), (200, {"images": [image], "next_offset": None}))
            self.assertEqual(self.get("/v1/networks?limit=1")[1], {"networks": networks[:1], "next_offset": 1})
            self.assertEqual(self.get("/v1/networks?limit=1&offset=1")[1],
                             {"networks": networks[1:], "next_offset": None})
            call = {"name": "get_container_details", "arguments": {"container": "outside"}}
            expected = {"container": {**detail, "name": "outside", "repo_digests": [digest]}}
            self.assertEqual(self.mcp("tools/call", call, use_path=True)[1]["result"]["structuredContent"], expected)
            self.assertEqual(self.get("/v1/containers/outside"), (200, expected))
            for path in ("/v1/containers/--size", "/v1/containers/outside?format=raw",
                         "/v1/networks?limit=201", "/v1/images?offset=1&offset=2"):
                self.assertEqual(self.get(path)[0], 400)
            for name, args in (("list_images", {"offset": -1}), ("list_networks", {"limit": True}),
                               ("get_container_details", {"container": "--help"}),
                               ("get_container_details", {"container": "outside", "format": "raw"})):
                self.assertEqual(self.mcp("tools/call", {"name": name, "arguments": args})[1]["error"]["code"], -32602)
            self.assertEqual(self.get("/v1/sources/outside/lines")[0], 404)

        @server.contextlib.contextmanager
        def invalid_output(*_):
            yield iter([b'{"private":"do not echo"}\n'])

        with patch.object(server, "docker_output", invalid_output):
            self.assertEqual(self.get("/v1/images"), (502, {"error": "source_unavailable"}))

    def test_bounded_container_event_snapshot(self):
        now = 1_795_940_000_000_000_000
        expected_id = "a" * 64
        old_id = "b" * 64
        def fixture(action, target, nano, container_id=expected_id, exit_code="", signal=""):
            return {"action": action, "container_id": container_id, "container_name": target,
                    "time_nano": nano, "exit_code": exit_code, "signal": signal}
        fixtures = [
            fixture("die", "fixture", now - 120 * 10**9),
            fixture("die", "fixture", now - 3 * 10**9, old_id, exit_code="143"),
            fixture("oom", "fixture-copy", now - 2 * 10**9),
            fixture("start", "fixture", now - 10**9),
            fixture("exec_create", "fixture", now - 10**9),
            fixture("kill", "fixture", now - 1, signal="15"),
            fixture("die", "fixture", now + 1),
        ]
        @server.contextlib.contextmanager
        def output(args, _deadline):
            self.assertEqual(args[0], "events")
            self.assertIn("type=container", args)
            self.assertIn("event=oom", args)
            self.assertNotIn("event=exec_create", args)
            query = next(a for a in args if a.startswith("container="))
            self.assertIn(query, ("container=fixture", "container=" + old_id))
            self.assertIn("1795940000.000000000", args)
            fmt = args[args.index("--format") + 1]
            self.assertNotIn("{{json .Actor.Attributes}}", fmt)
            yield iter((json.dumps(row) + "\n").encode() for row in fixtures)

        base = "/v1/containers/fixture/events"
        with patch.object(server, "docker_output", output), patch.object(server.time, "time_ns", return_value=now):
            self.assertEqual(self.get(base, None)[0], 401)
            self.assertEqual(self.get(base + "?limit=0")[0], 400)
            self.assertEqual(self.get(base + "?offset=1")[0], 400)
            self.assertEqual(self.get(base + "?since_seconds=86401")[0], 400)
            self.assertEqual(self.get("/v1/containers/--help/events")[0], 400)
            status, data = self.get(base + "?limit=2&since_seconds=30")
            self.assertEqual(status, 200)
            self.assertEqual([event["action"] for event in data["events"]], ["start", "kill"])
            self.assertEqual(data["events"][-1]["signal"], 15)
            self.assertTrue(data["truncated"])
            call = {"name": "list_container_events", "arguments": {"container": old_id, "since_seconds": 30}}
            data = self.mcp("tools/call", call, use_path=True)[1]["result"]["structuredContent"]
            self.assertEqual([event["exit_code"] for event in data["events"]], [143])
            self.assertFalse(data["truncated"])
            self.assertEqual(self.mcp("tools/call", {"name": "list_container_events",
                              "arguments": {"container": "fixture", "since_seconds": True}})[1]["error"]["code"], -32602)

    def mcp(self, method, params=None, *, token=TOKEN, use_path=False, headers=None, notify=False):
        headers = {"Content-Type": "application/json", "Accept": "application/json, text/event-stream",
                   **(headers or {})}
        path = f"/t/{TOKEN.decode()}/mcp" if use_path else "/mcp"
        if token is not None and not use_path:
            headers["Authorization"] = "Bearer " + token.decode()
        message = {"jsonrpc": "2.0", "method": method}
        if not notify:
            message["id"] = 7
        if params is not None:
            message["params"] = params
        conn = http.client.HTTPConnection(*self.sock.server_address, timeout=3)
        try:
            conn.request("POST", path, body=json.dumps(message), headers=headers)
            res = conn.getresponse()
            data = res.read()
            return res.status, json.loads(data) if data else None
        finally:
            conn.close()

    def test_mcp_handshake_discovery_and_read_only_tools(self):
        status, init = self.mcp("initialize", {
            "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "test", "version": "1"},
        })
        self.assertEqual((status, init["id"], init["result"]["protocolVersion"]), (200, 7, "2025-06-18"))
        self.assertEqual(self.mcp("notifications/initialized", use_path=True, notify=True), (202, None))
        tools = self.mcp("tools/list", use_path=True)[1]["result"]["tools"]
        self.assertEqual({t["name"] for t in tools}, {"get_system_metrics", "list_containers", "list_log_sources", "read_logs",
                                                    "list_images", "list_networks", "get_container_details", "list_container_events",
                                                    "get_container_memory", "list_container_processes"})
        self.assertTrue(all(t["annotations"]["readOnlyHint"] for t in tools))
        sources = self.mcp("tools/call", {"name": "list_log_sources"}, use_path=True)[1]["result"]["structuredContent"]
        self.assertEqual(sources["sources"][0], {"id": "file", "kind": "file"})
        with patch.object(server, "list_containers", return_value=[]) as inventory:
            self.mcp("tools/call", {"name": "list_containers", "arguments": {"all": True}}, use_path=True)
            inventory.assert_called_once_with(True)
        data = self.mcp("tools/call", {
            "name": "read_logs", "arguments": {"source_id": "file", "mode": "tail", "limit": 1},
        }, use_path=True)[1]["result"]["structuredContent"]
        self.assertEqual(data["lines"], ["last"])
        for args in ({"source_id": "/etc/passwd"}, {"source_id": "file", "limit": True},
                     {"source_id": "file", "path": "/etc/passwd"}, {"source_id": "file", "offset": 1}):
            self.assertEqual(self.mcp("tools/call", {"name": "read_logs", "arguments": args})[1]["error"]["code"], -32602)
        missing = self.mcp("tools/call", {"name": "read_logs", "arguments": {"source_id": "missing"}})[1]["result"]
        self.assertTrue(missing["isError"])
        self.assertEqual(self.mcp("docker/exec")[1]["error"]["code"], -32601)

    def test_system_metrics_visible_scope_and_args(self):
        call = {"name": "get_system_metrics"}
        data = self.mcp("tools/call", call)[1]["result"]["structuredContent"]
        self.assertEqual(data["scope"], "procfs_visible_to_container")
        self.assertGreater(data["memory"]["total_bytes"], 0)
        self.assertLessEqual(data["memory"]["available_bytes"], data["memory"]["total_bytes"])
        self.assertGreaterEqual(data["sample_seconds"], 1)
        if data["cpu"]["busy_pct"] is not None:
            self.assertLessEqual(data["cpu"]["busy_pct"], 100)
        call["arguments"] = {"path": "/proc/stat"}
        self.assertEqual(self.mcp("tools/call", call)[1]["error"]["code"], -32602)
        self.assertEqual(self.mcp("tools/call", {"name": "list_filesystems"})[1]["error"]["code"], -32602)

    def test_mcp_requires_auth_and_rejects_browser_origins_and_bad_versions(self):
        self.assertEqual(self.mcp("tools/list", token=None)[0], 401)
        self.assertEqual(self.mcp("tools/list", token=b"wrong")[0], 401)
        self.assertEqual(self.mcp("tools/list", use_path=True, headers={"Origin": "https://untrusted.invalid"})[0], 403)
        self.assertEqual(self.mcp("tools/list", headers={"MCP-Protocol-Version": "1990-01-01"})[0], 400)
        self.assertEqual(self.get("/mcp")[0], 405)
        self.assertEqual(self.get("/mcp", None)[0], 401)

    def test_file_rejects_symlinks_and_fifos(self):
        self.log.unlink()
        self.log.symlink_to("/etc/passwd")
        self.assertEqual(self.lines("file", "limit=1"), (502, {"error": "source_unavailable"}))
        self.log.unlink()
        os.mkfifo(self.log)
        self.assertEqual(self.lines("file", "limit=1")[0], 502)

    def test_docker_stream_both_channels_and_sanitized_failure(self):
        cli = self.dir / "docker"
        cli.write_text("""#!/bin/sh
set -eu
[ "$1,$2,$3,$4" = '--host,unix:///var/run/docker.sock,logs,--timestamps' ]
if [ "$5" = '--tail' ]; then
  [ "$6,$7,$8" = '2,--,allowed-container' ]
  printf '2026-11-25T00:00:01Z two\\n' >&2
  printf '2026-11-25T00:00:02.123456789Z three\\n'
else
  [ "$5,$6" = '--,allowed-container' ]
  printf '2026-11-25T00:00:00Z one\\n2026-11-25T00:00:01Z two\\n'
fi
""")
        cli.chmod(0o700)
        with patch.dict(os.environ, PATH=f"{self.dir}:{os.environ['PATH']}"):
            result = self.lines("docker", "limit=1&offset=1")
            self.assertEqual(result[1]["lines"], ["2026-11-25T00:00:01Z two"])
            result = self.lines("docker", "mode=tail&limit=2")
            self.assertEqual(result[1]["lines"], ["2026-11-25T00:00:01Z two", "2026-11-25T00:00:02.123456789Z three"])
            cli.write_text("#!/bin/sh\nprintf 'sensitive daemon error\\n' >&2\nexit 1\n")
            self.assertEqual(self.lines("docker", "limit=1"), (502, {"error": "source_unavailable"}))

    def test_resource_ceiling_and_config(self):
        self.log.write_bytes(b"x" * (server.MAX_OUTPUT + 1))
        self.assertEqual(self.lines("file", "limit=1")[0], 413)
        token = self.dir / "token"
        token.write_bytes(TOKEN + b"\n")
        conf = self.dir / "config.json"
        sources = [{"id": "example", "kind": "file", "path": str(self.log)}]
        conf.write_text(json.dumps({"token_file": str(token), "sources": sources}))
        self.assertEqual(server.read_config(conf), (TOKEN, {"example": ("file", str(self.log))}))
        for item in ({"id":"example","kind":"file","path":"/etc/../file"},
                     {"id":"example","kind":"docker","container":"--help"}, sources[0]):
            conf.write_text(json.dumps({"token_file": str(token), "sources": sources + [item]}))
            with self.assertRaises(ValueError):
                server.read_config(conf)

if __name__ == "__main__":
    unittest.main()
