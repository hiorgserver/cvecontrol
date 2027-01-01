import contextlib
import io
import json
import os
import stat
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, HTTPServer
from unittest import mock
from urllib.parse import parse_qs, urlsplit

from cveabgleich import arcane, cli, tags
from cveabgleich.env import load_env
from cveabgleich.sources import SourceError

KEY = "arc_testwert"
OCI = "org.opencontainers.image."


def box(image, name="c", image_id=None, state="running", update=None, **labels):
    return {"image": image, "imageId": image_id or "sha256:" + image.replace("/", "_"), "names": ["/" + name],
            "state": state, "labels": {OCI + k.replace("_", "."): v for k, v in labels.items()}, "updateInfo": update}


def read(path):
    with open(path) as f:
        return json.load(f)


def save(path, data):
    with open(path, "w") as f:
        json.dump(data, f)


def info(**kw):
    return {"checkTime": "2026-12-25T10:00:00Z", "hasUpdate": False, "error": "", "updateType": "digest", **kw}


class FakeArcane(BaseHTTPRequestHandler):
    agents, containers, images, seen = [], {}, {}, []

    def do_GET(self):
        url = urlsplit(self.path)
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        type(self).seen.append((self.command, url.path))
        if url.path.startswith("/umleitung"):
            self.send_response(302)
            self.send_header("Location", "/api/agents")
            self.end_headers()
            return
        if self.headers.get("X-Api-Key") != KEY:
            return self.reply(401, {})
        parts = url.path.split("/")[2:]
        if parts == ["agents"]:
            return self.page(self.agents, query)
        if parts[2] == "containers":
            rows = self.containers.get(parts[1])
            return self.reply(502, {}) if rows is None else self.page(rows, query)
        body = self.images.get(parts[3].replace("%3A", ":"))
        return self.reply(200, {"success": True, "data": body}) if body else self.reply(403, {})

    def page(self, rows, q):
        start, limit = int(q.get("start", 0)), int(q.get("limit", 20))
        self.reply(200, {"success": True, "data": rows[start:start + limit], "pagination": {"totalItems": len(rows)}})

    def reply(self, code, body):
        raw = json.dumps(body).encode()
        self.send_response(code)
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, *_):
        pass


class Server(unittest.TestCase):
    def setUp(self):
        self.api = type("Api", (FakeArcane,), {"agents": [], "containers": {}, "images": {}, "seen": []})
        self.http = HTTPServer(("127.0.0.1", 0), self.api)
        threading.Thread(target=self.http.serve_forever, daemon=True).start()
        self.addCleanup(self.http.server_close)
        self.addCleanup(self.http.shutdown)
        self.url = "http://127.0.0.1:%d" % self.http.server_port

    def collect(self, **kw):
        return arcane.collect(arcane.Client(self.url, KEY), lambda *_: None, **kw)

    def test_collect(self):
        self.api.agents = [{"id": "0", "name": "vps1", "enabled": True}, {"id": "b", "name": "vps2", "enabled": True},
                           {"id": "c", "name": "aus", "enabled": False}]
        self.api.containers = {"0": [
            box("n8nio/n8n:2.35.1", "n8n", update=info(hasUpdate=True, updateType="tag", latestVersion="2.50.19")),
            box("redis:7.2-alpine", "r1", "sha256:r", update=info()), box("redis:7.2-alpine", "r2", "sha256:r"),
            box("alt/app:1.0.0", state="exited"),
            box("sha256:abc", "ohne-tag", "sha256:abc")]}
        self.api.images = {"sha256:r": {"config": {"env": ["PATH=/x", "REDIS_VERSION=7.2.5"]}},
                           "sha256:abc": {"repoTags": ["org/tool:3.2.1"]}}
        entries, notes, missing = self.collect()
        self.assertEqual([(e["image"], e["version"], e["container"]) for e in entries], [
            ("n8nio/n8n:2.35.1", "2.35.1", ["n8n"]), ("redis:7.2-alpine", "7.2.5", ["r1", "r2"]),
            ("org/tool:3.2.1", "3.2.1", ["ohne-tag"])])
        self.assertEqual(entries[0]["neueste"], "2.50.19")
        self.assertEqual(entries[1]["arcane"], {"status": "aktuell"})
        self.assertEqual(missing, ["vps2"])
        self.assertTrue(any("gestoppte" in n for n in notes))
        self.assertEqual({m for m, _ in self.api.seen}, {"GET"})
        self.assertNotIn("PATH", json.dumps(entries))

    def test_stacks(self):
        def part(image, service, image_id):
            c = box(image, service, image_id)
            c["labels"].update({"com.docker.compose.project": "shop", "com.docker.compose.service": service})
            return c
        self.api.agents = [{"id": "0", "name": "a"}]
        self.api.containers = {"0": [part("x/app:1.0.0", "web", "sha256:1"), part("x/app:1.0.0", "cron", "sha256:1"),
                                     box("x/app:1.0.0", image_id="sha256:1"), part("sha256:2", "db", "sha256:2")]}
        self.api.images = {"sha256:2": {"repoDigests": ["postgres@sha256:3"], "config": {"env": ["PG_VERSION=17.11"]}}}
        got = self.collect()[0]
        self.assertEqual([(e["stack"], e["dienste"], e.get("tag_unbekannt")) for e in got],
                         [("shop", ["web", "cron"], None), (None, [], None), ("shop", ["db"], True)])

    def test_base_of_own_images(self):
        self.api.agents = [{"id": "0", "name": "a"}]
        self.api.containers = {"0": [box("firma/web:1.2.3", image_id="sha256:1"), box("x/app:1.2.3", image_id="sha256:2")]}
        self.api.images = {"sha256:1": {"config": {"env": ["PHP_VERSION=8.4.29", "DB_PASSWORD=geheim"]}}}
        own, other = self.collect(own=lambda repo: repo == "firma/web")[0]
        self.assertEqual(own["basis"], [{"name": "php", "version": "8.4.29"}])
        self.assertNotIn("basis", other)
        self.assertNotIn("geheim", json.dumps(own))

    def test_digests_for_registry_lookup(self):
        self.api.agents = [{"id": "0", "name": "a"}]
        self.api.containers = {"0": [box("x/app:latest", image_id="sha256:1"), box("x/app:1.2.3", image_id="sha256:2")]}
        self.api.images = {"sha256:1": {"repoDigests": ["x/app@sha256:9"]}}
        first, exact = self.collect()[0]
        self.assertEqual(first["pruefsummen"], ["sha256:1", "sha256:9"])
        self.assertNotIn("pruefsummen", exact)
        # gleicher Inhalt: das letzte Ergebnis gilt weiter, auch wenn die Registry gerade nicht antwortet
        old = {"eintraege": [dict(first, version="4.0.1", versionsquelle="Registry")]}
        merged = arcane.merge(old, [first], [], [])["eintraege"][0]
        self.assertEqual((merged["version"], merged["versionsquelle"]), ("4.0.1", "Registry"))

    def test_paging(self):
        self.api.agents = [{"id": "0", "name": "a"}]
        self.api.containers = {"0": [box("x/a%d:1.0.0" % i) for i in range(250)]}
        self.assertEqual(len(self.collect()[0]), 250)

    def test_denied_image_details_are_reported(self):
        self.api.agents = [{"id": "0", "name": "a"}]
        self.api.containers = {"0": [box("nextcloud:apache")]}
        entries, notes, _ = self.collect()
        self.assertIsNone(entries[0]["version"])
        self.assertIn("Berechtigung", notes[0])

    def test_wrong_key_and_redirect(self):
        with self.assertRaisesRegex(SourceError, "Schlüssel ungültig") as ctx:
            list(arcane.Client(self.url, "geheim123").pages("/agents"))
        self.assertNotIn("geheim123", str(ctx.exception))
        with self.assertRaisesRegex(SourceError, "Weiterleitung"):
            arcane.Client(self.url + "/umleitung", KEY).get("/agents")

    def test_command_keeps_manual_versions_and_offline_servers(self):
        self.api.agents = [{"id": "0", "name": "a"}, {"id": "1", "name": "b"}]
        self.api.containers = {"0": [box("x/app:latest", image_id="sha256:1")], "1": [box("y/app:1.0.0")]}
        self.api.images = {"sha256:1": {"config": {}}, "sha256:2": {"config": {}}}
        registry = mock.Mock(tags=mock.Mock(return_value=[]))
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"ARCANE_API_KEY": KEY}), \
                mock.patch.object(tags, "Registry", return_value=registry):
            path = tmp + "/inv.json"

            def run():
                with contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    return cli.main(["--inventar", path, "arcane", "--url", self.url])

            self.assertEqual(run(), 0)
            if os.name != "nt":
                self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
            data = read(path)
            self.assertNotIn(KEY, json.dumps(data))
            data["eintraege"][0]["version"] = "4.5.6"
            save(path, data)
            self.api.containers.pop("1")
            self.assertEqual(run(), 0)
            rows = read(path)["eintraege"]
            self.assertEqual([(r["version"], r.get("veraltet")) for r in rows], [("4.5.6", None), ("1.0.0", True)])
            # neues Image: die alte Handangabe gilt nicht mehr
            self.api.containers["0"] = [box("x/app:latest", image_id="sha256:2")]
            run()
            self.assertIsNone(read(path)["eintraege"][0]["version"])
            # kein Server lesbar: alte Datei bleibt
            before = read(path)
            self.api.containers.clear()
            self.assertEqual(run(), 1)
            self.assertEqual(read(path), before)
            save(path, [])
            self.assertEqual(run(), 1)


class Rules(unittest.TestCase):
    def find(self, image, env=(), **labels):
        repo, tag = cli.split_image(image)
        got = {OCI + k.replace("_", "."): v for k, v in labels.items()}
        return arcane.find_version(repo, tag, got, lambda: {"config": {"env": list(env)}})[0]

    def test_versions(self):
        self.assertEqual(self.find("postgres:16", ["PG_MAJOR=16", "PG_VERSION=16.4-1.pgdg120+1"]), "16.4-1.pgdg120+1")
        self.assertEqual(self.find("mariadb:11.4", ["MARIADB_VERSION=1:11.4.3+maria~ubu2404"]), "11.4.3+maria~ubu2404")
        self.assertEqual(self.find("nextcloud:apache", ["PHP_VERSION=8.3.1", "NEXTCLOUD_VERSION=31.0.5"]), "31.0.5")
        self.assertEqual(self.find("x/app:latest", version="v2.1.0"), "v2.1.0")

    def test_inherited_or_contradicting_labels(self):
        self.assertIsNone(self.find("x/app:latest", version="24.04", ref_name="ubuntu"))
        self.assertIsNone(self.find("mongo:latest", version="22.04"))
        self.assertEqual(self.find("x/cal:2024.07.11", version="v4.2.5"), "v4.2.5")  # Tag ist nur ein Datum
        self.assertEqual(self.find("x/cal:2024.07.11"), "2024.07.11")
        self.assertEqual(self.find("x/app:7.2", version="8.0.1"), "7.2")
        self.assertIsNone(self.find("x/app:latest", version="main"))

    def test_label_of_runtime_image(self):
        self.assertIsNone(self.find("x/app:latest", version="1.20.1-alpine-slim", title="docker-nginx-unprivileged"))
        self.assertIsNone(self.find("x/app:latest", ["NGINX_VERSION=1.20.1"], version="1.20.1-alpine-slim"))
        self.assertEqual(self.find("x/app:latest", ["NGINX_VERSION=1.20.1"], version="4.5.6"), "4.5.6")
        self.assertEqual(self.find("x/nginx-tool:latest", version="1.20.1", title="nginx-tool"), "1.20.1")
        state = arcane.update_state(info(hasUpdate=True, latestVersion="9.9.9"), "2.0.0", {OCI + "title": "docker-nginx",
                                    OCI + "version": "9.9.9"}, "x/app")
        self.assertNotIn("neueste", state)

    def test_update_state(self):
        up = lambda **kw: arcane.update_state(info(hasUpdate=True, **kw), "2.0.0", {})
        self.assertEqual(up(updateType="tag", latestVersion="2.1.0")["neueste"], "2.1.0")
        self.assertNotIn("neueste", up(latestVersion="24.04"))  # Label evtl. vom Grundimage
        self.assertNotIn("neueste", up(updateType="tag", latestVersion="1.9.0"))
        self.assertEqual(arcane.update_state(None, "1", {})["status"], "ungeprüft")
        self.assertEqual(arcane.update_state(info(error="limit"), "1", {})["status"], "fehler")

    def test_url_and_key_file(self):
        for bad in ("http://arcane.example.com", "ftp://x", "arcane.example.com", "https://a:b@x"):
            with self.assertRaises(SourceError):
                arcane.check_url(bad)
        self.assertEqual(arcane.check_url("https://a.example.com/api/"), "https://a.example.com")
        arcane.check_url("http://10.0.0.5:3552")
        with tempfile.TemporaryDirectory() as tmp, mock.patch.object(arcane, "KEY_FILE", tmp + "/k"), \
                mock.patch.dict(os.environ, {"ARCANE_API_KEY": ""}):
            with open(tmp + "/k", "w") as f:
                f.write(KEY + "\n")
            os.chmod(tmp + "/k", 0o644)
            if os.name != "nt":
                with self.assertRaisesRegex(SourceError, "chmod 600"):
                    arcane.read_key()
            os.chmod(tmp + "/k", 0o600)
            self.assertEqual(arcane.read_key(), KEY)

    def test_env_file(self):
        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(os.environ, {"X_URL": "gesetzt"}):
            path = tmp + "/.env"
            with open(path, "w") as f:
                f.write("# Kommentar\n\nX_URL=datei\nexport X_KEY='a=b'\nX_LEER=\n")
            os.chmod(path, 0o644)
            if os.name != "nt":
                with self.assertRaisesRegex(SourceError, "chmod 600"):
                    load_env(path)
            os.chmod(path, 0o600)
            load_env(path)
            self.assertEqual((os.environ["X_URL"], os.environ["X_KEY"]), ("gesetzt", "a=b"))
            self.assertNotIn("X_LEER", os.environ)

    def test_hidden_images_are_listed(self):
        got = cli.hidden([{"image": "eigen/x:1"}, {"image": "a:1"}], {"eigen/x": {"ignorieren": True, "grund": "eigene"}})
        self.assertEqual(got, ["Ausgeblendet (eigene): eigen/x"])

    def test_grouping(self):
        inv = [{"image": "a:1.0.0", "server": s, "version": "1.0.0"} for s in ("x", "y", "x")]
        inv += [{"image": "b:v1.0.0", "server": "z"}, {"image": "eigen:1", "server": "z"}, {"image": "a:1.1", "server": "z"}]
        same = {"produkte": ["v/p"], "name": "P"}
        got = cli.grouped(inv, {"a": same, "b": same, "eigen": {"ignorieren": True}})
        self.assertEqual([(g["name"], g["version"], g["servers"]) for g in got],
                         [("P", "1.0.0", ["x", "y", "z"]), ("P", "1.1", ["z"])])


if __name__ == "__main__":
    unittest.main()
