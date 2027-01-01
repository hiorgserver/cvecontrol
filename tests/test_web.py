import http.client
import json
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock
from urllib.parse import urlencode

from cveabgleich import arcane, report, web
from cveabgleich.sources import Store

# Ersetzt die echten Befehle: schreibt wie 'bericht' eine Datei und scheitert auf Wunsch
FAKE = """
import os, sys, time
cmd = sys.argv[1]
print("Schritt <" + cmd + ">")
while os.path.exists("warten"): time.sleep(0.02)
if os.path.exists("fehler-" + cmd): sys.exit("Fehler: " + cmd)
if cmd == "bericht": open(sys.argv[3], "w").write("<h1>Neu</h1>%s")
""" % report.BAR


class Web(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.addCleanup(os.chdir, os.getcwd())
        os.chdir(tmp.name)
        self.job = web.Job(command=[sys.executable, "-c", FAKE])
        self.files = web.Files("daten", "produkte.json", lambda: "inventar-arcane.json")
        httpd = web.server("127.0.0.1", 0, self.job, self.files)
        httpd.RequestHandlerClass.log_message = lambda *_: None
        self.port = httpd.server_port
        threading.Thread(target=httpd.serve_forever, daemon=True).start()
        self.addCleanup(httpd.server_close)
        self.addCleanup(httpd.shutdown)
        self.addCleanup(self.finish)

    def ask(self, method, path, **headers):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        conn.request(method, path, headers={k.replace("_", "-"): v for k, v in headers.items()})
        answer = conn.getresponse()
        return answer, answer.read().decode()

    def send(self, path, **fields):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        conn.request("POST", path, urlencode(fields, doseq=True), {"Content-Type": "application/x-www-form-urlencoded"})
        answer = conn.getresponse()
        return answer.status, answer.read().decode()

    def prepare(self):
        """Zwei Server mit demselben Image ohne Version, ein nicht zugeordnetes und ein Eintrag mit Sonderfeldern."""
        entry = lambda server, image, version=None, image_id="sha256:1": {
            "server": server, "stack": "s", "image": image, "imageId": image_id, "version": version, "versionsquelle": version and "Tag"}
        self.save("inventar-arcane.json", {"stand": "x", "hinweise": [], "eintraege": [
            entry("a", "acme/agent:latest"), entry("b", "acme/agent:latest"), entry("c", "acme/agent:latest", image_id="sha256:2"),
            entry("a", "foo/<neu>:1.2.3", "1.2.3"), entry("a", "acme/app:1.0.0", "1.0.0")]})
        self.save("produkte.json", {"acme/agent": {"produkte": ["acme/agent"]},
                                    "acme/app": {"produkte": ["acme/app"], "quelle": "docker.io/acme/app", "behoben": {"CVE-1": "1.0"}}})
        store = Store("daten")
        store.db.executemany("INSERT INTO pc VALUES(?,?,?)", [("acme", "agent", "CVE-1"), ("acme", "app", "CVE-1"), ("neu", "neu", "CVE-2")])
        store.db.commit()
        store.db.close()

    def save(self, name, data):
        self.touch(name, json.dumps(data))

    def load(self, name):
        with open(name, encoding="utf-8") as f:
            return json.load(f)

    def finish(self):
        if os.path.exists("warten"):
            os.remove("warten")
        end = time.time() + 20
        while self.job.running and time.time() < end:
            time.sleep(0.02)
        self.assertFalse(self.job.running)

    def touch(self, name, text=""):
        with open(name, "w") as f:
            f.write(text)

    def test_update(self):
        self.assertIn("noch keinen Bericht", self.ask("GET", "/")[1])
        answer, _ = self.ask("POST", "/aktualisieren", Sec_Fetch_Site="same-origin")
        self.assertEqual((answer.status, answer.headers["Location"]), (303, "/stand"))
        self.finish()
        self.assertEqual(self.job.states, ["fertig"] * 3)
        body = self.ask("GET", "/")[1]
        self.assertIn("<h1>Neu</h1>", body)
        self.assertIn("href='/stand'", body)
        self.assertFalse(os.path.exists("bericht.html.neu"))
        self.assertIn("Schritt &lt;arcane&gt;", self.ask("GET", "/stand")[1])

    def test_only_one_run(self):
        self.touch("warten")
        self.assertTrue(self.job.start())
        self.assertFalse(self.job.start())
        body = self.ask("GET", "/stand")[1]
        self.assertIn("http-equiv=refresh", body)
        self.assertNotIn("<button>", body)

    def test_failed_step_keeps_going(self):
        self.touch("fehler-arcane")
        self.job.start()
        self.finish()
        self.assertEqual(self.job.states, ["fehlgeschlagen", "fertig", "fertig"])
        self.assertIn("teils auf älteren Daten", self.ask("GET", "/stand")[1])

    def test_failed_report_keeps_old_one(self):
        self.touch("bericht.html", "alt")
        self.touch("fehler-bericht")
        self.job.start()
        self.finish()
        self.assertEqual(self.ask("GET", "/")[1], "alt")
        self.assertIn("kein neuer Bericht", self.ask("GET", "/stand")[1])

    def test_hanging_step_is_stopped(self):
        self.touch("warten")
        with mock.patch.object(web, "STEP_LIMIT", 0.5):
            self.job.start()
            end = time.time() + 20
            while self.job.running and time.time() < end:
                time.sleep(0.02)
        self.assertEqual(self.job.states, ["fehlgeschlagen"] * 3)

    def test_foreign_or_get_requests_start_nothing(self):
        for headers in ({"Sec_Fetch_Site": "cross-site"}, {"Sec_Fetch_Site": "same-site"}, {"Origin": "https://boese.example.com"}):
            self.assertEqual(self.ask("POST", "/aktualisieren", **headers)[0].status, 403)
        self.assertEqual(self.ask("GET", "/aktualisieren")[0].status, 303)
        self.assertIsNone(self.job.started)

    def test_version(self):
        self.prepare()
        self.touch("bericht.html", report.BAR)
        self.assertIn("3 offene Angaben", self.ask("GET", "/")[1])
        self.assertIn("ist keine lesbare Version", self.send("/version", image="acme/agent:latest", id="sha256:1", version="neu")[1])
        self.assertEqual(self.send("/version", image="acme/agent:latest", id="sha256:1", version=" 2.45.6 ")[0], 303)
        rows = self.load("inventar-arcane.json")["eintraege"]
        self.assertEqual([r["version"] for r in rows], ["2.45.6", "2.45.6", None, "1.2.3", "1.0.0"])
        self.assertIsNone(self.load("inventar-arcane.json.alt")["eintraege"][0]["version"])
        self.assertIn("Von Hand eingetragene", self.ask("GET", "/angaben")[1])
        # ermittelte Versionen lassen sich nicht ueberschreiben
        self.assertEqual(self.send("/version", image="acme/app:1.0.0", id="sha256:1", version="9.9.9")[0], 400)
        self.send("/version", image="acme/agent:latest", id="sha256:1", version="")
        self.assertIsNone(self.load("inventar-arcane.json")["eintraege"][0]["version"])

    def test_rule(self):
        self.prepare()
        body = self.ask("GET", "/angaben")[1]
        self.assertIn("foo/&lt;neu&gt;", body)
        self.assertNotIn("<neu>", body)
        body = self.ask("GET", "/zuordnung?image=foo%2F%3Cneu%3E")[1]
        self.assertIn("value='neu/neu'", body)
        self.assertEqual(self.send("/zuordnung", image="foo/<neu>", aktion="zuordnen", produkt=["neu/neu"], name="Neu")[0], 303)
        self.assertEqual(self.load("produkte.json")["foo/<neu>"], {"produkte": ["neu/neu"], "name": "Neu"})
        for fields in ({"produkt": ["gibt/esnicht"]}, {}, {"aktion": "quatsch"}, {"image": "nicht/da", "produkt": ["neu/neu"]}):
            self.assertEqual(self.send("/zuordnung", **dict({"image": "foo/<neu>", "aktion": "zuordnen"}, **fields))[0], 400)
        self.send("/zuordnung", image="acme/app", aktion="eigen")
        rule = self.load("produkte.json")["acme/app"]
        self.assertEqual((rule["ignorieren"], rule["grund"], rule["quelle"]), (True, "eigene Images", "docker.io/acme/app"))
        self.send("/zuordnung", image="acme/app", aktion="zuordnen", produkt=["acme/app"])
        self.assertEqual(self.load("produkte.json")["acme/app"],
                         {"produkte": ["acme/app"], "quelle": "docker.io/acme/app", "behoben": {"CVE-1": "1.0"}})

    def test_search_keeps_selection(self):
        self.prepare()
        body = self.ask("GET", "/zuordnung?image=acme%2Fapp&suche=neu")[1]
        self.assertIn("value='acme/app' checked", body)
        self.assertIn("value='neu/neu'>", body)

    def test_no_edit_during_update(self):
        self.prepare()
        self.touch("warten")
        self.job.start()
        before = self.load("inventar-arcane.json")
        status, body = self.send("/version", image="acme/agent:latest", id="sha256:1", version="2.0.0")
        self.assertEqual(status, 400)
        self.assertIn("läuft eine Aktualisierung", body)
        self.assertEqual(self.load("inventar-arcane.json"), before)

    def test_report_only(self):
        self.send("/bericht")
        self.finish()
        self.assertEqual(self.job.states, ["fertig"])
        with open("lauf.log") as f:
            self.assertNotIn("arcane", f.read())

    def test_broken_file_is_shown_and_kept(self):
        self.prepare()
        self.touch("produkte.json", "{kaputt")
        self.assertEqual(self.ask("GET", "/angaben")[0].status, 400)
        self.send("/zuordnung", image="acme/app", aktion="eigen")
        with open("produkte.json") as f:
            self.assertEqual(f.read(), "{kaputt")

    def test_manual_version_after_refresh(self):
        new = lambda server, image_id: {"server": server, "image": "x:latest", "imageId": image_id, "version": None, "versionsquelle": None}
        old = {"eintraege": [dict(new("a", "1"), version="2.0.0", versionsquelle="von Hand")]}
        rows = arcane.merge(old, [new("a", "1"), new("b", "1"), new("a", "2")], [], [])
        self.assertEqual([(r["version"], r.get("zuletzt")) for r in rows["eintraege"]], [("2.0.0", None), ("2.0.0", None), (None, "2.0.0")])
        rows = arcane.merge(rows, [new("a", "2")], [], [])
        self.assertEqual(rows["eintraege"][0]["zuletzt"], "2.0.0")

    def test_without_arcane(self):
        with mock.patch.dict(os.environ):
            os.environ.pop("ARCANE_URL", None)
            os.environ["ARCANE_API_KEY"] = ""  # so kommt eine leere Angabe aus compose.yml an
            self.job.skip = web.skip_reason(self.files)
            self.assertIn("Arcane ist nicht eingerichtet", self.ask("GET", "/")[1])
            self.assertIn("Arcane ist nicht eingerichtet", self.ask("GET", "/angaben")[1])
            self.job.start()
            self.finish()
            self.assertEqual(self.job.states, ["übersprungen", "fertig", "übersprungen"])
            self.assertNotIn("class=hot>fehl", self.ask("GET", "/stand")[1])
            self.prepare()
            self.job.start()
            self.finish()
            self.assertEqual(self.job.states, ["übersprungen", "fertig", "fertig"])
            # halb eingerichtet ist ein Fehler, den der Abruf melden soll
            os.environ["ARCANE_URL"] = "https://arcane.example.com"
            self.assertIsNone(self.job.skip("arcane"))

    def test_logo(self):
        answer, body = self.ask("GET", "/logo.svg")
        self.assertEqual((answer.status, answer.headers["Content-Type"]), (200, "image/svg+xml; charset=utf-8"))
        self.assertIn("<svg", body)
        self.assertIn("img-src 'self'", answer.headers["Content-Security-Policy"])
        self.touch("bericht.html", "<title>Alt</title><h1>Alt</h1>" + report.BAR)
        for path in ("/", "/stand"):
            body = self.ask("GET", path)[1]
            self.assertIn("<link rel=icon", body)
            self.assertIn("<img src='/logo.svg'", body)

    def test_only_known_paths(self):
        self.touch("produkte.json", "geheim")
        for path in ("/produkte.json", "/../produkte.json", "/lauf.log"):
            answer, body = self.ask("GET", path)
            self.assertEqual(answer.status, 404)
            self.assertNotIn("geheim", body)
        self.assertEqual(self.ask("GET", "/gesund")[0].status, 200)
