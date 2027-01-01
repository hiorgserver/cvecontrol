import base64
import hashlib
import html
import http.client
import json
import os
import re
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
if cmd == "bericht":
    open(sys.argv[3], "w").write("<h1>Neu</h1>%s")
    open(sys.argv[5], "w").write("{}")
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
        self.assertTrue(os.path.exists("bericht.json"))
        body = self.ask("GET", "/stand")[1]
        self.assertIn("Schritt &lt;arcane&gt;", body)
        self.assertIn("<title>Aktualisierung fertig</title>", body)
        self.assertRegex(body, "class='next main' href='/bewertungen'")
        # mit offenen Angaben geht es zuerst dorthin
        self.prepare()
        self.assertRegex(self.ask("GET", "/stand")[1], r"class='next main' href='/angaben'>Weiter: \d+ offene")

    def test_only_one_run(self):
        self.touch("warten")
        self.assertTrue(self.job.start())
        self.assertFalse(self.job.start())
        body = self.ask("GET", "/stand")[1]
        self.assertIn("http-equiv=refresh", body)
        self.assertNotIn("class='done", body)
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
        body = self.ask("GET", "/stand")[1]
        self.assertIn("kein neuer Bericht", body)
        self.assertNotIn("class='next", body)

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

    def test_stack(self):
        self.prepare()
        self.assertIn("/stack?name=s'>ganzen Stack zuordnen", self.ask("GET", "/angaben")[1])
        self.assertIn("value='acme/app' checked", self.ask("GET", "/stack?name=s&suche=acme")[1].split("Welches Image")[1])
        fields = dict(stack="s", aktion="zuordnen", produkt=["acme/app"], name="Acme")
        self.assertEqual(self.send("/zuordnung", version_von="nicht/da", **fields)[0], 400)
        self.assertEqual(self.send("/zuordnung", version_von="acme/app", **fields)[0], 303)
        self.assertEqual(self.load("produkte.json")["stack:s"], {"produkte": ["acme/app"], "name": "Acme", "version_von": "acme/app"})
        # weder die uebrigen Images noch deren fehlende Versionen sind noch offen
        self.assertIn("Es fehlen keine Angaben", self.ask("GET", "/angaben")[1])
        self.assertEqual(self.send("/zuordnung", stack="s", aktion="einzeln")[0], 303)
        self.assertNotIn("stack:s", self.load("produkte.json"))
        self.assertEqual(self.ask("GET", "/stack?name=fremd")[0].status, 400)

    def test_ignore_stacks(self):
        self.prepare()
        before = self.load("produkte.json")
        self.assertEqual(self.send("/ignorieren", aktion="ignorieren", eintrag=["s"], grund=" ")[0], 400)
        self.assertEqual(self.send("/ignorieren", aktion="ignorieren", eintrag=["fremd"], grund="intern")[0], 400)
        self.assertEqual(self.send("/ignorieren", aktion="ignorieren", grund="intern")[0], 400)
        self.assertEqual(self.load("produkte.json"), before)
        self.assertEqual(self.send("/ignorieren", aktion="ignorieren", eintrag=["s"], grund="nur <intern>")[0], 303)
        self.assertEqual(self.load("produkte.json")["stack:s"], {"ignorieren": True, "grund": "nur <intern>"})
        body = self.ask("GET", "/angaben")[1]
        for text in ("Es fehlen keine Angaben", "1 ignoriert", "nur &lt;intern&gt;"):
            self.assertIn(text, body)
        everything = self.ask("GET", "/zuordnungen.json?umfang=alle")[1]
        self.assertIn("keine neuen Zuordnungen", self.upload(everything)[1])
        self.assertEqual(self.send("/ignorieren", aktion="zeigen", eintrag=["s"])[0], 303)
        self.assertEqual(self.load("produkte.json"), before)
        # eine fruehere Zuordnung des Stacks ruht nur
        self.send("/zuordnung", stack="s", aktion="zuordnen", produkt=["acme/app"], version_von="acme/app")
        rule = self.load("produkte.json")["stack:s"]
        self.send("/ignorieren", aktion="ignorieren", eintrag=["s"], grund="intern")
        self.assertIn("keine neuen Zuordnungen", self.upload(self.ask("GET", "/zuordnungen.json?umfang=alle")[1])[1])
        self.send("/ignorieren", aktion="zeigen", eintrag=["s"])
        self.assertEqual(self.load("produkte.json")["stack:s"], rule)

    def test_ignore_image_in_one_stack(self):
        self.prepare()
        before = self.load("produkte.json")
        self.assertIn("value='s/foo/&lt;neu&gt;'", self.ask("GET", "/angaben")[1])
        self.assertEqual(self.send("/ignorieren", aktion="ignorieren", eintrag=["s/fremd"], grund="intern")[0], 400)
        self.assertEqual(self.send("/ignorieren", aktion="ignorieren", eintrag=["s/foo/<neu>"], grund="nur intern")[0], 303)
        self.assertEqual(self.load("produkte.json")["stack:s/foo/<neu>"], {"ignorieren": True, "grund": "nur intern"})
        body = self.ask("GET", "/angaben")[1]
        self.assertIn("1 ignoriert", body)
        self.assertNotIn("Nicht zugeordnete Images", body)
        self.assertEqual(self.send("/ignorieren", aktion="zeigen", eintrag=["s/foo/<neu>"])[0], 303)
        self.assertEqual(self.load("produkte.json"), before)

    def upload(self, text):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        body = ("--XX\r\nContent-Disposition: form-data; name=\"datei\"; filename=\"z.json\"\r\nContent-Type: application/json"
                "\r\n\r\n%s\r\n--XX--\r\n" % text).encode()
        conn.request("POST", "/zuordnungen", body, {"Content-Type": "multipart/form-data; boundary=XX"})
        answer = conn.getresponse()
        return answer.status, answer.read().decode()

    def test_exchange(self):
        self.prepare()
        answer, body = self.ask("GET", "/zuordnungen.json")
        self.assertIn("attachment", answer.headers["Content-Disposition"])
        data = json.loads(body)
        self.assertEqual((list(data["stacks"]), list(data["images"])), (["s"], ["foo/<neu>"]))
        self.assertEqual(data["images"]["foo/<neu>"]["vorschlaege"], {"neu/neu": 1})
        self.assertFalse(data["stacks"]["s"]["images"]["acme/agent"]["version_bekannt"])
        before = self.load("produkte.json")
        data["images"]["foo/<neu>"]["zuordnung"] = {"produkte": ["neu/neu"], "name": "Neu"}
        data["images"]["acme/app"] = {"zuordnung": {"produkte": ["acme/agent"]}}
        status, body = self.upload("Hier ist die Datei:\n```json\n%s\n```" % json.dumps(data))
        self.assertEqual(status, 200)
        self.assertIn("2 Änderungen", body)
        self.assertNotIn("<neu>", body)
        self.assertEqual(self.load("produkte.json"), before)  # erst nach der Bestaetigung
        chosen = [html.unescape(v) for v in re.findall(r"name=neu value='([^']*)'", body)]
        self.assertEqual(self.send("/zuordnungen/speichern", neu=chosen)[0], 303)
        rules = self.load("produkte.json")
        self.assertEqual(rules["foo/<neu>"], {"produkte": ["neu/neu"], "name": "Neu"})
        self.assertEqual(rules["acme/app"], {"produkte": ["acme/agent"], "quelle": "docker.io/acme/app", "behoben": {"CVE-1": "1.0"}})
        everything = self.ask("GET", "/zuordnungen.json?umfang=alle")[1]
        self.assertIn("keine neuen Zuordnungen", self.upload(everything)[1])

    def test_exchange_special_fields(self):
        self.prepare()
        file = lambda rule: json.dumps({"format": "cvecontrol-zuordnung", "images": {"foo/<neu>": {"zuordnung": rule}}})
        good = {"produkte": ["neu/neu"], "zaehlt_als": {"7.6": "3.6", "*": "RELEASE.2025-10-15T17-29-55Z"}, "vorbehalt": "<eigene Fixes>",
                "behoben": {"CVE-2026-1234": "7.6.2"}, "quelle": "docker.io/neu/neu"}
        body = self.upload(file(good))[1]
        # wer Luecken ausblendet, muss beim Pruefen zu sehen sein
        for text in ("7.6 → 3.6", "gilt als behoben: CVE-2026-1234 → 7.6.2", "&lt;eigene Fixes&gt;"):
            self.assertIn(text, body)
        self.send("/zuordnungen/speichern", neu=[html.unescape(re.search(r"name=neu value='([^']*)'", body).group(1))])
        self.assertEqual(self.load("produkte.json")["foo/<neu>"], good)
        self.assertIn("keine neuen Zuordnungen", self.upload(file(good))[1])
        for bad in ({"zaehlt_als": "3.6"}, {"zaehlt_als": {"7.6": "x"}}, {"behoben": {"egal": "1.0"}}, {"behoben": {"CVE-2026-1234": 1}},
                    {"quelle": "http://intern/x"}, {"vorbehalt": ["x"]}):
            self.assertIn("Nicht übernommen", self.upload(file(dict(good, **bad)))[1], bad)
        self.assertIn("nur zusammen mit", self.upload(file({"ignorieren": True, "behoben": good["behoben"]}))[1])
        self.assertNotIn("7.6", self.ask("GET", "/zuordnungen.json?umfang=alle")[1].split('"images"', 1)[1])

    def test_exchange_rejects(self):
        self.prepare()
        for text in ("kein json", "{}", '{"format": "cvecontrol-zuordnung", "images": []'):
            self.assertEqual(self.upload(text)[0], 400)
        wrong = {"gibt/neu": {"produkte": ["gibt/neu"]}, "x": {"produkte": "acme/app"}, "y": {"ignorieren": True, "produkte": ["acme/app"]},
                 "z": {"befehl": "x"}, "q": ["acme/app"]}
        for new in wrong.values():
            text = json.dumps({"format": "cvecontrol-zuordnung", "images": {"foo/<neu>": {"zuordnung": new}}})
            self.assertIn("Nicht übernommen", self.upload(text)[1])
        text = json.dumps({"format": "cvecontrol-zuordnung", "images": {"fremd/app": {"zuordnung": {"ignorieren": True}}},
                           "stacks": {"s": {"zuordnung": {"produkte": ["gibt/neu"], "version_von": "acme/app"}}}})
        body = self.upload(text)[1]
        self.assertIn("steht nicht im Inventar", body)
        self.assertIn("ähnlich: neu/neu", body)
        raw = json.dumps({"art": "images", "name": "foo/<neu>", "neu": {"produkte": ["gibt/esnicht"]}})
        for bad in (raw, "x", '{"art": "sonst", "name": "a", "neu": {}}'):
            self.assertEqual(self.send("/zuordnungen/speichern", neu=[bad])[0], 400)
        self.assertNotIn("foo/<neu>", self.load("produkte.json"))

    def post_json(self, path, data):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        self.addCleanup(conn.close)
        conn.request("POST", path, json.dumps(data).encode(), {"Content-Type": "application/json"})
        answer = conn.getresponse()
        return answer.status, json.loads(answer.read().decode())

    def link(self):
        self.assertEqual(self.send("/ki", aktion="neu")[0], 303)
        return re.search(r"http://127[^/]+(/ki/[\w-]{40,})", self.ask("GET", "/angaben")[1]).group(1)

    def test_copy_button(self):
        self.prepare()
        body = self.ask("GET", "/angaben")[1]
        self.assertNotIn("<script>", body)
        self.assertLess(body.index("Mit KI zuordnen"), body.index("Nicht zugeordnete Images"))
        self.link()
        answer, body = self.ask("GET", "/angaben?neu=1")
        self.assertIn("id=kopieren", body)
        script = re.search("<script>(.*?)</script>", body, re.S).group(1)
        digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
        self.assertIn("script-src 'sha256-%s'" % digest, answer.headers["Content-Security-Policy"])

    def test_link(self):
        self.prepare()
        link = self.link()
        guide = self.ask("GET", link, X_Forwarded_Proto="https")[1]
        self.assertIn("https://127.0.0.1:%d%s/ergebnis" % (self.port, link), guide)
        text = self.ask("GET", link + "/liste")[1]
        self.assertEqual(list(json.loads(text)["images"]), ["foo/<neu>"])
        for secret in ("1.2.3", "sha256", "server"):
            self.assertNotIn(secret, text)
        self.assertEqual(json.loads(self.ask("GET", link + "/suche?q=ACME+ag")[1])["treffer"], {"acme/agent": 1})
        self.assertEqual(self.ask("GET", link + "/suche")[0].status, 400)
        before = self.load("produkte.json")
        status, got = self.post_json(link + "/ergebnis", {
            "images": {"foo/<neu>": {"zuordnung": {"produkte": ["gibt/neu"]}}, "acme/app": {"produkte": ["acme/agent"]}},
            "stacks": {"s": {"zuordnung": {"name": "Acme", "produkte": ["acme/app"], "version_von": "acme/app"}}}})
        self.assertEqual((status, got["angenommen"], len(got["fehler"])), (200, ["s"], 2))
        self.assertEqual(self.post_json(link + "/ergebnis", {"images": {"foo/<neu>": {
            "zuordnung": {"produkte": ["neu/neu"]}, "hinweis": "<b>geraten</b>"}}})[1],
                         {"angenommen": ["foo/<neu>"], "fehler": []})
        self.assertEqual(self.load("produkte.json"), before)  # nur Vorschlaege
        self.assertEqual(json.loads(self.ask("GET", link + "/liste")[1])["images"]["foo/<neu>"]["vorgeschlagen"], {"produkte": ["neu/neu"]})
        self.assertIn("&lt;b&gt;geraten", self.ask("GET", "/vorschlaege")[1])
        self.assertIn("2 Vorschläge", self.ask("GET", "/angaben")[1])
        chosen = [html.unescape(v) for v in re.findall(r"name=neu value='([^']*)'", self.ask("GET", "/vorschlaege")[1])]
        self.send("/zuordnungen/speichern", neu=[c for c in chosen if "stacks" in c])
        self.assertIn("stack:s", self.load("produkte.json"))
        self.assertNotIn("foo/<neu>", self.load("produkte.json"))
        self.assertIn("1 Vorschläge", self.ask("GET", "/angaben")[1])
        self.send("/vorschlaege")
        self.assertNotIn("Vorschläge der KI</b>", self.ask("GET", "/angaben")[1])

    def test_link_product(self):
        self.prepare()
        link = self.link()
        record = {"CVE-1": {"opencve": {"title": {"data": "Kurz"}, "description": {"data": "Lang"}}}}
        with mock.patch.object(Store, "kb_records", return_value=record):
            got = json.loads(self.ask("GET", link + "/produkt?name=acme/app")[1])
        self.assertEqual(got, {"produkt": "acme/app", "anzahl": 1, "neueste": {"CVE-1": "Kurz – Lang"}})
        self.assertEqual(self.ask("GET", link + "/produkt?name=x/y")[0].status, 400)

    REASON = "Das Modul ist laut mitgelieferter nginx.conf nicht aktiv."

    def report(self, version="1.0", app="26.1"):
        cve = lambda n, hot=False: {"id": "CVE-2026-%d" % n, "titel": "<t>", "cvss": 7.5, "ausgenutzt": hot, "grund": "ungenau"}
        part = {"stack": "s", "image": "nginx", "images": ["nginx"], "name": "nginx", "version": version, "stack_version": app,
                "server": "geheimer-server", "betroffen": [cve(1), cve(2, True)], "unklar": [cve(3)], "dienste": ["web"]}
        self.save("bericht.json", {"eintraege": [{"stack": "s", "komponenten": [part]}]})

    def rating_link(self):
        self.send("/ki", aktion="neu", zweck="bewertung")
        return re.search(r"http://127[^/]+(/ki/[\w-]{40,})", self.ask("GET", "/bewertungen")[1]).group(1)

    def test_rating(self):
        self.prepare()
        self.assertIn("fehlt ein aktueller Bericht", self.ask("GET", "/bewertungen")[1])
        self.report()
        link = self.rating_link()
        self.assertIn(link + "/cve?id=", self.ask("GET", link)[1])
        text = self.ask("GET", link + "/liste")[1]
        self.assertNotIn("geheimer-server", text)
        part = json.loads(text)["stacks"][0]["komponenten"][0]
        self.assertEqual([c["id"] for c in part["cves"]], ["CVE-2026-1", "CVE-2026-2"])
        self.assertIn("CVE-2026-3", self.ask("GET", link + "/liste?unklar=1")[1])
        self.assertEqual(json.loads(self.ask("GET", link + "/liste?stack=x")[1]), {"stacks": [], "versionsabgleich_unklar": 0})
        self.assertEqual(json.loads(text)["versionsabgleich_unklar"], 1)
        record = {"CVE-2026-1": {"opencve": {"description": {"data": "Lang"}, "metrics": {"cvssV3_1": {"data": {"score": 7.5, "vector": "V"}}}}}}
        with mock.patch.object(Store, "kb_records", return_value=record):
            got = json.loads(self.ask("GET", link + "/cve?id=CVE-2026-1")[1])["cves"][0]
        self.assertEqual((got["beschreibung"], got["cvss"]), ("Lang", {"cvssV3_1": {"wert": 7.5, "vektor": "V"}}))
        item = {"stack": "s", "image": "nginx", "version": "1.0", "cves": ["CVE-2026-1", "CVE-2026-2"], "urteil": "ignorieren",
                "begruendung": self.REASON}
        bad = [dict(item, version="9"), dict(item, begruendung="egal"), dict(item, urteil="relevant"), dict(item, cves="CVE-2026-1"),
               dict(item, cves=["CVE-2026-9"]), "x"]
        got = self.post_json(link + "/ergebnis", {"bewertungen": bad})[1]
        self.assertEqual((got["angenommen"], len(got["fehler"])), ([], len(bad)))
        self.assertEqual(self.post_json(link + "/ergebnis", {"bewertungen": [item]})[1]["fehler"], [])
        self.assertIn("vorgeschlagen", self.ask("GET", link + "/liste")[1])
        self.assertFalse(os.path.exists("bewertungen.json"))
        body = self.ask("GET", "/bewertungen/vorschlaege")[1]
        # aktiv ausgenutzte sind nicht vorausgewaehlt
        self.assertEqual([bool(m) for m in re.findall(r"name=neu value='[^']*'( checked)?", body)], [True, False])
        self.assertNotIn("<t>", body)
        first = html.unescape(re.findall(r"name=neu value='([^']*)'", body)[0])
        self.assertEqual(self.send("/bewertungen/speichern", neu=[first])[0], 303)
        saved = self.load("bewertungen.json")["bewertungen"]
        self.assertEqual([(r["cve"], r["version"], r["stack_version"]) for r in saved], [("CVE-2026-1", "1.0", "26.1")])
        self.assertNotIn('"CVE-2026-1"', self.ask("GET", link + "/liste")[1])
        self.assertIn("1 Vorschläge", self.ask("GET", "/bewertungen")[1])
        # neue Version der Anwendung: wieder offen, mit der alten Begruendung
        self.report(app="26.2")
        self.assertIn(self.REASON, self.ask("GET", link + "/liste")[1])
        body = self.ask("GET", "/bewertungen")[1]
        self.assertIn("gilt nicht mehr", body)
        gone = html.unescape(re.search(r"name=weg value='([^']*)'", body).group(1))
        self.send("/bewertungen/entfernen", weg=[gone])
        self.assertEqual(self.load("bewertungen.json"), {"bewertungen": []})
        self.assertEqual(self.send("/bewertungen/speichern", neu=["x"])[0], 400)

    def test_links_are_separate(self):
        self.prepare()
        self.report()
        mapping, rating = self.link(), self.rating_link()
        self.assertNotIn("CVE-2026", self.ask("GET", mapping + "/liste")[1])
        self.assertEqual(self.ask("GET", mapping + "/cve?id=CVE-2026-1")[0].status, 400)
        self.assertEqual(self.ask("GET", rating + "/suche?q=acme")[0].status, 400)
        self.send("/ki", aktion="ende", zweck="bewertung")
        self.assertEqual([self.ask("GET", p)[0].status for p in (mapping, rating)], [200, 404])

    def test_link_ends(self):
        self.prepare()
        old, link = self.link(), self.link()
        self.assertEqual([self.ask("GET", p)[0].status for p in (old, link)], [404, 200])
        later = time.time() + 3601
        with mock.patch("cveabgleich.ki.time.time", lambda: later):
            self.assertEqual(self.ask("GET", link + "/liste")[0].status, 404)
        self.send("/ki", aktion="ende")
        self.assertEqual(self.ask("GET", link)[0].status, 404)

    def test_link_opens_nothing_else(self):
        """Der Proxy laesst alles unter /ki/ ohne Anmeldung durch."""
        self.prepare()
        for path in ("/ki/", "/ki/x", "/ki/x/liste", "/ki/../angaben", "/ki/%2e%2e/angaben", "/ki//angaben", "/ki/?name=s"):
            for method in ("GET", "POST"):
                answer, body = self.ask(method, path)
                self.assertEqual(answer.status, 404, path)
                self.assertNotIn("acme", body)
        link = self.link()
        for path in ("/angaben", "/../../angaben", "/stand"):
            self.assertEqual(self.ask("GET", link + path)[0].status, 400)
        self.assertEqual(self.ask("POST", link + "/liste")[0].status, 400)
        self.assertEqual(self.ask("POST", "/ki", Sec_Fetch_Site="cross-site")[0].status, 403)

    def test_token_is_not_logged(self):
        handler = web.Handler.__new__(web.Handler)
        handler.path = "/ki/geheim/liste"
        with mock.patch.object(web.BaseHTTPRequestHandler, "log_message") as log:
            web.Handler.log_message(handler, '"%s" %s', "GET /ki/geheim/liste HTTP/1.1", "200")
        self.assertEqual(log.call_args[0][1], "GET /ki/***/liste HTTP/1.1")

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
