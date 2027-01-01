import http.client
import os
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

from cveabgleich import report, web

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
        httpd = web.server("127.0.0.1", 0, self.job)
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

    def test_only_known_paths(self):
        self.touch("produkte.json", "geheim")
        for path in ("/produkte.json", "/../produkte.json", "/lauf.log"):
            answer, body = self.ask("GET", path)
            self.assertEqual(answer.status, 404)
            self.assertNotIn("geheim", body)
        self.assertEqual(self.ask("GET", "/gesund")[0].status, 200)
