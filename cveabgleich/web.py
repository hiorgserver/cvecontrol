"""Kleiner Webserver: liefert den Bericht aus und stoesst die Aktualisierung an.

Ohne eigene Anmeldung, gedacht fuer den Betrieb hinter einem Reverse-Proxy mit Anmeldung.
Die Schritte laufen als eigene Prozesse ueber die normalen Befehle: Ein Fehler darin reisst den Server nicht mit,
und der Speicher ist danach wieder frei.
"""
import html
import os
import signal
import subprocess
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit

from . import report

REPORT = "bericht.html"
LOG = "lauf.log"
STEP_LIMIT = 2 * 3600  # haengt ein Abruf, darf er die naechste Aktualisierung nicht fuer immer sperren
STEPS = (("Software und Versionen aus Arcane lesen", ["arcane"]),
         ("CVE-Daten aktualisieren", ["aktualisieren"]),
         ("Bericht erstellen", ["bericht", "--html", REPORT + ".neu"]))


def _clock(stamp):
    return time.strftime("%d.%m.%Y %H:%M", time.localtime(stamp))


class Job:
    """Hoechstens ein Lauf gleichzeitig."""

    def __init__(self, options=(), command=None):
        self.command = command or [sys.executable, "-m", "cveabgleich", *options]
        self.lock = threading.Lock()
        self.running, self.started, self.ended, self.states = False, None, None, []

    def start(self):
        with self.lock:
            if self.running:
                return False
            self.running, self.started, self.ended = True, time.time(), None
            self.states = ["offen"] * len(STEPS)
        threading.Thread(target=self._run, daemon=True).start()
        return True

    def _run(self):
        try:
            with open(LOG, "w", encoding="utf-8") as log:
                for i, (name, args) in enumerate(STEPS):
                    self.states[i] = "läuft"
                    log.write("== %s ==\n" % name)
                    log.flush()
                    # Nach einem Fehler geht es weiter: Ein Bericht aus teils aelteren Daten ist besser als keiner
                    self.states[i] = "fertig" if self._step(args, log) else "fehlgeschlagen"
        except OSError as exc:
            print("Aktualisierung abgebrochen: %s" % exc, file=sys.stderr)
            self.states = ["fehlgeschlagen" if s in ("offen", "läuft") else s for s in self.states]
        finally:
            self.ended, self.running = time.time(), False

    def _step(self, args, log):
        final = args[0] == "bericht"
        # Der Textbericht ginge sonst vollstaendig ins Protokoll
        proc = subprocess.Popen(self.command + args, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL if final else log,
                                stderr=log, env=dict(os.environ, PYTHONUNBUFFERED="1", PYTHONIOENCODING="utf-8"),
                                start_new_session=True)
        try:
            code = proc.wait(STEP_LIMIT)
        except subprocess.TimeoutExpired:
            # samt Unterprozessen wie git
            os.killpg(proc.pid, signal.SIGKILL) if hasattr(os, "killpg") else proc.kill()
            proc.wait()
            log.write("Fehler: nach %d Minuten abgebrochen\n" % (STEP_LIMIT // 60))
            return False
        if code == 0 and final:
            os.replace(REPORT + ".neu", REPORT)
        return code == 0


def page(title, body, refresh=False):
    return ("<!doctype html><html lang=de><meta charset=utf-8><meta name=viewport content='width=device-width'>%s"
            "<title>%s</title><style>%s\npre{white-space:pre-wrap;overflow-wrap:anywhere}</style><h1>%s</h1>%s</html>" % (
                "<meta http-equiv=refresh content=3>" if refresh else "", title, report.CSS, title, body))


def report_page(job, mapping):
    """Bericht mit Kopfzeile; die Datei selbst bleibt ohne sie, damit sie auch einzeln nutzbar ist."""
    try:
        with open(REPORT, encoding="utf-8") as f:
            text, stamp = f.read(), os.fstat(f.fileno()).st_mtime
    except FileNotFoundError:
        return page("Upgrade-Rangliste", "<p>Es gibt noch keinen Bericht.</p>" + status_body(job, mapping))
    bar = "<p>Bericht vom %s. <a href='/stand'>%s</a></p>" % (
        _clock(stamp), "Aktualisierung läuft …" if job.running else "Aktualisieren")
    return text.replace(report.BAR, bar, 1)


def status_body(job, mapping):
    out = []
    if not os.path.exists(mapping):
        out.append("<p class=hot>Die Produktzuordnung %s fehlt. Ohne sie wird kein Image abgeglichen.</p>" % html.escape(mapping))
    if job.started:
        out.append("<ul>%s</ul>" % "".join("<li>%s: <b%s>%s</b></li>" % (
            name, " class=hot" if state == "fehlgeschlagen" else "", state) for (name, _), state in zip(STEPS, job.states)))
        seconds = int((job.ended or time.time()) - job.started)
        out.append("<p class=dim>Gestartet %s, %s %d:%02d Minuten.</p>" % (
            _clock(job.started), "Dauer" if job.ended else "läuft seit", *divmod(seconds, 60)))
        if job.ended and "fehlgeschlagen" in job.states:
            if job.states[-1] == "fertig":
                out.append("<p class=hot>Der neue Bericht beruht teils auf älteren Daten. Ursache siehe Protokoll.</p>")
            else:
                out.append("<p class=hot>Es wurde kein neuer Bericht erstellt. Ursache siehe Protokoll.</p>")
    if not job.running:
        out.append("<form method=post action='/aktualisieren'><button>Jetzt aktualisieren</button></form>"
                   "<p class=dim>Dauert meist einige Minuten, beim ersten Mal länger. Du kannst die Seite währenddessen schließen.</p>")
    try:
        with open(LOG, encoding="utf-8", errors="replace") as f:
            lines = f.read().splitlines()
    except FileNotFoundError:
        lines = []
    if lines:
        out.append("<h2>Protokoll</h2><pre>%s</pre>" % html.escape("\n".join(lines[-200:])))
    return "".join(out)


class Handler(BaseHTTPRequestHandler):
    job, mapping = None, "produkte.json"
    timeout = 30

    def do_GET(self):
        path = urlsplit(self.path).path
        if path == "/":
            self.reply(200, report_page(self.job, self.mapping))
        elif path == "/stand":
            self.reply(200, page("Aktualisierung", "<p><a href='/'>Zum Bericht</a></p>" + status_body(self.job, self.mapping),
                                 self.job.running))
        elif path == "/aktualisieren":
            # Nach einer zwischenzeitlichen Anmeldung kommt der Browser per GET zurueck; das startet bewusst nichts
            self.redirect("/stand")
        elif path == "/gesund":
            self.reply(200, "ok")
        else:
            self.reply(404, page("Nicht gefunden", "<p><a href='/'>Zum Bericht</a></p>"))

    def do_POST(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= 10000:
            return self.reply(400, page("Ungültige Anfrage", ""))
        self.rfile.read(length)
        if urlsplit(self.path).path != "/aktualisieren":
            return self.reply(404, page("Nicht gefunden", ""))
        if not self.same_site():
            return self.reply(403, page("Abgelehnt", "<p>Die Anfrage kam von einer fremden Seite.</p>"))
        self.job.start()
        self.redirect("/stand")

    def same_site(self):
        """Die Anmeldung am Proxy steckt im Cookie, fremde Seiten koennten sie sonst mitbenutzen."""
        fetch = self.headers.get("Sec-Fetch-Site")
        if fetch:
            return fetch in ("same-origin", "none")
        origin = self.headers.get("Origin")
        return origin is None or urlsplit(origin).netloc == self.headers.get("Host")

    def redirect(self, target):
        self.send_response(303)
        self.send_header("Location", target)
        self.send_header("Content-Length", "0")
        self.end_headers()

    def reply(self, code, text):
        raw = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, form, *args):
        if self.path != "/gesund":
            super().log_message(form, *args)


def server(host, port, job, mapping="produkte.json"):
    return ThreadingHTTPServer((host, port), type("Web", (Handler,), {"job": job, "mapping": mapping}))


def serve(host, port, options, mapping):
    if hasattr(os, "umask"):
        os.umask(0o077)  # Bericht und Protokoll zeigen Schwachstellen
    with server(host, port, Job(options), mapping) as httpd:
        print("Bericht unter http://%s:%d" % (host, httpd.server_port), file=sys.stderr)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0
