"""Kleiner Webserver: liefert den Bericht aus und stoesst die Aktualisierung an.

Ohne eigene Anmeldung, gedacht fuer den Betrieb hinter einem Reverse-Proxy mit Anmeldung.
Die Schritte laufen als eigene Prozesse ueber die normalen Befehle: Ein Fehler darin reisst den Server nicht mit,
und der Speicher ist danach wieder frei.
"""
import html
import os
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from collections import namedtuple
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

from . import angaben, cli, report
from .sources import SourceError, Store

REPORT = "bericht.html"
LOG = "lauf.log"
LOGO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logo.svg")
ICON = "<link rel=icon type='image/svg+xml' href='/logo.svg'>"
BRAND = "<a href='/' style='float:left;margin-right:.6rem'><img src='/logo.svg' width=36 height=36 alt='Zum Bericht' style='display:block'></a>"
STEP_LIMIT = 2 * 3600  # haengt ein Abruf, darf er die naechste Aktualisierung nicht fuer immer sperren
STEPS = (("Software und Versionen aus Arcane lesen", ["arcane"]),
         ("CVE-Daten aktualisieren", ["aktualisieren"]),
         ("Bericht erstellen", ["bericht", "--html", REPORT + ".neu"]))


# inventar ist eine Funktion: Welche Datei gilt, kann sich nach dem ersten Abruf aus Arcane aendern
Files = namedtuple("Files", "daten produkte inventar")
e = lambda s: html.escape(str(s))


def _clock(stamp):
    return time.strftime("%d.%m.%Y %H:%M", time.localtime(stamp))


class Job:
    """Hoechstens ein Lauf gleichzeitig."""

    def __init__(self, options=(), command=None, skip=lambda step: None):
        """skip(Befehl) nennt den Grund, warum ein Schritt nicht ansteht, sonst None."""
        self.skip = skip
        self.command = command or [sys.executable, "-m", "cveabgleich", *options]
        self.lock = threading.Lock()
        self.running, self.started, self.ended, self.states, self.steps = False, None, None, [], STEPS

    def start(self, steps=STEPS):
        with self.lock:
            if self.running:
                return False
            self.running, self.started, self.ended = True, time.time(), None
            self.steps, self.states = steps, ["offen"] * len(steps)
        threading.Thread(target=self._run, daemon=True).start()
        return True

    def edit(self, action):
        """Aendert Angaben nur, solange kein Lauf dieselben Dateien liest und schreibt."""
        with self.lock:
            if self.running:
                raise SourceError("Gerade läuft eine Aktualisierung. Bitte danach noch einmal speichern.")
            action()

    def _run(self):
        try:
            with open(LOG, "w", encoding="utf-8") as log:
                for i, (name, args) in enumerate(self.steps):
                    log.write("== %s ==\n" % name)
                    reason = self.skip(args[0])
                    if reason:
                        log.write("Übersprungen: %s\n" % reason)
                        self.states[i] = "übersprungen"
                        continue
                    self.states[i] = "läuft"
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


def arcane_set_up():
    """Ist nur eines von beiden gesetzt, soll der Abruf laufen und den Fehler nennen."""
    return bool(os.environ.get("ARCANE_URL") or os.environ.get("ARCANE_API_KEY"))


def skip_reason(files):
    def reason(step):
        if step == "arcane" and not arcane_set_up():
            return "Arcane ist nicht eingerichtet, es gilt das vorhandene Inventar."
        if step == "bericht" and not os.path.exists(files.inventar()):
            return "Es gibt noch kein Inventar."
    return reason


def inventory_hint(files):
    if os.path.exists(files.inventar()):
        return ""
    if arcane_set_up():
        return "<p>Es gibt noch kein Inventar. Die Aktualisierung liest es aus Arcane.</p>"
    return ("<p class=hot>Es gibt noch kein Inventar, und Arcane ist nicht eingerichtet.</p><p>Trage <code>ARCANE_URL</code> und "
            "<code>ARCANE_API_KEY</code> in <code>.env</code> ein und starte den Container neu, oder lege eine von Hand gepflegte "
            "<code>inventar.json</code> in den Datenordner (siehe README).</p>")


def page(title, body, refresh=False):
    return ("<!doctype html><html lang=de><meta charset=utf-8><meta name=viewport content='width=device-width'>%s"
            "%s<title>%s</title><style>%s\npre{white-space:pre-wrap;overflow-wrap:anywhere}\nform{margin:.5rem 0}ul:has(input){list-style:none;padding:0}</style>%s<h1>%s</h1>%s</html>" % (
                "<meta http-equiv=refresh content=3>" if refresh else "", ICON, title, report.CSS, BRAND, title, body))


def report_page(job, files):
    """Bericht mit Kopfzeile; die Datei selbst bleibt ohne sie, damit sie auch einzeln nutzbar ist."""
    try:
        with open(REPORT, encoding="utf-8") as f:
            text, stamp = f.read(), os.fstat(f.fileno()).st_mtime
    except FileNotFoundError:
        return page("Upgrade-Rangliste", "<p>Es gibt noch keinen Bericht.</p>" + status_body(job, files))
    bar = "<p>Bericht vom %s. <a href='/stand'>%s</a> · <a href='/angaben'>%s</a></p>" % (
        _clock(stamp), "Aktualisierung läuft …" if job.running else "Aktualisieren", open_items(files))
    for mark, new in (("<title>", ICON + "<title>"), ("<h1>", BRAND + "<h1>"), (report.BAR, bar)):
        text = text.replace(mark, new, 1)
    return text


def open_items(files):
    try:
        missing, _, loose, _ = angaben.overview(files.inventar(), files.produkte)
    except SourceError:
        return "Angaben nicht lesbar"
    return "%d offene Angaben" % (len(missing) + len(loose)) if missing or loose else "Angaben"


def status_body(job, files):
    out = [inventory_hint(files)]
    if not os.path.exists(files.produkte):
        out.append("<p class=hot>Die Produktzuordnung %s fehlt. Ohne sie wird kein Image abgeglichen.</p>" % e(files.produkte))
    if job.started:
        out.append("<ul>%s</ul>" % "".join("<li>%s: <b%s>%s</b></li>" % (
            name, " class=hot" if state == "fehlgeschlagen" else "", state) for (name, _), state in zip(job.steps, job.states)))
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


def places(orte):
    return "<span class=dim>%s</span>" % e(", ".join(sorted(set(orte))))


def version_form(item, button):
    hint = " <span class=dim>zuletzt %s</span>" % e(item["zuletzt"]) if item["zuletzt"] else ""
    return ("<div class=app><b>%s</b> <span class=dim>%s</span><br>%s<form method=post action='/version'>"
            "<input type=hidden name=image value='%s'><input type=hidden name=id value='%s'>"
            "<input name=version value='%s' aria-label=Version placeholder='z. B. 2.45.6' maxlength=80> "
            "<button>%s</button>%s</form></div>" % (
                e(item["name"]), e(item["image"]), places(item["orte"]), e(item["image"]), e(item["id"]),
                e(item["version"]), button, hint))


def rule_text(rule):
    rule = rule or {}
    if rule.get("ignorieren"):
        return "ausgeblendet: " + (rule.get("grund") or "ohne Angabe")
    if rule.get("pruefen"):
        return "von Hand prüfen: " + rule["pruefen"]
    return ", ".join((rule.get("produkte") or []) + (rule.get("sammel") or [])) or "nicht zugeordnet"


def inputs_page(job, files, saved=False):
    missing, manual, loose, every = angaben.overview(files.inventar(), files.produkte)
    out = ["<p><a href='/'>Zum Bericht</a></p>"]
    if job.running:
        out.append("<p class=hot>Gerade läuft eine Aktualisierung. Speichern geht erst danach wieder.</p>")
    elif saved:
        out.append("<div class=way>Gespeichert. Im Bericht erscheint es erst nach dem Neuberechnen, du kannst vorher weitere "
                   "Angaben machen.<form method=post action='/bericht'><button>Bericht neu berechnen</button></form></div>")
    if not every:
        out.append(inventory_hint(files) or "<p>Das Inventar ist leer.</p>")
        out.append("<p><a href='/stand'>Zur Aktualisierung</a></p>")
    elif not missing and not loose:
        out.append("<p>Es fehlen keine Angaben.</p>")
    link = lambda r: "<a href='/zuordnung?image=%s'>%s</a>" % (quote(r["repo"], safe=""), e(r["repo"]))
    if loose:
        out.append("<h2>Nicht zugeordnete Images</h2><ul>%s</ul>" % "".join(
            "<li>%s %s</li>" % (link(r), places(r["orte"])) for r in loose))
    if missing:
        out.append("<h2>Fehlende Versionen</h2><p class=dim>Möglichst vollständig angeben. Die Angabe gilt, bis sich das Image "
                   "ändert.</p>" + "".join(version_form(i, "Speichern") for i in missing))
    if manual:
        out.append("<h2>Von Hand eingetragene Versionen</h2><p class=dim>Leer speichern entfernt die Angabe.</p>"
                   + "".join(version_form(i, "Ändern") for i in manual))
    if every:
        out.append("<h2>Alle Zuordnungen</h2><details><summary>%d Images</summary><div class=wrap><table>"
                   "<tr><th>Image</th><th>Zuordnung</th></tr>%s</table></div></details>" % (len(every), "".join(
                       "<tr><td>%s</td><td>%s</td></tr>" % (link(r), e(rule_text(r["regel"]))) for r in every)))
    return page("Angaben", "".join(out))


def rule_page(files, repo, words):
    _, _, _, every = angaben.overview(files.inventar(), files.produkte)
    item = next((r for r in every if r["repo"] == repo), None)
    if item is None:
        raise SourceError("Dieses Image steht nicht im Inventar")
    rule = item["regel"] or {}
    chosen = rule.get("produkte") or []
    store = Store(files.daten)
    try:
        found = cli.suggest(store, repo, words.split() or None)
        counts = {"%s/%s" % (v, p): n for v, p, n, _, _ in store.products()}
    finally:
        store.db.close()
    # bisherige Auswahl immer zeigen, sonst ginge sie beim Speichern nach einer Suche verloren
    names = list(chosen) + [n for n, _ in found if n not in chosen]
    boxes = "".join("<li><label><input type=checkbox name=produkt value='%s'%s> %s</label> <span class=dim>%d CVEs</span></li>" % (
        e(n), " checked" if n in chosen else "", e(n), counts.get(n, 0)) for n in names)
    hidden = "<input type=hidden name=image value='%s'>" % e(repo)
    out = ["<p><a href='/angaben'>Zurück zu den Angaben</a></p><p><b>%s</b> %s<br>Bisher: %s</p>" % (
        e(repo), places(item["orte"]), e(rule_text(item["regel"])))]
    if not counts:
        out.append("<p class=hot>Es sind noch keine CVE-Daten geladen. <a href='/stand'>Zuerst aktualisieren</a></p>")
    out.append("<form action='/zuordnung'>%s<input name=suche value='%s' aria-label=Suchbegriff placeholder='Name der Anwendung'> "
               "<button>Suchen</button></form>" % (hidden, e(words)))
    out.append("<h2>Produkte in OpenCVE</h2>")
    if boxes:
        out.append("<p class=dim>Oft gehören mehrere Namen zu einer Anwendung. Fehlt einer, fehlen dessen CVEs.</p>"
                   "<form method=post action='/zuordnung'>%s<ul>%s</ul><p><label>Anzeigename <input name=name value='%s' maxlength=80>"
                   "</label></p><button name=aktion value=zuordnen>Zuordnen</button></form>" % (hidden, boxes, e(rule.get("name") or "")))
    else:
        out.append("<p>Keine Vorschläge. Suche nach dem Namen der Anwendung oder des Herstellers.</p>")
    out.append("<h2>Nicht abgleichen</h2><form method=post action='/zuordnung'>%s<button name=aktion value=eigen>Eigenes Image</button> "
               "<button name=aktion value=ohne>Nicht in OpenCVE</button></form>"
               "<p class=dim>Ausgeblendete Images stehen am Ende des Berichts.</p>" % hidden)
    return page("Zuordnung", "".join(out))


class Handler(BaseHTTPRequestHandler):
    job, files = None, None
    timeout = 30

    def do_GET(self):
        self.guarded(self.get)

    def do_POST(self):
        self.guarded(self.post)

    def guarded(self, action):
        """Erwartbare Fehler als Seite zeigen, statt die Verbindung abzubrechen."""
        try:
            action()
        except (SourceError, sqlite3.Error) as exc:
            self.reply(400 if isinstance(exc, SourceError) else 503,
                       page("Nicht möglich", "<p class=hot>%s</p><p><a href='/angaben'>Zurück zu den Angaben</a></p>" % e(exc)))

    def get(self):
        url = urlsplit(self.path)
        path, query = url.path, {k: v[0] for k, v in parse_qs(url.query).items()}
        if path == "/":
            self.reply(200, report_page(self.job, self.files))
        elif path == "/stand":
            self.reply(200, page("Aktualisierung", "<p><a href='/'>Zum Bericht</a></p>" + status_body(self.job, self.files),
                                 self.job.running))
        elif path == "/angaben":
            self.reply(200, inputs_page(self.job, self.files, "gespeichert" in query))
        elif path == "/zuordnung" and query.get("image"):
            self.reply(200, rule_page(self.files, query["image"], query.get("suche", "")))
        elif path in ("/version", "/zuordnung"):
            self.redirect("/angaben")
        elif path in ("/aktualisieren", "/bericht"):
            # Nach einer zwischenzeitlichen Anmeldung kommt der Browser per GET zurueck; das startet bewusst nichts
            self.redirect("/stand")
        elif path == "/logo.svg":
            with open(LOGO, encoding="utf-8") as f:
                self.reply(200, f.read(), "image/svg+xml", "max-age=3600")
        elif path == "/gesund":
            self.reply(200, "ok")
        else:
            self.reply(404, page("Nicht gefunden", "<p><a href='/'>Zum Bericht</a></p>"))

    def post(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= 10000:
            return self.reply(400, page("Ungültige Anfrage", ""))
        form = parse_qs(self.rfile.read(length).decode("utf-8", "replace"), keep_blank_values=True)
        path, one = urlsplit(self.path).path, lambda name: form.get(name, [""])[0]
        if path not in ("/aktualisieren", "/bericht", "/version", "/zuordnung"):
            return self.reply(404, page("Nicht gefunden", ""))
        if not self.same_site():
            return self.reply(403, page("Abgelehnt", "<p>Die Anfrage kam von einer fremden Seite.</p>"))
        if path in ("/aktualisieren", "/bericht"):
            self.job.start(STEPS if path == "/aktualisieren" else STEPS[-1:])
            return self.redirect("/stand")
        if path == "/version":
            self.job.edit(lambda: angaben.set_version(self.files.inventar(), one("image"), one("id"), one("version")))
        else:
            self.save_rule(one("image"), one("aktion"), form.get("produkt", []), one("name"))
        self.redirect("/angaben?gespeichert=1")

    def save_rule(self, repo, action, products, name):
        if all(r["repo"] != repo for r in angaben.overview(self.files.inventar(), self.files.produkte)[3]):
            raise SourceError("Dieses Image steht nicht im Inventar")
        known = ()
        if products:
            store = Store(self.files.daten)
            try:
                known = {"%s/%s" % p[:2] for p in store.products()}
            finally:
                store.db.close()
        self.job.edit(lambda: angaben.set_rule(self.files.produkte, repo, action, products, name, known))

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

    def reply(self, code, text, kind="text/html", cache="no-store"):
        raw = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; "
                                                    "base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, form, *args):
        if self.path != "/gesund":
            super().log_message(form, *args)


def server(host, port, job, files):
    return ThreadingHTTPServer((host, port), type("Web", (Handler,), {"job": job, "files": files}))


def serve(host, port, options, files):
    if hasattr(os, "umask"):
        os.umask(0o077)  # Bericht und Protokoll zeigen Schwachstellen
    with server(host, port, Job(options, skip=skip_reason(files)), files) as httpd:
        print("Bericht unter http://%s:%d" % (host, httpd.server_port), file=sys.stderr)
        try:
            httpd.serve_forever()
        except KeyboardInterrupt:
            pass
    return 0
