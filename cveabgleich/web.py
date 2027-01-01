"""Kleiner Webserver: liefert den Bericht aus und stoesst die Aktualisierung an.

Ohne eigene Anmeldung, gedacht fuer den Betrieb hinter einem Reverse-Proxy mit Anmeldung.
Die Schritte laufen als eigene Prozesse ueber die normalen Befehle: Ein Fehler darin reisst den Server nicht mit,
und der Speicher ist danach wieder frei.
"""
import base64
import email
import email.policy
import hashlib
import html
import json
import os
import re
import signal
import sqlite3
import subprocess
import sys
import threading
import time
from collections import namedtuple
from contextlib import contextmanager
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, quote, urlsplit

from . import angaben, austausch, bewertung, cli, ki, report
from .sources import SourceError, Store

REPORT = "bericht.html"
DATA = "bericht.json"  # derselbe Bericht, Grundlage fuer die Bewertung von Luecken
LOG = "lauf.log"
LOGO = os.path.join(os.path.dirname(os.path.abspath(__file__)), "logo.svg")
ICON = "<link rel=icon type='image/svg+xml' href='/logo.svg'>"
BRAND = "<a href='/' style='float:left;margin-right:.6rem'><img src='/logo.svg' width=36 height=36 alt='Zum Bericht' style='display:block'></a>"
STYLE = """
li>details{margin:0 0 .4rem 1.6rem}li>details>ul{padding-left:1rem!important}
.done{border:2px solid #2e7d32;border-radius:8px;padding:.8rem 1rem;margin:1rem 0}.done.part{border-color:#c62828}
.done>b{font-size:1.2rem}.next{display:inline-block;margin:.6rem .6rem 0 0;padding:.5rem 1rem;border:1px solid #2e7d32;border-radius:6px;
text-decoration:none;color:inherit}.next.main{background:#2e7d32;color:#fff;font-weight:600}"""
# Das einzige Skript der Seite; die Content-Security-Policy erlaubt per Pruefsumme nur genau diesen Text.
# Ohne https gibt es navigator.clipboard nicht, dann hilft execCommand. Direkt nach dem Erzeugen versucht es die Seite von selbst,
# das lassen aber nicht alle Browser ohne Klick zu.
SCRIPT = """
const knopf = document.getElementById('kopieren'), auftrag = document.getElementById('auftrag'), text = knopf.textContent;
const fertig = () => { knopf.textContent = '\u2713 In die Zwischenablage kopiert'; setTimeout(() => knopf.textContent = text, 4000); };
knopf.hidden = false;
knopf.onclick = async () => {
  try { await navigator.clipboard.writeText(auftrag.textContent); fertig(); }
  catch (fehler) {
    getSelection().selectAllChildren(auftrag);
    if (document.execCommand('copy')) fertig(); else knopf.textContent = 'Markiert, bitte mit Strg+C oder Cmd+C kopieren';
  }
};
if (new URLSearchParams(location.search).has('neu')) {
  history.replaceState(null, '', location.pathname);
  if (navigator.clipboard) navigator.clipboard.writeText(auftrag.textContent).then(fertig, () => {});
}
"""
SCRIPT_HASH = "sha256-" + base64.b64encode(hashlib.sha256(SCRIPT.encode("utf-8")).digest()).decode("ascii")
MAX_BODY, MAX_UPLOAD = 10000, 2000000
STEP_LIMIT = 2 * 3600  # haengt ein Abruf, darf er die naechste Aktualisierung nicht fuer immer sperren
STEPS = (("Software und Versionen aus Arcane lesen", ["arcane"]),
         ("CVE-Daten aktualisieren", ["aktualisieren"]),
         ("Bericht erstellen", ["bericht", "--html", REPORT + ".neu", "--json", DATA + ".neu"]))


# inventar ist eine Funktion: Welche Datei gilt, kann sich nach dem ersten Abruf aus Arcane aendern
Files = namedtuple("Files", "daten produkte inventar bewertungen", defaults=[bewertung.FILE])
e = lambda s: html.escape(str(s))


_listed = {}  # Ordner: (Datenstand, Produkte); das Einlesen dauert Sekunden, die KI sucht oft hintereinander


@contextmanager
def open_store(files):
    store = Store(files.daten)
    try:
        stamp = store.meta("commit")
        if stamp and _listed.get(files.daten, (None,))[0] == stamp:
            store.keep_products(_listed[files.daten][1])
        yield store
        if stamp:
            _listed[files.daten] = stamp, store.products()
    finally:
        store.db.close()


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
            for name in (DATA, REPORT):
                if os.path.exists(name + ".neu"):
                    os.replace(name + ".neu", name)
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
            "%s<title>%s</title><style>%s\npre{white-space:pre-wrap;overflow-wrap:anywhere}\nform{margin:.5rem 0}ul:has(input){list-style:none;padding:0}%s</style>%s<h1>%s</h1>%s</html>" % (
                "<meta http-equiv=refresh content=3>" if refresh else "", ICON, title, report.CSS, STYLE, BRAND, title, body))


def report_page(job, files):
    """Bericht mit Kopfzeile; die Datei selbst bleibt ohne sie, damit sie auch einzeln nutzbar ist."""
    try:
        with open(REPORT, encoding="utf-8") as f:
            text, stamp = f.read(), os.fstat(f.fileno()).st_mtime
    except FileNotFoundError:
        return page("Upgrade-Rangliste", "<p>Es gibt noch keinen Bericht.</p>" + status_body(job, files))
    bar = ("<p>Bericht vom %s. <a href='/stand'>%s</a> · <a href='/angaben'>%s</a> · <a href='/bewertungen'>Lücken bewerten</a></p>" % (
        _clock(stamp), "Aktualisierung läuft …" if job.running else "Aktualisieren", open_items(files)))
    for mark, new in (("<title>", ICON + "<title>"), ("<h1>", BRAND + "<h1>"), (report.BAR, bar)):
        text = text.replace(mark, new, 1)
    return text


def count_open(files):
    view = angaben.overview(files.inventar(), files.produkte)
    return len(view.missing) + len(view.loose)


def open_items(files):
    try:
        count = count_open(files)
    except SourceError:
        return "Angaben nicht lesbar"
    return "%d offene Angaben" % count if count else "Angaben"


def finished(job, files):
    """Nach einem Lauf: Ergebnis und naechster Schritt, auffaellig ganz oben."""
    if "fehlgeschlagen" not in job.states:
        head, note = "✓ Fertig, der neue Bericht ist da" if job.states[-1] == "fertig" else "Fertig, aber ohne neuen Bericht", ""
    elif job.states[-1] == "fertig":
        head, note = "Fertig, aber nicht alles hat geklappt", "Der neue Bericht beruht teils auf älteren Daten. Ursache siehe Protokoll."
    else:
        head, note = "Fehlgeschlagen", "Es wurde kein neuer Bericht erstellt. Ursache siehe Protokoll."
    links = []
    if job.states[-1] == "fertig":
        try:
            count = count_open(files)
        except SourceError:
            count = 0
        links = [("/angaben", "Weiter: %d offene Angaben ergänzen" % count) if count else ("/bewertungen", "Weiter: Lücken bewerten"),
                 ("/", "Bericht ansehen")]
    return "<div class='done%s' role=status><b>%s</b>%s<div>%s</div></div>" % (
        "" if job.states[-1] == "fertig" and not note else " part", head, "<div class=hot>%s</div>" % note if note else "",
        "".join("<a class='next%s' href='%s'>%s</a>" % ("" if i else " main", target, text) for i, (target, text) in enumerate(links)))


def status_title(job):
    """Steht auch im Browser-Tab, dort sieht man das Ende, ohne hinzuschalten."""
    if job.running:
        return "Aktualisierung läuft …"
    return "Aktualisierung fertig" if job.ended and job.states[-1] == "fertig" else "Aktualisierung"


def status_body(job, files):
    out = [finished(job, files) if job.ended and not job.running else "", inventory_hint(files)]
    if not os.path.exists(files.produkte):
        out.append("<p class=hot>Die Produktzuordnung %s fehlt. Ohne sie wird kein Image abgeglichen.</p>" % e(files.produkte))
    if job.started:
        out.append("<ul>%s</ul>" % "".join("<li>%s: <b%s>%s</b></li>" % (
            name, " class=hot" if state == "fehlgeschlagen" else "", state) for (name, _), state in zip(job.steps, job.states)))
        seconds = int((job.ended or time.time()) - job.started)
        out.append("<p class=dim>Gestartet %s, %s %d:%02d Minuten.</p>" % (
            _clock(job.started), "Dauer" if job.ended else "läuft seit", *divmod(seconds, 60)))
    if not job.running:
        out.append("<form method=post action='/aktualisieren'><button>%s aktualisieren</button></form>"
                   "<p class=dim>Dauert meist einige Minuten, beim ersten Mal länger. Du kannst die Seite währenddessen schließen.</p>"
                   % ("Erneut" if job.ended else "Jetzt"))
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
    if rule.get("version_von"):
        return "%s (Version von %s)" % (", ".join((rule.get("produkte") or []) + (rule.get("sammel") or [])), rule["version_von"])
    return ", ".join((rule.get("produkte") or []) + (rule.get("sammel") or [])) or "nicht zugeordnet"


def exchange_form(loose, access, base):
    return "<h2>Mit KI zuordnen</h2>" + link_form(
        access, base, "/vorschlaege", "zuordnung", "Ordne die offenen Images und Stacks zu.",
        "Sie holt sich darüber die Anleitung, sucht passende Produkte und legt Vorschläge ab.",
        "sieht die Namen von Stacks und Images, aber keine Server, keine Versionen und keinen Bericht."
    ) + "<details><summary>Stattdessen eine Datei austauschen</summary>%s</details>" % file_form(loose)


def link_form(access, base, target, purpose, task, what, who):
    """Link erzeugen, Auftrag an die KI anzeigen und auf wartende Vorschlaege hinweisen."""
    token, waiting, out = access.active(), access.count(), []
    if waiting:
        out.append("<div class=way><b>%d Vorschläge der KI</b> warten auf deine Prüfung. <a href='%s'>Ansehen und "
                   "übernehmen</a></div>" % (waiting, target))
    hidden = "<input type=hidden name=zweck value=%s>" % purpose
    if token:
        out.append("<p>Gib der KI diesen Auftrag:</p><pre id=auftrag>%s Die Anleitung dazu rufst du hier ab: %s/ki/%s</pre>"
                   "<p><button type=button id=kopieren hidden>Auftrag kopieren</button></p><p class=dim>Gültig bis %s Uhr. Ist die KI fertig, lade diese Seite neu: Hier erscheinen dann ihre Vorschläge.</p>"
                   "<form method=post action='/ki'>%s<button name=aktion value=neu>Neuen Link erzeugen</button> "
                   "<button name=aktion value=ende>Link sperren</button></form><script>%s</script>" % (
                       e(task), e(base), e(token), time.strftime("%H:%M", time.localtime(access.ends)), hidden, SCRIPT))
    else:
        out.append("<p>Erzeuge einen Link und gib ihn einer KI, die selbst HTTP-Anfragen senden kann, z. B. Claude Code. %s "
                   "Gespeichert wird erst nach deiner Prüfung.</p><form method=post action='/ki'>%s<button name=aktion value=neu>"
                   "Link für KI erzeugen</button></form>" % (what, hidden))
    out.append("<p class=dim>Der Link gilt eine Stunde und braucht keine Anmeldung. Wer ihn hat, %s</p>" % who)
    return "".join(out)


def file_form(loose):
    return ("<p>Lade die Datei herunter, gib sie einer KI mit der Bitte „Bearbeite die Datei nach der "
            "Anleitung darin“ und lade das Ergebnis hier hoch. Vor dem Speichern siehst du alle Änderungen.</p>"
            "<p class=dim>Die Datei enthält Namen von Stacks und Images, aber keine Server und keine Versionen.</p>"
            "<p>Herunterladen: %s<a href='/zuordnungen.json?umfang=alle'>alle Zuordnungen</a></p>"
            "<form method=post action='/zuordnungen' enctype='multipart/form-data'><input type=file name=datei accept='.json,.txt' "
            "aria-label='Bearbeitete Datei' required> <button>Hochladen und prüfen</button></form>"
            % ("<a href='/zuordnungen.json'>nur offene</a> · " if loose else ""))


def inputs_page(job, files, saved, access, base):
    view = angaben.overview(files.inventar(), files.produkte)
    missing, manual, loose, every = view[:4]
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
    stack_link = lambda s, text: "<a href='/stack?name=%s'>%s</a>" % (quote(s["name"], safe=""), e(text))
    # Ueber der evtl. langen Liste, solange etwas zuzuordnen ist oder ein Auftrag laeuft, sonst weiter unten
    first = bool(loose or access.active() or access.count())
    if every and first:
        out.append(exchange_form(loose, access, base))
    if loose:
        out.append("<h2>Nicht zugeordnete Images</h2><p class=dim>Aktualisierst du einen Stack nur als Ganzes, ordne ihn statt "
                   "seiner Images zu.</p>")
        names, seen = {r["repo"]: r for r in loose}, set()
        for s in view.stacks:
            open_ones = [names[i] for i in sorted(s["images"]) if i in names]
            if not open_ones or angaben.assigned(s["regel"]):
                continue
            seen |= {r["repo"] for r in open_ones}
            whole = " · " + stack_link(s, "ganzen Stack zuordnen") if len(s["images"]) > 1 else ""
            out.append("<div class=app><b>%s</b> %s%s<ul>%s</ul></div>" % (
                e(s["name"]), places(s["orte"]), whole, "".join("<li>%s</li>" % link(r) for r in open_ones)))
        rest = [r for r in loose if r["repo"] not in seen]
        if rest:
            out.append("<div class=app><b>ohne Stack</b><ul>%s</ul></div>" % "".join(
                "<li>%s %s</li>" % (link(r), places(r["orte"])) for r in rest))
    if missing:
        out.append("<h2>Fehlende Versionen</h2><p class=dim>Möglichst vollständig angeben. Die Angabe gilt, bis sich das Image "
                   "ändert.</p>" + "".join(version_form(i, "Speichern") for i in missing))
    if manual:
        out.append("<h2>Von Hand eingetragene Versionen</h2><p class=dim>Leer speichern entfernt die Angabe.</p>"
                   + "".join(version_form(i, "Ändern") for i in manual))
    if every and not first:
        out.append(exchange_form(loose, access, base))
    if view.stacks:
        out.append(ignore_form(view.stacks))
    if every:
        out.append("<h2>Alle Zuordnungen</h2>")
        if view.stacks:
            out.append("<details><summary>%d Stacks</summary><div class=wrap><table><tr><th>Stack</th><th>Zuordnung</th></tr>%s"
                       "</table></div></details>" % (len(view.stacks), "".join("<tr><td>%s</td><td>%s</td></tr>" % (
                           stack_link(s, s["name"]), e(rule_text(s["regel"]) if angaben.assigned(s["regel"])
                                                       else "Container einzeln")) for s in view.stacks)))
        out.append("<details><summary>%d Images</summary><div class=wrap><table>"
                   "<tr><th>Image</th><th>Zuordnung</th></tr>%s</table></div></details>" % (len(every), "".join(
                       "<tr><td>%s</td><td>%s</td></tr>" % (link(r), e(rule_text(r["regel"]) if r["einzeln"] else "über den Stack")) for r in every)))
    return page("Angaben", "".join(out))


def ignore_form(stacks):
    """Stacks oder einzelne Images darin dauerhaft aus dem Bericht nehmen und zurueckholen."""
    box = lambda value, name, text: "<label><input type=checkbox name=eintrag value='%s'> %s</label> <span class=dim>%s</span>" % (
        e(value), e(name), text)
    form = "<form method=post action='/ignorieren'><ul>%s</ul>%s</form>"

    def image(s, repo):
        other = sorted(d for d in s["dienste"].get(repo) or () if d != repo.rpartition("/")[2])
        return box("%s/%s" % (s["name"], repo), repo, e("Dienst " + ", ".join(other)) if other else "")

    hidden, shown = [], []
    for s in stacks:
        if angaben.ignored(s):
            hidden.append(box(s["name"], s["name"], "ganzer Stack: " + e(s["regel"].get("grund") or "ohne Angabe")))
            continue
        hidden += [box("%s/%s" % (s["name"], repo), "%s: %s" % (s["name"], repo), e(why)) for repo, why in sorted(s["aus"].items())]
        # Ein als Ganzes zugeordneter Stack gleicht seine uebrigen Images ohnehin nicht ab
        single = [] if angaben.assigned(s["regel"]) or len(s["images"]) < 2 else [r for r in sorted(s["images"]) if r not in s["aus"]]
        shown.append(box(s["name"], s["name"], places(s["orte"])) + ("<details><summary>nur einzelne Images</summary><ul>%s</ul></details>" % "".join(
            "<li>%s</li>" % image(s, r) for r in single) if single else ""))
    items = lambda found: "".join("<li>%s</li>" % f for f in found)
    out = ["<h2>Stacks und Images ignorieren</h2><p class=dim>Für alles, dessen Lücken dich nicht interessieren, etwa weil es nur nach einer "
           "vorgeschalteten Anmeldung erreichbar ist. Es fehlt dann dauerhaft im Bericht, auch mit aktiv ausgenutzten Lücken. Am Ende des "
           "Berichts steht es mit deinem Grund. Gilt für gleichnamige Stacks auf allen Servern.</p>"]
    if hidden:
        out.append("<p><b>%d ignoriert</b></p>" % len(hidden) + form % (
            items(hidden), "<button name=aktion value=zeigen>Ausgewählte wieder aufnehmen</button>"))
    if shown:
        out.append(("<details><summary>Auswählen</summary>%s</details>" % form) % (
            items(shown), "<p><label>Grund <input name=grund required minlength=3 maxlength=200 size=50 "
                          "placeholder='z. B. nur nach Anmeldung erreichbar'></label></p><button name=aktion value=ignorieren>Ausgewählte "
                          "ignorieren</button>"))
    return "".join(out)


def find_image(files, repo):
    for item in angaben.overview(files.inventar(), files.produkte).every:
        if item["repo"] == repo:
            return item
    raise SourceError("Dieses Image steht nicht im Inventar")


def find_stack(files, name):
    for item in angaben.overview(files.inventar(), files.produkte).stacks:
        if item["name"] == name:
            return item
    raise SourceError("Dieser Stack steht nicht im Inventar")


def products(files):
    """{Produkt: Anzahl CVEs}"""
    with open_store(files) as store:
        return {"%s/%s" % p[:2]: p[2] for p in store.products()}


def rule_page(files, repo, words, stack=None):
    """Zuordnung eines Images, mit stack die eines ganzen Stacks."""
    item = stack or find_image(files, repo)
    rule = item["regel"] or {}
    if stack:
        repo = stack["name"]
    chosen = rule.get("produkte") or []
    with open_store(files) as store:
        if stack and not words:
            found = austausch.hints(store, *angaben.stack_words(repo), angaben.main_image(stack)).items()
        else:
            found = cli.suggest(store, repo, words.split() or None)
        counts = {"%s/%s" % (v, p): n for v, p, n, _, _ in store.products()}
    # bisherige Auswahl immer zeigen, sonst ginge sie beim Speichern nach einer Suche verloren
    names = list(chosen) + [n for n, _ in found if n not in chosen]
    boxes = "".join("<li><label><input type=checkbox name=produkt value='%s'%s> %s</label> <span class=dim>%d CVEs</span></li>" % (
        e(n), " checked" if n in chosen else "", e(n), counts.get(n, 0)) for n in names)
    target, field = ("/stack", "name") if stack else ("/zuordnung", "image")
    hidden = "<input type=hidden name=%s value='%s'>" % ("stack" if stack else field, e(repo))
    out = ["<p><a href='/angaben'>Zurück zu den Angaben</a></p><p><b>%s</b> %s<br>Bisher: %s</p>" % (
        e("Stack " + repo if stack else repo), places(item["orte"]),
        e("Container einzeln" if stack and not angaben.assigned(rule) else rule_text(rule)))]
    source = ""
    if stack:
        out.append("<p>Der Stack steht dann als ein Eintrag im Bericht. Seine übrigen Images, auch Datenbanken, werden nicht mehr "
                   "einzeln abgeglichen: Deren Lücken fehlen dann im Bericht, selbst wenn sie aktiv ausgenutzt werden.</p>")
        main = rule.get("version_von") or angaben.main_image(stack)
        source = "<h2>Welches Image bestimmt die Version?</h2><ul>%s</ul>" % "".join(
            "<li><label><input type=radio name=version_von value='%s'%s> %s</label>%s</li>" % (
                e(i), " checked" if i == main else "", e(i), "" if known else " <span class=dim>Version unbekannt</span>")
            for i, known in sorted(stack["images"].items()))
    if not counts:
        out.append("<p class=hot>Es sind noch keine CVE-Daten geladen. <a href='/stand'>Zuerst aktualisieren</a></p>")
    out.append("<form action='%s'><input type=hidden name=%s value='%s'><input name=suche value='%s' aria-label=Suchbegriff placeholder='Name der Anwendung'> "
               "<button>Suchen</button></form>" % (target, field, e(repo), e(words)))
    out.append("<h2>Produkte in OpenCVE</h2>")
    if boxes:
        out.append("<p class=dim>Oft gehören mehrere Namen zu einer Anwendung. Fehlt einer, fehlen dessen CVEs.</p>"
                   "<form method=post action='/zuordnung'>%s<ul>%s</ul>%s<p><label>Anzeigename <input name=name value='%s' maxlength=80>"
                   "</label></p><button name=aktion value=zuordnen>Zuordnen</button></form>" % (
                       hidden, boxes, source, e(rule.get("name") or "")))
    else:
        out.append("<p>Keine Vorschläge. Suche nach dem Namen der Anwendung oder des Herstellers.</p>")
    if stack and angaben.assigned(rule):
        out.append("<h2>Container einzeln pflegen</h2><form method=post action='/zuordnung'>%s<button name=aktion value=einzeln>"
                   "Zuordnung des Stacks entfernen</button></form>" % hidden)
    out.append("<h2>Nicht abgleichen</h2><form method=post action='/zuordnung'>%s<button name=aktion value=eigen>%s</button> "
               "<button name=aktion value=ohne>Nicht in OpenCVE</button></form><p class=dim>Ausgeblendete Images stehen am Ende des "
               "Berichts.</p>" % (hidden, "Ganzer Stack ist eigene Software" if stack else "Eigenes Image"))
    return page("Zuordnung", "".join(out))


def preview_page(changes, problems, from_link=False):
    """Jede Aenderung ist einzeln abwaehlbar und reist als eigenes Feld mit, der Server merkt sich nichts."""
    out = ["<p><a href='/angaben'>Zurück zu den Angaben</a></p>"]
    if problems:
        out.append("<h2>Nicht übernommen</h2><p class=dim>Gib diese Meldungen der KI, wenn sie die Datei nachbessern soll.</p><ul>%s</ul>"
                   % "".join("<li class=hot>%s</li>" % e(p) for p in problems))
    if not changes:
        return page("Zuordnungen prüfen", "".join(out) + "<p>Es gibt keine neuen Zuordnungen.</p>")
    rows = []
    for c in changes:
        raw = json.dumps({"art": c["art"], "name": c["name"], "neu": c["neu"]}, ensure_ascii=False)
        note = "<br><span class=hot>Keine CVE bekannt zu: %s</span>" % e(", ".join(c["leer"])) if c["leer"] else ""
        note += "<br><span class=dim>Hinweis der KI: %s</span>" % e(c["hinweis"]) if c["hinweis"] else ""
        note += "".join("<br><span class=dim>%s</span>" % e(t) for t in austausch.extra_text(c["neu"]))
        rows.append("<tr><td><label><input type=checkbox name=neu value='%s' checked> %s</label></td><td>%s</td><td><b>%s</b> %s%s</td></tr>" % (
            e(raw), e(("Stack " if c["art"] == "stacks" else "") + c["name"]), e(rule_text(c["alt"])),
            e(c["neu"].get("name", "")), e(rule_text(c["neu"])), note))
    out.append("<h2>%d Änderungen</h2><p class=dim>Prüfe vor allem ausgeblendete Images und ob der Hersteller stimmt.</p>"
               "<form method=post action='/zuordnungen/speichern'><div class=wrap><table><tr><th>Image oder Stack</th><th>Bisher</th>"
               "<th>Neu</th></tr>%s</table></div><p><button>Ausgewählte speichern</button></p></form>" % (len(changes), "".join(rows)))
    if from_link:
        out.append("<form method=post action='/vorschlaege'><button>Alle Vorschläge verwerfen</button></form>"
                   "<p class=dim>Nicht ausgewählte Vorschläge bleiben liegen, bis du sie verwirfst.</p>")
    return page("Zuordnungen prüfen", "".join(out))


def read_data():
    try:
        with open(DATA, encoding="utf-8") as f:
            data = json.load(f)
    except (OSError, ValueError):
        data = {}
    if not any(True for _ in bewertung.components(data)):
        raise SourceError("Für die Bewertung fehlt ein aktueller Bericht. Bitte zuerst den Bericht neu berechnen.")
    return data


def why(r):
    return "%s<br><span class=dim>%s %s%s</span>" % (e(r["begruendung"]), e(r["image"]), e(r["version"]),
                                                   ", Anwendung " + e(r["stack_version"]) if r.get("stack_version") else "")


def cve_link(r):
    return "<a href='https://app.opencve.io/cve/%s'>%s</a>" % (e(r["cve"]), e(r["cve"]))


def ratings_page(files, access, base, saved):
    out, again = ["<p><a href='/'>Zum Bericht</a></p>"], ("<form method=post action='/bericht'><button>Bericht neu berechnen</button></form>")
    if saved:
        out.append("<div class=way>Gespeichert. Im Bericht erscheint es erst nach dem Neuberechnen.%s</div>" % again)
    out.append("<p>Nicht jede Lücke einer Abhängigkeit ist in der Anwendung ausnutzbar, die sie nutzt. Hier bewertete Lücken zählen im "
               "Bericht nicht mit, bleiben dort aber mit Begründung sichtbar. Eine Bewertung gilt, bis sich die Version der Komponente oder "
               "der Anwendung ändert.</p>")
    try:
        data = read_data()
    except SourceError as exc:
        data = None
        out.append("<p class=hot>%s</p>%s" % (e(exc), again))
    if data:
        out.append("<h2>Mit KI bewerten</h2>" + link_form(
            access, base, "/bewertungen/vorschlaege", "bewertung", "Prüfe, welche Lücken in den Abhängigkeiten nicht ausnutzbar sind.",
            "Sie holt sich darüber die offenen Lücken, recherchiert und schlägt vor, welche du ignorieren kannst.",
            "sieht Stacks, Images, deren Versionen und offene Lücken, aber keine Server. Gib ihn nur einer KI, der du das anvertraust."))
    ratings = bewertung.read(files.bewertungen)
    if ratings:
        now = {(p.get("stack") or "", i, p["version"], p.get("stack_version")) for p in bewertung.components(data or {}) for i in p["images"]}
        rows = "".join("<tr><td><label><input type=checkbox name=weg value='%s'> %s</label></td><td>%s%s</td><td>%s</td></tr>" % (
            e(json.dumps(bewertung.ident(r))), cve_link(r), e(r.get("stack") or "ohne Stack"),
            "<br><span class=dim>gilt nicht mehr</span>" if data and ((r.get("stack") or "", r["image"]) + bewertung.state(r)) not in now else "",
            why(r)) for r in sorted(ratings, key=lambda r: (r.get("stack") or "", r["image"], r["cve"])))
        out.append("<h2>%d Bewertungen</h2><form method=post action='/bewertungen/entfernen'><div class=wrap><table><tr><th>CVE</th>"
                   "<th>Stack</th><th>Begründung</th></tr>%s</table></div><p><button>Ausgewählte entfernen</button></p></form>" % (
                       len(ratings), rows))
    return page("Lücken bewerten", "".join(out))


def rating_preview(changes, problems):
    out = ["<p><a href='/bewertungen'>Zurück</a></p>"]
    if problems:
        out.append("<h2>Nicht übernommen</h2><p class=dim>Der Bericht hat sich seit dem Vorschlag geändert.</p><ul>%s</ul>"
                   % "".join("<li class=hot>%s</li>" % e(p) for p in problems))
    rows = []
    for c in sorted(changes, key=lambda c: (c["stack"] or "", c["name"], c["cve"])):
        # Aktiv ausgenutzte muss der Nutzer bewusst ankreuzen
        rows.append("<tr><td><label><input type=checkbox name=neu value='%s'%s> %s</label>%s<br><span class=dim>CVSS %s</span></td>"
                    "<td>%s<br>%s</td><td>%s<br><span class=dim>%s</span></td></tr>" % (
                        e(json.dumps(ki.raw_rating(c), ensure_ascii=False)), "" if c["ausgenutzt"] else " checked", cve_link(c),
                        "<br><span class=hot>wird aktiv ausgenutzt</span>" if c["ausgenutzt"] else "", "?" if c["cvss"] is None else c["cvss"],
                        e(c["stack"] or "ohne Stack"), e(c["name"]), why(c), e(c["titel"])))
    if rows:
        out.append("<h2>%d Lücken als nicht relevant vorgeschlagen</h2><p class=dim>Prüfe, ob die Begründung zu deiner Konfiguration passt. "
                   "Aktiv ausgenutzte Lücken sind nicht vorausgewählt.</p><form method=post action='/bewertungen/speichern'><div class=wrap>"
                   "<table><tr><th>CVE</th><th>Komponente</th><th>Begründung</th></tr>%s</table></div><p><button>Ausgewählte ignorieren"
                   "</button></p></form>" % (len(rows), "".join(rows)))
    else:
        out.append("<p>Es gibt keine Vorschläge.</p>")
    out.append("<form method=post action='/bewertungen/vorschlaege'><button>Alle Vorschläge verwerfen</button></form>"
               "<p class=dim>Nicht ausgewählte Vorschläge bleiben liegen, bis du sie verwirfst.</p>")
    return page("Bewertungen prüfen", "".join(out))


def uploaded(kind, body):
    """Inhalt der hochgeladenen Datei."""
    parts = email.message_from_bytes(b"Content-Type: " + kind.encode("latin-1", "replace") + b"\r\n\r\n" + body, policy=email.policy.HTTP)
    for part in parts.iter_parts() if parts.is_multipart() else ():
        if part.get_param("name", header="content-disposition") == "datei":
            return (part.get_payload(decode=True) or b"").decode("utf-8-sig", "replace")
    raise SourceError("Es wurde keine Datei hochgeladen")


class Handler(BaseHTTPRequestHandler):
    job, files, access, rating = None, None, None, None
    timeout = 30

    def do_GET(self):
        self.guarded(self.ki if self.path.startswith("/ki/") else self.get)

    def do_POST(self):
        self.guarded(self.ki if self.path.startswith("/ki/") else self.post)

    def ki(self):
        """Zugang ohne Anmeldung: Hier geht es nie zu den uebrigen Seiten weiter, und ohne Token verraet er nichts."""
        url = urlsplit(self.path)
        token, _, name = url.path[len("/ki/"):].partition("/")
        access = next((a for a in (self.access, self.rating) if a.valid(token)), None)
        if access is None:
            self.close_connection = True  # ein mitgeschickter Inhalt bleibt ungelesen
            return self.reply(404, "Nicht gefunden. Der Link ist ungültig oder abgelaufen.\n", "text/plain")
        query = {k: v[0] for k, v in parse_qs(url.query).items()}
        try:
            if self.command == "POST":
                length = self.body_length(MAX_UPLOAD)
                if name != "ergebnis" or length is None:
                    self.close_connection = True
                    raise SourceError("Erwartet wird POST an …/ergebnis mit Content-Length und höchstens %d Bytes" % MAX_UPLOAD)
                body = self.rfile.read(length)
                answer = ki.rating_receive(access, body, read_data()) if access is self.rating else \
                    ki.receive(access, body, self.view(), products(self.files))
            elif access is self.rating:
                answer = self.rating_answer(name, query, token)
                if isinstance(answer, str):
                    return self.reply(200, answer, "text/plain")
            elif name == "":
                return self.reply(200, ki.guide(access, self.base() + "/ki/" + token), "text/plain")
            elif name == "liste":
                with open_store(self.files) as store:
                    answer = ki.listing(access, store, self.view(), query.get("umfang") == "alle")
            elif name == "produkt":
                with open_store(self.files) as store:
                    answer = ki.product(store, query.get("name", ""))
            elif name == "suche":
                with open_store(self.files) as store:
                    answer = ki.search(store, query.get("q", ""))
            else:
                raise SourceError("Diese Adresse gibt es nicht, siehe Anleitung: GET %s/ki/%s" % (self.base(), token))
        except SourceError as exc:
            return self.reply(400, json.dumps({"fehler": [str(exc)]}, ensure_ascii=False), "application/json")
        self.reply(200, json.dumps(answer, ensure_ascii=False, indent=1) + "\n", "application/json")

    def rating_answer(self, name, query, token):
        if name == "":
            return ki.rating_guide(self.rating, self.base() + "/ki/" + token)
        if name == "liste":
            return ki.rating_listing(self.rating, read_data(), bewertung.read(self.files.bewertungen), self.view(),
                                     query.get("unklar") == "1", query.get("stack"))
        if name == "cve":
            with open_store(self.files) as store:
                return bewertung.many_details(store, query.get("id", ""))
        raise SourceError("Diese Adresse gibt es nicht, siehe Anleitung: GET %s/ki/%s" % (self.base(), token))

    def base(self):
        """Adresse, unter der dieser Server gerade angesprochen wird; https kennt nur der Proxy davor."""
        proto = self.headers.get("X-Forwarded-Proto")
        return "%s://%s" % (proto if proto in ("http", "https") else "http", self.headers.get("Host") or "localhost")

    def body_length(self, limit):
        try:
            length = int(self.headers.get("Content-Length") or -1)
        except ValueError:
            return None
        return length if 0 <= length <= limit else None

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
            self.reply(200, page(status_title(self.job), "<p><a href='/'>Zum Bericht</a></p>" + status_body(self.job, self.files),
                                 self.job.running))
        elif path == "/angaben":
            self.reply(200, inputs_page(self.job, self.files, "gespeichert" in query, self.access, self.base()))
        elif path == "/bewertungen":
            self.reply(200, ratings_page(self.files, self.rating, self.base(), "gespeichert" in query))
        elif path == "/bewertungen/vorschlaege":
            waiting = self.rating.proposals()
            self.reply(200, rating_preview(*bewertung.check(waiting, read_data())) if waiting else rating_preview([], []))
        elif path in ("/bewertungen/speichern", "/bewertungen/entfernen"):
            self.redirect("/bewertungen")
        elif path == "/vorschlaege":
            self.reply(200, preview_page(*self.checked(self.access.proposals()), from_link=True))
        elif path == "/zuordnung" and query.get("image"):
            self.reply(200, rule_page(self.files, query["image"], query.get("suche", "")))
        elif path == "/stack" and query.get("name"):
            self.reply(200, rule_page(self.files, None, query.get("suche", ""), find_stack(self.files, query["name"])))
        elif path == "/zuordnungen.json":
            with open_store(self.files) as store:
                data = austausch.export(store, self.view(), query.get("umfang") == "alle")
            self.reply(200, json.dumps(data, ensure_ascii=False, indent=1), "application/json", name="zuordnungen.json")
        elif path in ("/version", "/zuordnung", "/stack", "/ignorieren", "/zuordnungen", "/zuordnungen/speichern", "/ki"):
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
        path = urlsplit(self.path).path
        length = self.body_length(MAX_UPLOAD if path.startswith(("/zuordnungen", "/bewertungen")) else MAX_BODY) if "Content-Length" in self.headers else 0
        if length is None:
            self.close_connection = True
            return self.reply(400, page("Ungültige Anfrage", "<p>Die Anfrage ist leer oder zu groß.</p>"))
        body = self.rfile.read(length)
        if path not in ("/aktualisieren", "/bericht", "/version", "/zuordnung", "/zuordnungen", "/zuordnungen/speichern", "/ignorieren",
                        "/ki", "/vorschlaege", "/bewertungen/speichern", "/bewertungen/entfernen", "/bewertungen/vorschlaege"):
            return self.reply(404, page("Nicht gefunden", ""))
        if not self.same_site():
            return self.reply(403, page("Abgelehnt", "<p>Die Anfrage kam von einer fremden Seite.</p>"))
        if path == "/zuordnungen":
            data = austausch.parse(uploaded(self.headers.get("Content-Type") or "", body))
            return self.reply(200, preview_page(*self.checked(data)))
        form = parse_qs(body.decode("utf-8", "replace"), keep_blank_values=True)
        one = lambda name: form.get(name, [""])[0]
        if path in ("/aktualisieren", "/bericht"):
            self.job.start(STEPS if path == "/aktualisieren" else STEPS[-1:])
            return self.redirect("/stand")
        if path == "/ki":
            rating = one("zweck") == "bewertung"
            access = self.rating if rating else self.access
            new = one("aktion") == "neu"
            access.create() if new else access.revoke()
            return self.redirect(("/bewertungen" if rating else "/angaben") + ("?neu=1" if new else ""))
        if path.startswith("/bewertungen/"):
            return self.save_ratings(path, form)
        if path == "/vorschlaege":
            self.access.drop()
            return self.redirect("/angaben")
        if path == "/version":
            self.job.edit(lambda: angaben.set_version(self.files.inventar(), one("image"), one("id"), one("version")))
        elif path == "/ignorieren":
            if one("aktion") not in ("ignorieren", "zeigen"):
                raise SourceError("Unbekannte Aktion")
            self.job.edit(lambda: angaben.ignore(self.files.produkte, form.get("eintrag", []), self.view().stacks,
                                                        one("grund") if one("aktion") == "ignorieren" else None))
        elif path == "/zuordnungen/speichern":
            self.save_rules(form.get("neu", []))
        else:
            self.save_rule(one("image"), one("stack"), one("aktion"), form.get("produkt", []), one("name"), one("version_von"))
        self.redirect("/angaben?gespeichert=1")

    def view(self):
        return angaben.overview(self.files.inventar(), self.files.produkte)

    def checked(self, data):
        return austausch.check(data, self.view(), products(self.files))

    def save_rules(self, chosen):
        """Prueft erneut: Zwischen Vorschau und Speichern kann sich alles geaendert haben."""
        data = {"stacks": {}, "images": {}}
        try:
            for raw in chosen:
                c = json.loads(raw)
                data[c["art"]][c["name"]] = {"zuordnung": c["neu"]}
        except (ValueError, KeyError, TypeError):
            raise SourceError("Die Auswahl ist nicht lesbar, bitte die Datei erneut hochladen")
        changes, problems = self.checked(data)
        if problems:
            raise SourceError("Nichts gespeichert. " + "; ".join(problems))
        if changes:
            self.job.edit(lambda: austausch.apply(self.files.produkte, changes))
        self.access.drop({(kind, name) for kind in data for name in data[kind]})

    def save_ratings(self, path, form):
        file = self.files.bewertungen
        try:
            if path.endswith("/vorschlaege"):
                self.rating.drop()
            elif path.endswith("/entfernen"):
                gone = {tuple(json.loads(raw)) for raw in form.get("weg", [])}
                if gone:
                    self.job.edit(lambda: bewertung.remove(file, gone, angaben.write))
            else:
                changes, problems = bewertung.check([json.loads(raw) for raw in form.get("neu", [])], read_data())
                if problems:
                    raise SourceError("Nichts gespeichert. " + "; ".join(problems))
                if changes:
                    self.job.edit(lambda: bewertung.add(file, changes, angaben.write))
                    self.rating.drop({bewertung.ident(c) for c in changes})
        except (ValueError, TypeError):
            raise SourceError("Die Auswahl ist nicht lesbar, bitte die Seite neu laden")
        self.redirect("/bewertungen" + ("" if path.endswith("/vorschlaege") else "?gespeichert=1"))

    def save_rule(self, repo, name_of_stack, action, chosen, name, source):
        stack = find_stack(self.files, name_of_stack) if name_of_stack else None
        if not stack:
            find_image(self.files, repo)
        known = products(self.files) if chosen else ()
        self.job.edit(lambda: angaben.set_rule(self.files.produkte, repo, action, chosen, name, known, stack, source))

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

    def reply(self, code, text, kind="text/html", cache="no-store", name=None):
        raw = text.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", kind + "; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        if name:
            self.send_header("Content-Disposition", 'attachment; filename="%s"' % name)
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "same-origin")
        self.send_header("Content-Security-Policy", "default-src 'none'; img-src 'self'; style-src 'unsafe-inline'; "
                                                    "script-src '" + SCRIPT_HASH + "'; "
                                                    "base-uri 'none'; frame-ancestors 'none'")
        self.end_headers()
        self.wfile.write(raw)

    def log_message(self, form, *args):
        if getattr(self, "path", "") != "/gesund":
            # Das Token im Protokoll waere fuer jeden Leser ein Zugang
            super().log_message(form, *(re.sub(r"/ki/[^/?\s]+", "/ki/***", a) if isinstance(a, str) else a for a in args))


def server(host, port, job, files):
    return ThreadingHTTPServer((host, port), type("Web", (Handler,), {"job": job, "files": files, "access": ki.Access(), "rating": ki.RatingAccess()}))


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
