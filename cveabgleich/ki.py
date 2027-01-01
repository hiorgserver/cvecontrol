"""Kurzlebige Zugaenge fuer eine KI: Images zuordnen oder bewerten, ob Luecken im jeweiligen Stack ausnutzbar sind.

Alles unter /ki/ laeuft ohne Anmeldung am Proxy, allein das Token in der Adresse berechtigt. Gespeichert wird hier nichts:
Vorschlaege liegen im Arbeitsspeicher, bis sie jemand im Web prueft und uebernimmt.
"""
import hmac
import json
import re
import secrets
import threading
import time

from . import austausch, bewertung, match
from .sources import SourceError

LIFETIME = 3600
MAX_HITS, MAX_SAMPLES = 50, 5
GUIDE = """# Images und Stacks den Produkten in OpenCVE zuordnen

Diese Adressen gelten bis %(ende)s Uhr und brauchen keine Anmeldung:

- GET %(url)s/liste
  Was noch zuzuordnen ist, mit Vorschlägen. Was du schon eingereicht hast, steht unter "vorgeschlagen". Mit ?umfang=alle auch das
  bereits Zugeordnete.
- GET %(url)s/suche?q=NAME
  Sucht Produkte in OpenCVE nach Teilen von Hersteller oder Produkt, mehrere Wörter müssen alle vorkommen. Liefert höchstens %(max)d
  Treffer mit der Zahl ihrer CVEs.
- GET %(url)s/produkt?name=HERSTELLER/PRODUKT
  Zeigt die neuesten CVEs eines Produkts mit Titel oder Beschreibung. Damit erkennst du, welche Software gemeint ist.
- POST %(url)s/ergebnis
  Nimmt Zuordnungen als JSON entgegen, auch in mehreren Teilen; ein späterer Vorschlag ersetzt den früheren. Die Antwort nennt unter
  "fehler", was nicht stimmt. Verbessere das und sende es erneut. Aufbau:

  {"stacks": {"NAME": {"zuordnung": {...}, "hinweis": "..."}}, "images": {"NAME": {"zuordnung": {...}}}}

Die Vorschläge werden nicht direkt gespeichert, der Nutzer prüft sie vorher.

## Regeln

%(regeln)s

## Zum Schluss

Nenne dem Nutzer kurz, was du zugeordnet hast und wo du unsicher warst. Er findet die Vorschläge in cvecontrol unter „Angaben“.
"""


RATING_GUIDE = """# Prüfen, ob Lücken in Abhängigkeiten ausnutzbar sind

Ein Server betreibt Anwendungen als Docker-Stacks. Ein Versionsabgleich hat Lücken in deren Bestandteilen gefunden, z. B. in ClickHouse
oder nginx innerhalb von Sentry. Viele davon sind dort nicht ausnutzbar, weil die Anwendung die betroffene Funktion nicht verwendet. Finde
diese und begründe es. Alle übrigen bleiben offen.

Diese Adressen gelten bis %(ende)s Uhr und brauchen keine Anmeldung:

- GET %(url)s/liste
  Offene Lücken je Stack und Komponente. Mit ?stack=NAME nur ein Stack, mit ?unklar=1 auch Lücken, bei denen schon der
  Versionsabgleich unsicher ist. "fruehere_bewertung" galt für einen älteren Stand und muss neu geprüft werden.
  "versionsabgleich_unklar" nennt deren Zahl. Bewerte zuerst die sicheren Treffer; die unsicheren nur, wenn der Nutzer es möchte.
  Was du schon eingereicht hast, steht je Komponente unter "vorgeschlagen".
- GET %(url)s/cve?id=CVE-...,CVE-...
  Einzelheiten zu bis zu 20 Lücken auf einmal: Beschreibung, CVSS-Vektor, Verweise und betroffene
  Versionen.
- POST %(url)s/ergebnis
  Nimmt Bewertungen als JSON entgegen, auch in mehreren Teilen. Die Antwort nennt unter "fehler", was nicht stimmt. Aufbau:

  {"bewertungen": [{"stack": "...", "image": "...", "version": "...", "cves": ["CVE-..."], "urteil": "ignorieren",
                    "begruendung": "..."}]}

  stack, image und version genau aus der Liste übernehmen. Mehrere CVEs nur zusammenfassen, wenn dieselbe Begründung für jede gilt.

Die Vorschläge werden nicht direkt gespeichert, der Nutzer prüft sie vorher.

## Regeln

- Im Zweifel offen lassen. Eine fälschlich ignorierte Lücke ist schlimmer als eine zu viel gemeldete. Schlage nur vor, was du belegen
  kannst, und lass alles andere weg.
- Lies zu jeder CVE die Einzelheiten und stelle fest, welche Funktion, welches Modul, welche Einstellung und welcher Zugang nötig sind.
- Prüfe dann an Quellen, ob das in diesem Stack vorkommt: Compose-Datei und Konfiguration des Herstellers ("herkunft", dort der
  Git-Tag zur "stack_version"), Quellcode und Dokumentation der Anwendung. Dein Vorwissen allein genügt nicht.
- Gute Gründe: Das betroffene Modul ist nicht eingebaut oder laut mitgelieferter Konfiguration nicht aktiv; die Anwendung ruft die
  Funktion nicht auf; die Lücke betrifft nur ein anderes Betriebssystem; das Image enthält den Fix nachweislich.
- Keine ausreichenden Gründe: niedriger CVSS-Wert; "nur intern erreichbar" oder "braucht Anmeldung" allein, denn Daten von außen laufen
  durch die Anwendung bis in Datenbank und Warteschlange; es gibt noch keinen Exploit; der Hersteller liefert noch kein Update.
- Bei "aktiv_ausgenutzt": true gilt das besonders streng.
- "ist_die_anwendung_selbst": true ist die Anwendung, keine Abhängigkeit. Dort ist eine Lücke nur ausnahmsweise nicht relevant.
- "basis_eines_eigenen_images": true ist Software wie PHP oder nginx, auf der ein selbst entwickeltes Image des Nutzers aufbaut. Dessen
  Code kennst du nicht. Schlage nur vor, was unabhängig davon nicht zutrifft, oder frage den Nutzer.
- Die Konfiguration des Nutzers siehst du nicht. Hängt das Ergebnis von ihr ab (eigene nginx-Regeln, veröffentlichte Ports, aktivierte
  Zusatzfunktionen), lass die Lücke offen und nenne dem Nutzer, was er nachsehen soll.
- Begründung auf Deutsch, ein bis drei Sätze: was die Lücke voraussetzt, warum das hier fehlt und woran du es erkannt hast (Datei, Seite
  oder Einstellung, gern mit Adresse).

## Zum Schluss

Nenne dem Nutzer kurz, was du als nicht relevant vorgeschlagen hast, welche Lücken du für relevant hältst und was offen blieb. Er findet die
Vorschläge in cvecontrol unter „Lücken bewerten“.
"""


class Access:
    """Hoechstens ein gueltiges Token; nach einem Neustart ist es hinfaellig."""

    def __init__(self):
        self.lock = threading.Lock()
        self.token, self.ends = None, 0
        self.found = {"stacks": {}, "images": {}}

    def create(self):
        with self.lock:
            self.token, self.ends = secrets.token_urlsafe(32), time.time() + LIFETIME

    def revoke(self):
        with self.lock:
            self.token = None

    def active(self):
        with self.lock:
            return self.token if self.token and time.time() < self.ends else None

    def valid(self, token):
        active = self.active()
        return bool(active) and hmac.compare_digest(active.encode(), token.encode("utf-8", "replace"))

    def add(self, changes):
        with self.lock:
            for c in changes:
                self.found[c["art"]][c["name"]] = {"zuordnung": c["neu"], "hinweis": c["hinweis"]}

    def count(self):
        with self.lock:
            return sum(map(len, self.found.values()))

    def proposals(self):
        with self.lock:
            return {kind: dict(items) for kind, items in self.found.items()}

    def drop(self, names=None):
        """names: [(Art, Name)], ohne Angabe alle."""
        with self.lock:
            for kind, items in self.found.items():
                for name in list(items):
                    if names is None or (kind, name) in names:
                        del items[name]


class RatingAccess(Access):
    """Eigenes Token: Dieser Zugang zeigt Versionen und Luecken, der fuer die Zuordnung nicht."""

    def __init__(self):
        super().__init__()
        self.found = {}

    def add(self, changes):
        with self.lock:
            self.found.update({bewertung.ident(c): c for c in changes})

    def count(self):
        with self.lock:
            return len(self.found)

    def proposals(self):
        """So, wie eine KI sie einreicht; geprueft wird beim Anzeigen erneut, der Bericht kann inzwischen ein anderer sein."""
        with self.lock:
            return [raw_rating(c) for c in self.found.values()]

    def drop(self, idents=None):
        with self.lock:
            self.found = {k: c for k, c in self.found.items() if idents is not None and k not in idents}


def raw_rating(change):
    return dict({f: change[f] for f in ("stack", "image", "version", "begruendung")}, cves=[change["cve"]], urteil=bewertung.IGNORE)


def rating_guide(access, url):
    return RATING_GUIDE % {"url": url, "ende": time.strftime("%H:%M", time.localtime(access.ends))}


def rating_listing(access, report, ratings, view, unclear, stack):
    data = bewertung.listing(report, ratings, view, unclear, stack)
    sent = {}
    for c in access.proposals():
        sent.setdefault((c["stack"], c["image"], c["version"]), []).extend(c["cves"])
    for s in data["stacks"]:
        for part in s["komponenten"]:
            done = sent.get((s["stack"], part["image"], part["version"]))
            if done:
                part["vorgeschlagen"] = sorted(done)
    return data


def rating_receive(access, body, report):
    data = _object(body)
    changes, problems = bewertung.check(data.get("bewertungen"), report)
    access.add(changes)
    return {"angenommen": [c["cve"] for c in changes], "fehler": problems}


def _object(body):
    try:
        data = json.loads(body.decode("utf-8-sig"))
    except ValueError as exc:
        raise SourceError("Kein gültiges JSON: %s" % exc)
    if not isinstance(data, dict):
        raise SourceError("Erwartet wird ein JSON-Objekt")
    return data


def guide(access, url):
    return GUIDE % {"url": url, "max": MAX_HITS, "ende": time.strftime("%H:%M", time.localtime(access.ends)),
                    "regeln": "\n".join("- " + r for r in austausch.RULES)}


def search(store, text):
    words = [w for w in map(match.norm, re.split(r"[\s/]+", text[:200])) if w]
    if not words:
        raise SourceError("Suchbegriff fehlt: suche?q=NAME")
    hits = []
    for vendor, product, count, v, p in store.products():
        if all(w in v or w in p for w in words):
            rank = 0 if p in words else 1 if any(p.startswith(w) for w in words) else 2
            hits.append((rank, -count, "%s/%s" % (vendor, product)))
    hits.sort()
    return {"treffer": {name: -n for _, n, name in hits[:MAX_HITS]}, "weitere": max(0, len(hits) - MAX_HITS)}


def product(store, name):
    """Die neuesten CVEs, damit sich gleichnamige Software unterscheiden laesst."""
    cves = sorted(store.cves_for({name}), key=lambda c: [int(x) for x in c.split("-")[1:]], reverse=True)
    if not cves:
        raise SourceError("Produkt %s gibt es in OpenCVE nicht" % name[:100])
    out = {}
    for cve, record in store.kb_records(cves[:MAX_SAMPLES]).items():
        cve_data = (record.get("opencve") or {})
        text = [((cve_data.get(f) or {}).get("data") or "") for f in ("title", "description")]
        out[cve] = " – ".join(t for t in text if isinstance(t, str) and t)[:400]
    return {"produkt": name, "anzahl": len(cves), "neueste": out}


def listing(access, store, view, everything):
    data, sent = austausch.export(store, view, everything), access.proposals()
    for kind in ("stacks", "images"):
        for name, item in data[kind].items():
            if name in sent[kind]:
                item["vorgeschlagen"] = sent[kind][name]["zuordnung"]
    return {"stacks": data["stacks"], "images": data["images"]}


def receive(access, body, view, known):
    """Nimmt auf, was stimmt, und nennt den Rest."""
    data = _object(body)
    if not (data.get("stacks") or data.get("images")):
        raise SourceError("Erwartet wird ein Objekt mit 'stacks' oder 'images'")
    data = {kind: data.get(kind) or {} for kind in ("stacks", "images")}
    lost = []
    for kind, items in data.items():
        if not isinstance(items, dict):
            raise SourceError("'%s' muss ein Objekt sein" % kind)
        for name, item in items.items():
            if isinstance(item, dict) and "zuordnung" not in item:
                # naheliegender Fehler, der sonst ohne Meldung verpuffte
                lost.append("%s %s: das Feld 'zuordnung' fehlt" % ("Stack" if kind == "stacks" else "Image", name))
    changes, problems = austausch.check(data, view, known)
    access.add(changes)
    return {"angenommen": [c["name"] for c in changes], "fehler": lost + problems}
