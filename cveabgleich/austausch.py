"""Zuordnungen als Datei ausgeben, ausserhalb (z. B. von einer KI) ergaenzen lassen und geprueft wieder einlesen.

Die Datei nennt weder Server noch Versionen. Beim Einlesen gilt nur, was sich an Inventar und OpenCVE-Daten pruefen laesst.
"""
import json
import re

from . import angaben, cli, stacks
from . import versions as V
from .sources import SourceError

FORMAT = "cvecontrol-zuordnung"
# diese Felder gehen hinaus und ersetzen beim Einlesen die bisherigen
FIELDS = ("produkte", "sammel", "name", "ignorieren", "grund", "pruefen", "version_von")
# Nur bei Images und nur beim Einlesen: Sie nennen teils Versionen, deshalb gehen sie nicht hinaus. Fehlen sie, bleibt der bisherige Wert.
EXTRA = {"zaehlt_als": "Umrechnung der Version", "vorbehalt": "Vorbehalt", "behoben": "gilt als behoben", "quelle": "Original"}
RULES = [
    "Ziel ist ein Abgleich mit CVEs: Zu jedem Image oder Stack gehören die Produkte aus OpenCVE (Format 'hersteller/produkt'), "
    "unter denen Lücken genau dieser Anwendung geführt werden.",
    "Oft gehören mehrere Namen zu einer Anwendung, z. B. 'mariadb/mariadb' und 'mariadb/server'. Nimm alle passenden. Fehlt einer, "
    "fehlen dessen CVEs ohne Warnung.",
    "'vorschlaege' nennt Produkte mit ähnlichem Namen und die Zahl ihrer CVEs. Viele davon sind falsch: Gleicher Name heißt nicht "
    "gleiche Software, prüfe den Hersteller. Andere Produkte sind erlaubt, sofern es sie in OpenCVE gibt; erfinde keine. "
    "Plugins, Client-Bibliotheken und Apps zu einer Anwendung gehören nicht dazu.",
    "Stacks zuerst: Wird ein Stack nur als Ganzes aktualisiert (z. B. Sentry, Harbor), ordne den Stack zu: "
    "{\"name\": \"Sentry\", \"produkte\": [\"getsentry/sentry\", \"sentry/sentry\"], \"version_von\": \"<Image aus diesem Stack>\"}. "
    "'version_von' ist das Image, dessen Version die der Anwendung ist, möglichst eines mit 'version_bekannt': true. "
    "Datenbanken usw. in diesem Stack werden dann nicht mehr einzeln abgeglichen.",
    "Werden die Container eines Stacks einzeln gepflegt (z. B. eigene Anwendung mit PostgreSQL), lass die Zuordnung des Stacks auf null "
    "und ordne die Images zu. Images, die nur in zugeordneten Stacks laufen, können auf null bleiben.",
    "Komponenten desselben Herstellers mit gleicher Versionszählung (bei Sentry z. B. Snuba) gehören zu den Produkten des Stacks, "
    "fremde oder anders gezählte nicht.",
    "Ein Stack steht auch dann in der Liste, wenn nur noch einzelne seiner Images offen sind ('zugeordnet': false). Sind seine übrigen "
    "Images schon zugeordnet, wird er vermutlich einzeln gepflegt: Dann genügen die offenen Images.",
    "Image zuordnen: {\"name\": \"MariaDB\", \"produkte\": [\"mariadb/mariadb\", \"mariadb/server\"]}.",
    "Selbst entwickelte Software: {\"ignorieren\": true, \"grund\": \"%s\"}. Fremde Software ohne Eintrag in OpenCVE: "
    "{\"ignorieren\": true, \"grund\": \"%s\"}." % (angaben.OWN, angaben.UNKNOWN),
    "Zählt ein fremdes Image seine Versionen anders als das Produkt, trage die Umrechnung ein, z. B. für Confluent Kafka neben 'produkte': "
    "\"zaehlt_als\": {\"7.6\": \"3.6\"} (Anfang der Image-Version: Version des Produkts, \"*\" für alle übrigen) und "
    "\"vorbehalt\": \"<Grund, warum Treffer unsicher sind>\". Kennst du die Umrechnung nicht sicher, lass das Image offen: Falsch gezählt "
    "fehlen Lücken ohne Warnung.",
    "Bist du bei einer Zuordnung nicht ganz sicher, begründe sie neben 'zuordnung' in einem Feld 'hinweis' (ein Satz), der Nutzer sieht ihn "
    "beim Prüfen. Kannst du dich nicht entscheiden, lass die Zuordnung auf null und nenne den Fall dem Nutzer.",
]
GUIDE = ["Aufgabe: Ergänze in dieser Datei die Felder 'zuordnung' und gib die ganze Datei als gültiges JSON zurück. Ändere sonst "
         "nichts. Anmerkungen gehören in deine Antwort außerhalb der Datei."] + RULES


def subset(rule):
    if (rule or {}).get("ignorieren"):  # eine fruehere Zuordnung ruht dann nur
        return {f: rule[f] for f in ("ignorieren", "grund") if rule.get(f)}
    return {f: rule[f] for f in FIELDS if (rule or {}).get(f)}


def hints(store, *words):
    """Vorschlaege zu mehreren Suchbegriffen, die besten jedes Begriffs zuerst."""
    lists = [cli.suggest(store, w) for w in dict.fromkeys(w for w in words if w)]
    out = {}
    for rank in range(max(map(len, lists), default=0)):
        for found in lists:
            if rank < len(found):
                out.setdefault(*found[rank])
    return dict(list(out.items())[:20])


def export(store, view, everything=False):
    """view: angaben.overview(). Ohne everything nur, was noch nicht zugeordnet ist."""
    loose, rules = {r["repo"] for r in view.loose}, {r["repo"]: r["regel"] for r in view.every}
    out = {"format": FORMAT, "anleitung": GUIDE, "stacks": {}, "images": {}}
    for s in view.stacks:
        if everything or (not angaben.assigned(s["regel"]) and loose & set(s["images"])):
            main = (s["regel"] or {}).get("version_von") or angaben.main_image(s)
            out["stacks"][s["name"]] = {
                "images": {repo: {"version_bekannt": known, "zugeordnet": angaben.assigned(rules.get(repo))}
                           for repo, known in sorted(s["images"].items())},
                "vorschlaege": hints(store, *angaben.stack_words(s["name"]), main), "zuordnung": subset(s["regel"]) or None}
    for r in view.every:
        if everything or r["repo"] in loose:
            org = r["repo"].rpartition("/")[0].split("/")[-1]
            out["images"][r["repo"]] = {"stacks": sorted(r["stacks"]), "vorschlaege": hints(store, r["repo"], org) or hints(store, *angaben.stack_words(stacks.base(r["repo"]))),
                                        "zuordnung": subset(r["regel"]) or None}
    return out


def parse(text):
    """Antworten einer KI enthalten oft noch Text oder ``` um das JSON."""
    start, end = text.find("{"), text.rfind("}")
    try:
        data = json.loads(text[start:end + 1]) if start >= 0 else None
    except ValueError as exc:
        raise SourceError("Die Datei ist kein gültiges JSON: %s" % exc)
    if not isinstance(data, dict) or data.get("format") != FORMAT:
        raise SourceError("Das ist keine Zuordnungsdatei von cvecontrol (Feld 'format' fehlt)")
    return data


def _verify(new, old, known, images):
    """Bereinigte Regel; SourceError nennt, was nicht stimmt. images: nur bei Stacks, sonst None."""
    if not isinstance(new, dict):
        raise SourceError("'zuordnung' muss ein Objekt oder null sein")
    new = {k: v for k, v in new.items() if v not in (None, False, "", [], {})}
    extra = set(new) - set(FIELDS if images is not None else FIELDS[:-1] + tuple(EXTRA))
    if extra:
        raise SourceError("unbekannte Felder: %s" % ", ".join(sorted(extra)))
    for f in ("produkte", "sammel"):
        if f in new and not (isinstance(new[f], list) and all(isinstance(p, str) for p in new[f])):
            raise SourceError("'%s' muss eine Liste von Namen sein" % f)
    for f in ("name", "grund", "pruefen", "version_von", "vorbehalt", "quelle"):
        if f in new and not (isinstance(new[f], str) and len(new[f]) <= 300):
            raise SourceError("'%s' muss ein kurzer Text sein" % f)
    if new.get("ignorieren", True) is not True:
        raise SourceError("'ignorieren' muss true sein")
    products = new.get("produkte", []) + new.get("sammel", [])
    if bool(products) + ("ignorieren" in new) + ("pruefen" in new) != 1:
        raise SourceError("genau eines von 'produkte', 'ignorieren' oder 'pruefen' angeben")
    _verify_extra(new)
    before = (old or {}).get("produkte", []) + (old or {}).get("sammel", [])
    for p in products:
        if p not in known and p not in before:
            near = sorted((n for n in known if n.rpartition("/")[2] == p.rpartition("/")[2]), key=lambda n: -known[n])[:5]
            raise SourceError("Produkt %s gibt es in OpenCVE nicht%s" % (p[:100], ", ähnlich: " + ", ".join(near) if near else ""))
    if "produkte" in new:
        new["produkte"] = list(dict.fromkeys(new["produkte"]))
    if images is not None and products:
        if new.get("version_von") not in images:
            raise SourceError("'version_von' muss ein Image dieses Stacks sein")
    else:
        new.pop("version_von", None)
    return new


def _verify_extra(new):
    if set(EXTRA) & set(new) and "produkte" not in new:
        raise SourceError("%s nur zusammen mit 'produkte'" % ", ".join(f for f in EXTRA if f in new))
    for f, key_ok in (("zaehlt_als", lambda k: k == "*" or V.parse(k)), ("behoben", lambda k: re.match(r"CVE-\d{4}-\d{4,}$", k))):
        if f in new and not (isinstance(new[f], dict) and len(new[f]) <= 200 and all(
                key_ok(k) and isinstance(v, str) and len(v) <= 100 and V.parse(v) for k, v in new[f].items())):
            raise SourceError("'%s' ist nicht lesbar, erwartet wird z. B. %s" % (
                f, '{"7.6": "3.6"}' if f == "zaehlt_als" else '{"CVE-2026-1234": "7.6.2"}'))
    if "quelle" in new and not re.match(r"[a-z0-9.-]+\.[a-z]+/[a-z0-9._/-]+$", new["quelle"]):
        raise SourceError("'quelle' muss ein Image mit Registry sein, z. B. docker.io/library/postgres")


def extra_text(rule):
    """Die Sonderfelder einer Regel in Worten; sie koennen Luecken ausblenden und muessen beim Pruefen sichtbar sein."""
    text = lambda v: ", ".join("%s → %s" % i for i in v.items()) if isinstance(v, dict) else v
    return ["%s: %s" % (label, text(rule[f])) for f, label in EXTRA.items() if f in rule]


def check(data, view, known):
    """(Aenderungen, Probleme). known: {Produkt: Anzahl CVEs}"""
    current = {"stacks": {s["name"]: (s["regel"], s["images"]) for s in view.stacks},
               "images": {r["repo"]: (r["regel"], None) for r in view.every}}
    changes, problems = [], []
    for kind, label in (("stacks", "Stack"), ("images", "Image")):
        items = data.get(kind) or {}
        if not isinstance(items, dict):
            raise SourceError("'%s' muss ein Objekt sein" % kind)
        for name, item in items.items():
            new = item.get("zuordnung") if isinstance(item, dict) else item
            note = item.get("hinweis") if isinstance(item, dict) else None
            note = note[:300] if isinstance(note, str) else ""
            if not new:
                continue  # leer heisst: nicht entschieden, Bestehendes bleibt
            try:
                if name not in current[kind]:
                    raise SourceError("steht nicht im Inventar")
                old, images = current[kind][name]
                new = _verify(new, old, known, images)
            except SourceError as exc:
                problems.append("%s %s: %s" % (label, name, exc))
                continue
            if new != dict(subset(old), **{f: old[f] for f in EXTRA if f in new and f in (old or {})}):
                changes.append({"art": kind, "name": name, "neu": new, "alt": old, "hinweis": note, "leer": [
                    p for p in new.get("produkte", []) if not known.get(p)]})
    return changes, problems


def apply(mapping, changes):
    def update(rules):
        for c in changes:
            key = (stacks.PREFIX if c["art"] == "stacks" else "") + c["name"]
            rules[key] = dict({k: v for k, v in (rules.get(key) or {}).items() if k not in FIELDS}, **c["neu"])
    angaben.change_rules(mapping, update)
