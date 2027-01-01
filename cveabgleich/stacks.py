"""Ordnet Container ihrem Stack zu und vergleicht mit dem, was dessen Hersteller aktuell ausliefert.

art "komplett": Der Hersteller pflegt alle Container gemeinsam, einzelne Upgrades sind nicht vorgesehen.
art "vorlage":  Der Hersteller veroeffentlicht nur ein Beispiel; Datenbank usw. pflegt der Betreiber selbst.
"""
import json
import os
import re
import time
from fnmatch import fnmatch
from urllib.parse import quote

from . import match
from . import versions as V
from .images import split_image
from .sources import SourceError, fetch_json, fetch_text

CATALOG = os.path.join(os.path.dirname(os.path.abspath(__file__)), "stacks.json")
RAW, API = "https://raw.githubusercontent.com/", "https://api.github.com/repos/"
MAX_AGE = 6 * 3600
# Beiwerk, das selten der eigentliche Zweck eines Stacks ist
SIDE = {"postgres", "redis", "valkey", "mariadb", "mysql", "mongo", "memcached", "elasticsearch", "meilisearch", "minio",
        "silo", "nginx", "phpmyadmin", "pgbouncer", "redis-stack", "autoheal", "mailhog", "pg-backup"}
_VAR = re.compile(r"\$\{(\w+)(?::?[-?]([^}]*))?\}|\$(\w+)")


# Schluessel in produkte.json fuer ganze Stacks, mit "/Image" dahinter fuer ein Image nur in diesem Stack.
# Ein Image-Name enthaelt nie einen Doppelpunkt, ein Compose-Projekt nie einen Schraegstrich.
PREFIX = "stack:"


def usable(rule):
    return bool(rule and (rule.get("produkte") or rule.get("sammel") or rule.get("ignorieren") or rule.get("pruefen")))


def part_key(stack, repo):
    return "%s%s/%s" % (PREFIX, stack, repo)


def rule_of(entry, mapping):
    """(Regel, Rolle). Rolle "ganz": steht fuer den ganzen Stack, "teil": davon abgedeckt, None: einzeln zugeordnet,
    "aus": nur in diesem Stack ignoriert."""
    repo = split_image(entry.get("image", ""))[0]
    own, whole = mapping.get(repo) or {}, mapping.get(PREFIX + (entry.get("stack") or ""))
    if not entry.get("stack") or not usable(whole):
        here = mapping.get(part_key(entry.get("stack") or "", repo)) or {}
        return (here, "aus") if entry.get("stack") and here.get("ignorieren") else (own, None)
    if whole.get("ignorieren") or whole.get("pruefen"):
        return whole, "ganz"
    if repo != whole.get("version_von"):
        return {}, "teil"
    # Was nur fuer das Image gilt, bleibt gueltig, solange es um dasselbe Produkt geht
    same = set(own.get("produkte") or []) == set(whole.get("produkte") or [])
    fields = ("quelle", "zaehlt_als", "vorbehalt", "behoben") if same else ("quelle",)
    return {**{f: own[f] for f in fields if f in own}, **whole}, "ganz"


def assign(inventory, mapping):
    """Ergaenzt jeden Eintrag um Regel und Rolle. Fehlt in einem Stack das Image mit der Version, faellt das auf."""
    out, led = [], set()
    for e in inventory:
        rule, role = rule_of(e, mapping)
        out.append(dict(e, regel=rule, rolle=role))
        if role == "ganz":
            led.add((e.get("server"), e["stack"]))
    for e in out:
        place = (e.get("server"), e.get("stack"))
        if e["rolle"] == "teil" and place not in led:
            led.add(place)
            whole = mapping[PREFIX + e["stack"]]
            e.update(rolle="ganz", regel={"name": whole.get("name") or e["stack"], "pruefen":
                     "Im Stack %s läuft das Image %s nicht, das die Version bestimmt. Bitte die Zuordnung des Stacks anpassen"
                     % (e["stack"], whole.get("version_von") or "(ohne Angabe)")})
    return out


def app_version(entries, rule):
    """Version der Anwendung eines Stacks, None wenn keine Regel sie nennt. entries: aus assign()"""
    found = [str(e["version"]) for e in entries if e.get("version") and V.parse(str(e["version"]), True) and (
        e["rolle"] == "ganz" or any(fnmatch(split_image(e.get("image", ""))[0], p) for p in (rule or {}).get("eigene", ())))]
    return max(found, key=lambda v: (V.parse(v, True), v), default=None)


def base(repo):
    return repo.rsplit("/", 1)[-1]


def parse_env(text):
    out = {}
    for line in (text or "").splitlines():
        m = re.match(r"\s*(?:export\s+)?(\w+)\s*=\s*(.*?)\s*$", line)
        if m:
            out[m.group(1)] = m.group(2).strip("\"'")
    return out


def parse_compose(text, env=None):
    """{Dienst: (Image, ist Grundimage)}. Liest nur 'image' und das Build-Argument BASE_IMAGE."""
    env, out, inside, step, service = env or {}, {}, False, None, None
    fill = lambda m: env.get(m.group(1) or m.group(3)) or (m.group(2) or "")
    for line in (text or "").splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        indent = len(line) - len(line.lstrip())
        if indent == 0:
            inside, step = line.startswith("services:"), None
            continue
        if not inside:
            continue
        step = step or indent
        if indent == step:
            service = line.strip().split(":")[0].strip("\"'")
            continue
        m = re.match(r"\s*-?\s*(image|BASE_IMAGE)\s*[:=]\s*(.+?)\s*$", line)
        if m:
            ref = _VAR.sub(fill, re.sub(r"\s+#.*$", "", m.group(2)).strip("\"'"))
            if m.group(1) == "BASE_IMAGE" or service not in out:
                out[service] = (ref, m.group(1) == "BASE_IMAGE")
    return out


class Catalog:
    def __init__(self, extra=None):
        with open(CATALOG, encoding="utf-8") as f:
            self.rules = list(extra or []) + json.load(f)

    def find(self, repos):
        """Passender Eintrag zu den Images eines Stacks."""
        for rule in self.rules:
            if any(fnmatch(r, p) for r in repos for p in rule["erkennung"]):
                return rule
        return None


def _snapshot(rule, ref):
    path = lambda name: RAW + "%s/%s/%s" % (rule["github"], quote(ref, safe="/"), name)

    def text(name):
        got = fetch_text(path(name))
        if got is None:
            raise SourceError("%s fehlt in %s (%s)" % (name, rule["github"], ref))
        return got

    services = {}
    if rule.get("compose"):
        services = parse_compose(text(rule["compose"]), parse_env(text(rule["env"])) if rule.get("env") else {})
        if not services:
            raise SourceError("%s in %s ist nicht lesbar" % (rule["compose"], rule["github"]))
    for pattern, (name, arg) in (rule.get("dockerfiles") or {}).items():
        m = re.search(r"^ARG\s+%s=\"?([^\"\s]+)" % re.escape(arg), text(name), re.M)
        if m:
            services[pattern] = ("%s:%s" % (pattern, m.group(1)), True)
    return services


def upstream(store, rule, offline=False):
    """Aktueller Stand des Herstellers, bis zu sechs Stunden zwischengespeichert; None, wenn unbekannt."""
    slot = "stack:" + json.dumps(rule, sort_keys=True)
    known = json.loads(store.meta(slot) or "null")
    if known and (offline or time.time() - known["abruf"] < MAX_AGE):
        return known
    if offline:
        return None
    try:
        data = {"abruf": time.time(), "version": None, "datum": None, "kommend": None}
        ref = "HEAD"
        if rule.get("stand") != "HEAD":
            rel = fetch_json(API + rule["github"] + "/releases/latest")
            if not rel:
                raise SourceError("%s hat kein Release" % rule["github"])
            ref = rel["tag_name"]
            data["version"], data["datum"] = re.sub(r"^.*/", "", ref), str(rel.get("published_at") or "")[:10]
        data["dienste"] = _snapshot(rule, ref)
        if ref != "HEAD" and rule["art"] == "komplett" and rule.get("compose"):
            data["kommend"] = _snapshot(rule, "HEAD")
    except SourceError as exc:
        store.problems.append("Stand von %s nicht aktuell abrufbar: %s" % (rule["name"], exc))
        return known
    store.meta(slot, json.dumps(data))
    store.db.commit()
    return data


def shipped(rule, services, row, mapping, version=None):
    """Tag, mit dem der Hersteller diesen Container ausliefert; None = kommt nicht vor, '' = ohne feste Version."""
    if version and any(fnmatch(row["repo"], p) for p in rule["eigene"]):
        return version
    name = lambda repo: (mapping.get(repo) or {}).get("name")
    same = lambda repo: base(repo) == base(row["repo"]) or (name(repo) and name(repo) == name(row["repo"]))
    for service in row.get("dienste") or []:
        for pattern, (ref, is_base) in services.items():
            repo, tag = split_image(ref)
            if fnmatch(service, pattern) and (is_base or same(repo)):
                return tag
    for ref, _ in services.values():
        repo, tag = split_image(ref)
        if same(repo):
            return tag
    return None


def moving(tag, version):
    """Beweglicher Tag: 16-alpine oder latest zeigen im Lauf der Zeit auf neue Versionen."""
    return V.parse(tag, True) is None or V.precision(tag) < V.precision(version)


def within(tag, target):
    """Kann ein beweglicher Tag die Zielversion liefern?"""
    if V.parse(tag, True) is None:
        # trixie, alpine, latest: immer die neueste Version
        return True
    n = V.precision(tag)
    pad = lambda k: (k[0] + (0,) * n)[:n]
    return pad(V.parse(tag, True)) == pad(target)


def effect(row, tag):
    """Welche Treffer der ausgelieferte Tag behebt: (behobene CVEs, Beschreibung)."""
    now = row.get("own") or row["key"]
    if tag is None:
        return set(), "kommt in der Vorlage nicht vor"
    if moving(tag, row["version"]):
        return set(), "%s, ohne genaue Version" % (tag and "Tag %s" % tag or "ohne Tag")
    k = V.parse(tag, True)
    if k < now:
        return set(), "%s, älter als eure" % tag
    if k == now:
        return set() if row.get("umgerechnet") else {c.id for c in row["hit"] if c.status(k) == match.NO}, "unverändert %s" % tag
    if row.get("umgerechnet"):
        return set(), "%s, Wirkung nicht berechnet (andere Versionszählung)" % tag
    fixed = {c.id for c in row["hit"] if c.status(k) == match.NO}
    return fixed, "%s, behebt %d von %d" % (tag, len(fixed), len(row["hit"]))


def advice(row, rule, state, app, mapping):
    """Handlungsempfehlungen fuer einen Container, den der Betreiber selbst pflegt."""
    out, tag, name = [], row.get("tag") or "", base(row["repo"])
    image = name + (":" + tag if tag else "")
    near, far = ((row["targets"].get(t) or {}) for t in ("zweig", "gesamt"))
    goal = near or far
    if goal:
        target = goal["version"]
        vague = V.show(target).startswith("nach ")
        show = lambda k: ("eine Version " if V.show(k).startswith("nach ") else "") + V.show(k)
        if row.get("umgerechnet"):
            out.append("Image auf einen Stand bringen, der %s des Produkts enthält" % show(target))
        elif row.get("tag_unbekannt"):
            out.append("Container neu erstellen und Version prüfen: Er läuft mit einem Image ohne Tag, "
                       "meist wurde unter dem Tag im Compose schon ein neueres gezogen. Ziel: %s" % show(target))
        elif moving(tag, row["version"]) and within(tag, target):
            note = "; ob die Lücke darin behoben ist, geben die CVE-Daten nicht her" if vague else ""
            if arc_status(row) == "update":
                out.append("Image neu ziehen und Container neu erstellen: Der Tag in %s ist beweglich, "
                           "Arcane meldet ein neueres Image%s" % (image, note))
            elif arc_status(row) == "aktuell":
                out.append("Abwarten oder anderen Tag wählen: Unter %s gibt es laut Arcane noch nichts Neueres" % image)
            else:
                out.append("Image neu ziehen: Der Tag in %s ist beweglich%s" % (image, note))
            if V.parse(tag, True) is None and name in SIDE:
                out.append("Vorsicht: %s legt keine Hauptversion fest, das neue Image kann einen großen Sprung machen" % image)
        else:
            text = "Tag im Compose ändern: %s auf %s" % (image, show(target))
            if near and far:
                text += ", für alle behebbaren Lücken auf %s" % show(far["version"])
            out.append(text)
        if app and name in SIDE:
            out.append("Nebencontainer: Ein Upgrade von %s allein ändert daran nichts" % app)
    if row["hit"] and rule and state:
        ships = shipped(rule, state["dienste"], row, mapping, state["version"])
        if ships is not None:
            where = "%s%s" % (rule["name"], " " + state["version"] if state["version"] else "")
            out.append("Vorlage von %s: %s" % (where, effect(row, ships)[1]))
    return out


def arc_status(row):
    return (row.get("arcane") or {}).get("status")


def bundle(rule, state, rows, mapping):
    """Fasst einen komplett vom Hersteller gepflegten Stack zu einer Zeile zusammen."""
    own = [r for r in rows if (r.get("rolle") or any(fnmatch(r["repo"], p) for p in rule["eigene"])) and r["key"]]
    now = max((r["key"] for r in own), default=None)
    out = {"name": rule["name"], "server": rows[0]["server"], "stack": rows[0].get("stack"), "parts": rows,
           "version": V.show(now) if now else "", "key": now, "exact": True, "notes": [], "targets": {}, "ways": [],
           "hit": [c for r in rows for c in r["hit"]], "unclear": [c for r in rows for c in r["unclear"]],
           "ignored": [i for r in rows for i in r.get("ignored") or []], "total": sum(r["total"] for r in rows), "release": state, "fixed": set(), "coming": set()}
    if not state:
        out["ways"] = ["Nur als ganzen Stack aktualisieren; was der Hersteller aktuell ausliefert, ist unbekannt"]
        return out
    for r in rows:
        if r.get("error"):
            continue
        tag = state["version"] if r.get("rolle") and state["version"] else \
            shipped(rule, state["dienste"], r, mapping, state["version"])
        fixed, r["ships"] = effect(r, tag)
        target = None if r.get("umgerechnet") else (r["targets"].get("zweig") or {}).get("version")
        if (tag is not None and target and not V.show(target).startswith("nach ") and moving(tag, r["version"])
                and within(tag, target) and arc_status(r) == "update"):
            fixed = set(r["targets"]["zweig"]["fixed"])
            r["ships"] += ", wird beim Upgrade neu gezogen"
        r["stack_fixed"] = fixed
        out["fixed"] |= fixed
        if state.get("kommend") and r["hit"]:
            late, text = effect(r, shipped(rule, state["kommend"], r, mapping))
            if late - fixed:
                out["coming"] |= late - fixed
                r["ships"] += "; im Entwicklungszweig " + text
    hits = {c.id for c in out["hit"]}
    label = "%s %s (%s)" % (rule["name"], state["version"], state["datum"]) if state["version"] else "Der Hauptzweig von " + rule["name"]
    release = V.parse(state["version"], True)
    newer = release and now and release > now
    if out["fixed"]:
        out["ways"].append("Stack als Ganzes aktualisieren, keine einzelnen Container: %s behebt %d von %d" % (label, len(out["fixed"]), len(hits)))
    elif hits:
        out["ways"].append("Abwarten, nicht einzeln aktualisieren: %s behebt keine der %d Lücken" % (label, len(hits)))
    elif newer:
        out["ways"].append("%s ist verfügbar, behebt aber keine bekannte Lücke eurer Version" % label)
    if release and release == now:
        out["ways"].append("Ihr nutzt bereits das aktuelle Release")
    if out["coming"]:
        out["ways"].append("%d weitere sind im Entwicklungszweig schon behoben" % len(out["coming"]))
    left = [c.id for c in out["hit"] if c.exploited and c.id not in out["fixed"]]
    if left:
        out["warning"] = "Wird laut KEV/CISA ausgenutzt und bleibt offen: " + ", ".join(sorted(set(left)))
    return out
