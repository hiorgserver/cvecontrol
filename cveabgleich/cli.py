import argparse
import json
import os
import re
import sys

from . import arcane, match, report
from . import versions as V
from .env import load_env
from .images import split_image
from .sources import SourceError, Store


def load(path, default=None):
    if default is not None and not os.path.exists(path):
        return default
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError) as exc:
        raise SourceError("%s: %s" % (path, exc))


def load_inventory(path):
    """Liste von Hand oder Datei aus Arcane; liefert (Eintraege, Hinweise)."""
    if not path:
        path = ARCANE_FILE if os.path.exists(ARCANE_FILE) else "inventar.json"
    data = load(path)
    if isinstance(data, list):
        return data, ["Inventar: %s" % path]
    return data.get("eintraege", []), ["Inventar: %s, Stand %s" % (path, data.get("stand", "?"))] + data.get("hinweise", [])


def grouped(inventory, mapping):
    """Gleiche Anwendung in gleicher Version ist ein Upgrade, auch auf mehreren Servern oder in mehreren Images."""
    groups = {}
    for e in inventory:
        repo, tag = split_image(e.get("image", ""))
        rule = mapping.get(repo) or {}
        if rule.get("ignorieren"):
            continue
        version = str(e.get("version") or tag or "")
        products = tuple(sorted((rule.get("produkte") or []) + (rule.get("sammel") or [])))
        ident = (products or repo, V.parse(version, lenient=True) or version, bool(e.get("veraltet")))
        server, notes = e.get("server", "-"), row_notes(e)
        g = groups.get(ident)
        if g is None:
            groups[ident] = dict(e, name=rule.get("name") or e.get("name") or repo, repo=repo, rule=rule,
                                 version=version, servers=[server], notes=notes)
            continue
        if server not in g["servers"]:
            g["servers"].append(server)
        g["notes"] += [n for n in notes if n not in g["notes"]]
        if e.get("neueste") and not g.get("neueste"):
            g["neueste"] = e["neueste"]
    return list(groups.values())


def hidden(inventory, mapping):
    """Ausgeblendete Images nach Grund, damit nichts still verschwindet."""
    reasons = {}
    for e in inventory:
        repo = split_image(e.get("image", ""))[0]
        rule = mapping.get(repo) or {}
        if rule.get("ignorieren"):
            reasons.setdefault(rule.get("grund") or "ohne Angabe", set()).add(repo)
    return ["Ausgeblendet (%s): %s" % (r, ", ".join(sorted(v))) for r, v in sorted(reasons.items())]


def row_notes(entry):
    out, arc = [], entry.get("arcane") or {}
    if entry.get("versionsquelle") not in (None, "Tag"):
        out.append("Version laut %s" % entry["versionsquelle"] if entry["versionsquelle"] != "von Hand"
                   else "Version von Hand eingetragen")
    if entry.get("veraltet"):
        out.append("Server nicht erreichbar, letzter bekannter Stand")
    status = arc.get("status")
    if status == "update" and not entry.get("neueste"):
        out.append("Arcane meldet ein neueres Image, dessen Version unbekannt ist")
    elif status == "update" and V.parse(entry["neueste"], True) == V.parse(entry.get("version"), True):
        out.append("Arcane meldet ein neu gebautes Image mit gleicher Version")
    elif status == "aktuell":
        out.append("laut Arcane kein neueres Image mit der eingestellten Update-Regel")
    elif status == "fehler":
        out.append("Arcane konnte nicht auf Updates prüfen: %s" % arc.get("text"))
    elif status == "ungeprüft":
        out.append("von Arcane noch nicht auf Updates geprüft")
    if status == "update" and arc.get("text"):
        out.append(arc["text"])
    return out


def evaluate(store, inventory, mapping, offline=False, log=print):
    rows, cache = [], {}
    for entry in grouped(inventory, mapping):
        repo, rule, version = entry["repo"], entry["rule"], entry["version"]
        k = V.parse(version, lenient=True)
        row = {"name": entry["name"], "server": ", ".join(entry["servers"]), "version": version,
               "key": k, "notes": entry["notes"],
               # vom Image selbst genannte Versionen sind vollstaendig, auch zweistellige wie 16.4
               "exact": V.precision(version) >= 3 or entry.get("versionsquelle") in ("Image-Variable", "Image-Label"), "hit": [], "unclear": [], "targets": {}, "total": 0}
        rows.append(row)
        if rule.get("pruefen"):
            row["error"] = rule["pruefen"]
            continue
        if not (rule.get("produkte") or rule.get("sammel")):
            row["error"] = "Image '%s' ist keinem Produkt zugeordnet (Befehl: zuordnen)" % repo
            continue
        if k is None:
            row["error"] = "Version '%s' ist nicht auswertbar, bitte 'version' im Inventar eintragen" % version
            continue
        if repo not in cache:
            log("Prüfe %s ..." % repo)
            cache[repo] = candidates(store, rule, offline)
            if not cache[repo]:
                store.problems.append("%s: keine einzige CVE gefunden, Zuordnung prüfen" % repo)
        cands = cache[repo]
        latest = V.parse(entry.get("neueste"), lenient=True) if entry.get("neueste") else None
        hit, row["targets"] = match.recommend(cands, k, row["exact"], latest)
        order = lambda c: (-c.points_score, c.id)
        row["hit"] = sorted(hit, key=order)
        row["unclear"] = sorted((c for c in cands if c.status(k, row["exact"]) == match.UNKNOWN), key=order)
        row["total"] = len(cands)
    return sorted(rows, key=report.sort_key)


def candidates(store, rule, offline):
    vague = rule.get("sammel") or []
    products = set(rule.get("produkte") or []) | set(vague)
    nvd = store.nvd_configs(products, offline)
    kb = store.kb_records(store.cves_for(products) | set(nvd))
    lost = set(nvd) - set(kb)
    if lost:
        store.problems.append("%d CVEs kennt nur NVD, noch nicht OpenCVE: %s" % (len(lost), ", ".join(sorted(lost)[:5])))
    stamps = {c: str((((r.get("mitre") or {}).get("updated")) or "")) for c, r in kb.items()}
    mitre = store.mitre_records({} if offline else stamps)
    if offline:
        for c in stamps:
            hit = store.db.execute("SELECT body FROM mitre WHERE cve=?", (c,)).fetchone()
            if hit:
                mitre[c] = json.loads(hit[0])
        missing = len(stamps) - len(mitre)
        if missing:
            store.problems.append("Offline: %d MITRE-Einträge fehlen" % missing)
    cands = [match.Candidate(c, r, mitre.get(c), nvd.get(c), products, vague) for c, r in kb.items()]
    return [c for c in cands if not c.rejected]


ARCANE_FILE = "inventar-arcane.json"
GENERIC = {"server", "manager", "app", "web", "api", "core", "backend", "frontend", "agent", "main", "docker"}


def suggest(store, repo, words=None):
    """Produktvorschlaege zu einem Image nach Namensaehnlichkeit."""
    org, _, name = repo.rpartition("/")
    if org and match.norm(name) in GENERIC:
        name = org.split("/")[-1]
    wanted = {match.norm(w) for w in (words or [name])}
    base = {re.sub(r"(server|docker|app|ce|ngx)$", "", w) or w for w in wanted} | wanted
    base = {b for b in base if len(b) > 2} or wanted
    scored = []
    for vendor, product, n, v, p in store.products():
        rank = 3 if p in wanted else 2 if p in base else 1 if any(p.startswith(b) or v == b for b in base) else 0
        if rank and match.norm(org) and match.norm(org) in (v, p):
            rank += 1
        if rank:
            scored.append((-rank, -n, "%s/%s" % (vendor, product)))
    return [(name, -n) for _, n, name in sorted(scored)[:12]]


def read_arcane(args, log):
    if not args.url:
        raise SourceError("Adresse fehlt: --url oder ARCANE_URL angeben")
    target = args.inventar or ARCANE_FILE
    old = load(target, {})
    if isinstance(old, list):
        raise SourceError("%s ist von Hand gepflegt und wird nicht überschrieben, bitte andere Datei wählen" % target)
    entries, notes, missing = arcane.collect(arcane.Client(args.url, arcane.read_key()), log, args.gestoppte)
    if missing and not entries:
        raise SourceError("Kein Server konnte gelesen werden. " + "; ".join(notes))
    data = arcane.merge(old, entries, notes, missing)
    arcane.write_private(target, data)
    unknown = [e for e in data["eintraege"] if not e.get("version")]
    print("%d Images auf %d Servern nach %s geschrieben" % (
        len(data["eintraege"]), len({e["server"] for e in data["eintraege"]}), target))
    for e in unknown:
        print("  Version unbekannt: %s auf %s" % (e["image"], e["server"]))
    for n in notes:
        print("Hinweis: " + n)
    return 0


def main(argv=None):
    try:
        load_env()
    except SourceError as exc:
        print("Fehler: %s" % exc, file=sys.stderr)
        return 1
    ap = argparse.ArgumentParser(prog="cveabgleich", description="Welche Upgrades beheben welche CVEs der Anwendungen?")
    ap.add_argument("--daten", default=os.path.expanduser("~/.cache/cve-abgleich"), help="Ordner für Daten und Index")
    ap.add_argument("--inventar", help="Vorgabe: %s, sonst inventar.json" % ARCANE_FILE)
    ap.add_argument("--produkte", default="produkte.json")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("aktualisieren", help="OpenCVE-Daten laden und indizieren")
    a = sub.add_parser("arcane", help="Inventar aus Arcane lesen (nur lesend)")
    a.add_argument("--url", default=os.environ.get("ARCANE_URL"), help="z. B. https://arcane.example.com, oder ARCANE_URL")
    a.add_argument("--gestoppte", action="store_true", help="auch gestoppte Container aufnehmen")
    z = sub.add_parser("zuordnen", help="Produktvorschläge für Images")
    z.add_argument("image", nargs="?", help="ohne Angabe: alle noch nicht zugeordneten aus dem Inventar")
    z.add_argument("--suche", nargs="+", help="andere Suchbegriffe")
    b = sub.add_parser("bericht", help="Rangliste ausgeben")
    b.add_argument("--html")
    b.add_argument("--json")
    b.add_argument("--offline", action="store_true", help="nur bereits geladene Daten nutzen")
    args = ap.parse_args(argv)
    log = lambda m: print(m, file=sys.stderr)
    try:
        if args.cmd == "arcane":
            return read_arcane(args, log)
        store = Store(args.daten)
        if args.cmd == "aktualisieren":
            store.update_kb(log)
            return 0
        if not store.meta("commit"):
            raise SourceError("Noch keine Daten vorhanden, bitte zuerst 'aktualisieren' ausführen")
        mapping = load(args.produkte, {})
        if args.cmd == "zuordnen":
            images = [args.image] if args.image else [e.get("image", "") for e in load_inventory(args.inventar)[0]]
            for repo in sorted({split_image(i)[0] for i in images}):
                if args.image or repo not in mapping:
                    print(repo)
                    for name, n in suggest(store, repo, args.suche) or [("keine Vorschläge, --suche verwenden", 0)]:
                        print("  %-55s %d CVEs" % (name, n))
            return 0
        inventory, notes = load_inventory(args.inventar)
        store.problems += notes + hidden(inventory, mapping)
        rows = evaluate(store, inventory, mapping, args.offline, log)
        stand = store.meta("stand")
        print(report.as_text(rows, store.problems, stand))
        if args.html:
            with open(args.html, "w", encoding="utf-8") as f:
                f.write(report.as_html(rows, store.problems, stand))
        if args.json:
            with open(args.json, "w", encoding="utf-8") as f:
                json.dump(report.as_dict(rows, store.problems, stand), f, ensure_ascii=False, indent=1)
        return 0
    except SourceError as exc:
        print("Fehler: %s" % exc, file=sys.stderr)
        return 1
