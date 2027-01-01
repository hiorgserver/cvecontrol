import argparse
import json
import os
import re
import sys

from . import arcane, basis, bewertung, match, report, stacks, tags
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
    if not os.path.exists(path):
        raise SourceError("%s fehlt: Inventar aus Arcane lesen (Befehl: arcane) oder nach inventar.beispiel.json anlegen" % path)
    data = load(path)
    if isinstance(data, list):
        return data, ["Inventar: %s" % path]
    return data.get("eintraege", []), ["Inventar: %s, Stand %s" % (path, data.get("stand", "?"))] + data.get("hinweise", [])


def grouped(inventory, mapping, together=()):
    """Gleiche Anwendung in gleicher Version und gleichem Stack ist ein Upgrade, auch auf mehreren Servern.

    together: (Server, Stack), die als Ganzes aktualisiert werden und daher je Server getrennt bleiben.
    """
    groups = {}
    known = stacks.assign(inventory, mapping)
    # In komplett gepflegten Stacks baut der Hersteller die Images, auch wenn sie lokal entstehen
    mine = [e for e in known if (e.get("server", "-"), e.get("stack")) not in together]
    for e in basis.expand(mine) + [e for e in known if (e.get("server", "-"), e.get("stack")) in together]:
        repo, tag = split_image(e.get("image", ""))
        rule, role, based = e["regel"], e["rolle"], e.get("basis_name")
        if rule.get("ignorieren") or role == "teil":
            continue
        version = str(e.get("version") or tag or "")
        products = tuple(sorted((rule.get("produkte") or []) + (rule.get("sammel") or [])))
        ident = (products or repo, V.parse(version, lenient=True) or version, bool(e.get("veraltet")))
        server, stack, notes = e.get("server", "-"), e.get("stack"), row_notes(e)
        if based:
            ident += (based, stack)
        elif stack:
            ident += (stack, tag, server if (server, stack) in together else None)
        g = groups.get(ident)
        if g is None:
            groups[ident] = dict(e, name=rule.get("name") or (role and stack) or e.get("name") or repo, repo=repo, tag=tag, rule=rule,
                                 version=version, servers=[server], repos=[repo], notes=notes, dienste=list(e.get("dienste") or []))
            continue
        if server not in g["servers"]:
            g["servers"].append(server)
        if repo not in g["repos"]:
            g["repos"].append(repo)
        g["dienste"] += [d for d in e.get("dienste") or [] if d not in g["dienste"]]
        g["notes"] += [n for n in notes if n not in g["notes"]]
        if e.get("neueste") and not g.get("neueste"):
            g["neueste"] = e["neueste"]
    return list(groups.values())


def hidden(inventory, mapping, covered=()):
    """Ausgeblendete Images nach Grund, damit nichts still verschwindet. covered: aus basis.covered()"""
    reasons, parts, whole, single = {}, {}, {}, {}
    for e in stacks.assign(inventory, mapping):
        repo, rule = split_image(e.get("image", ""))[0], e["regel"]
        if e["rolle"] == "aus":
            single.setdefault((e["stack"], rule.get("grund") or "ohne Angabe"), set()).add(repo)
        elif repo in covered and basis.is_own(rule):
            reasons.setdefault("eigene Images, nur die Basis ist abgeglichen", set()).add(repo)
        elif rule.get("ignorieren") and e["rolle"]:
            whole.setdefault((e["stack"], rule.get("grund") or "ohne Angabe"), set()).add(repo)
        elif rule.get("ignorieren"):
            reasons.setdefault(rule.get("grund") or "ohne Angabe", set()).add(repo)
        elif e["rolle"] == "teil":
            parts.setdefault(e["stack"], set()).add(repo)
    return ["Stack %s wird ignoriert (%s), nicht abgeglichen: %s" % (s, why, ", ".join(sorted(v)))
            for (s, why), v in sorted(whole.items())] + [
                "Im Stack %s ignoriert (%s): %s" % (s, why, ", ".join(sorted(v))) for (s, why), v in sorted(single.items())] + ["Stack %s ist als Ganzes zugeordnet, nicht einzeln abgeglichen: %s" % (s, ", ".join(sorted(v)))
            for s, v in sorted(parts.items())] + ["Ausgeblendet (%s): %s" % (r, ", ".join(sorted(v))) for r, v in sorted(reasons.items())]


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


def evaluate(store, inventory, mapping, offline=False, log=print, catalog=None, ratings=()):
    rows, cache = [], {}
    members, entries = {}, {}
    for e in stacks.assign(inventory, mapping):
        if e.get("stack") and not (e["rolle"] == "ganz" and e["regel"].get("ignorieren")):
            members.setdefault((e.get("server", "-"), e["stack"]), set()).add(split_image(e.get("image", ""))[0])
            entries.setdefault((e.get("server", "-"), e["stack"]), []).append(e)
    catalog = catalog or stacks.Catalog()
    kinds = {k: catalog.find(repos) for k, repos in members.items()}
    together = {k for k, rule in kinds.items() if rule and rule["art"] == "komplett"}
    apps = {k: stacks.app_version(entries[k], rule) for k, rule in kinds.items()}
    for entry in grouped(inventory, mapping, together):
        repo, rule, version = entry["repo"], entry["rule"], entry["version"]
        own = k = V.parse(version, lenient=True)
        table, counted = rule.get("zaehlt_als"), version
        if table:
            counted = V.convert(version, table)
            k = V.parse(counted, lenient=True)
        row = {"name": entry["name"], "server": ", ".join(entry["servers"]), "version": version,
               "key": k, "own": own, "umgerechnet": bool(table), "notes": entry["notes"], "stack": entry.get("stack"), "place": (entry["servers"][0], entry.get("stack")),
               "repo": repo, "tag": entry["tag"], "dienste": entry["dienste"], "arcane": entry.get("arcane"),
               "image": entry.get("image", ""), "rule": rule, "rolle": entry["rolle"], "cands": (),
               "tag_unbekannt": entry.get("tag_unbekannt"), "ways": [],
               # vom Image selbst genannte Versionen sind vollstaendig, auch zweistellige wie 16.4
               "exact": V.precision(version) >= 3 or entry.get("versionsquelle") in ("Image-Variable", "Image-Label"), "hit": [], "unclear": [], "targets": {}, "total": 0}
        kind = kinds.get(row["place"])
        row.update(images=entry["repos"], stack_version=apps.get(row["place"]), ignored=[], anwendung=kind and kind["name"],
                   herkunft=kind and {"repo": "https://github.com/" + kind["github"], "compose": kind.get("compose")})
        rows.append(row)
        based = entry.get("basis_name")
        if based:
            row.update(basis_von=entry["repos"], basis_name=based, umgerechnet=False, tag="")
            if not row["exact"]:
                row["error"] = ("Das Image nennt nur %s %s ohne genaue Version. Abhilfe: beim Bauen das Label %s=\"%s:<genaue Version>\" setzen"
                                % (row["name"], version, basis.LABEL, based))
                continue
        if rule.get("pruefen"):
            row["error"] = rule["pruefen"]
            continue
        if not (rule.get("produkte") or rule.get("sammel")):
            row["error"] = "Image '%s' ist keinem Produkt zugeordnet (Befehl: zuordnen)" % repo
            continue
        if own is None:
            row["error"] = "Version '%s' ist nicht auswertbar, bitte 'version' im Inventar eintragen" % version
            continue
        if k is None:
            row["error"] = "Für Version '%s' fehlt die Umrechnung, bitte 'zaehlt_als' in produkte.json ergänzen" % version
            continue
        if table:
            row["exact"] = V.precision(counted) >= 3
            row["notes"] = row["notes"] + ["Abgeglichen als Version %s des Produkts" % counted]
        # dasselbe Image kann einzeln und als Vertreter seines Stacks verschieden zugeordnet sein
        slot = repo, json.dumps(rule, sort_keys=True)
        if slot not in cache:
            log("Prüfe %s ..." % repo)
            cache[slot] = candidates(store, rule, offline)
            if not cache[slot]:
                store.problems.append("%s: keine einzige CVE gefunden, Zuordnung prüfen" % repo)
        cands = row["cands"] = cache[slot]
        done = {c for c, since in (rule.get("behoben") or {}).items() if V.parse(since) and own >= V.parse(since)}
        done &= {c.id for c in cands}
        if done:
            cands = [c for c in cands if c.id not in done]
            row["notes"] = row["notes"] + ["%d CVEs laut produkte.json in diesem Image behoben" % len(done)]
        valid, old = bewertung.split(ratings, row["stack"], row["images"], version, row["stack_version"])
        open_at = lambda c: c.status(k, row["exact"]) != match.NO
        row["ignored"] = [(c, valid[c.id]["begruendung"]) for c in cands if c.id in valid and open_at(c)]
        cands = [c for c in cands if c.id not in valid]
        again = sorted(c.id for c in cands if c.id in old and open_at(c))
        if again:
            store.problems.append("Neu zu bewerten, weil sich eine Version geändert hat: %s in %s (%s)" % (
                row["name"], row["stack"] or row["server"], ", ".join(again)))
        newest = entry.get("neueste")
        if newest and table:
            newest = V.convert(newest, table)
        latest = V.parse(newest, lenient=True) if newest else None
        hit, row["targets"] = match.recommend(cands, k, row["exact"], latest, basis.KNOWN[based][3] if based else 1)
        order = lambda c: (-c.points_score, c.id)
        row["hit"] = sorted(hit, key=order)
        row["unclear"] = sorted((c for c in cands if c.status(k, row["exact"]) == match.UNKNOWN), key=order)
        row["total"] = len(cands) + len(done) + len(valid)
    states, out = {}, []
    for place, rule in kinds.items():
        if rule and rule["name"] not in states:
            log("Prüfe Stack %s ..." % rule["name"])
            states[rule["name"]] = stacks.upstream(store, rule, offline)
    built = [r for r in rows if r.get("basis_von")]
    versions = tags.published(store, {r["basis_name"] for r in built if r["hit"]}, log, offline)
    for row in built:
        basis.advise(row, versions.get(row["basis_name"]))
    out += built
    alone = [r for r in rows if r["place"] not in together and not r.get("basis_von")]
    # Tags zaehlen wie das Image, Treffer wie das Produkt: bei Umrechnung nicht miteinander vergleichen
    plain = [dict(r, hit=[], cands=()) if r["umgerechnet"] else r for r in alone]
    tags.advise(store, plain, log, offline)
    for row, source in zip(alone, plain):
        if row["umgerechnet"] and "tagrat" in source:
            row["tagrat"] = source["tagrat"]
    for row in alone:
        rule = kinds.get(row["place"])
        if row.get("error"):
            continue
        apps = sorted(r for r in members.get(row["place"], ()) if stacks.base(r) not in stacks.SIDE)
        app = rule["name"] if rule else row["stack"] if apps else None
        row["ways"] = stacks.advice(row, rule, rule and states[rule["name"]], app, mapping)
        advice = tags.sentence(row)
        if advice and row["hit"] and not row["umgerechnet"]:
            # der Registry-Stand ist genauer als der allgemeine Rat aus den CVE-Daten
            row["ways"] = [advice] + [w for w in row["ways"] if not w.startswith(("Tag im Compose", "Abwarten oder"))]
    for place in together:
        parts = sorted((r for r in rows if r["place"] == place), key=report.sort_key)
        if parts:
            out.append(stacks.bundle(kinds[place], states[kinds[place]["name"]], parts, mapping))
    out += alone
    return sorted(out, key=report.sort_key)


def tag_rows(store, inventory, mapping, offline, log, catalog, ratings=()):
    """Alle einzeln gepflegten Container, auch solche ohne CVE-Zuordnung, je Server und Stack."""
    rows = [r for r in evaluate(store, inventory, mapping, offline, log, catalog, ratings) if not r.get("parts")]
    done, by = [], {(r["repo"], r["tag"], r["version"], r["rolle"] and r["stack"]): r for r in rows}
    whole = {(e.get("server"), e.get("stack")) for e in inventory if e.get("stack")}
    whole = {p for p in whole if (catalog.find({split_image(e["image"])[0] for e in inventory
                                                if (e.get("server"), e.get("stack")) == p}) or {}).get("art") == "komplett"}
    loose = []
    for e in stacks.assign(inventory, mapping):
        if (e.get("server"), e.get("stack")) in whole or e["rolle"] == "teil" or (e["rolle"] and e["regel"].get("ignorieren")):
            continue
        repo, tag = split_image(e["image"])
        version = str(e.get("version") or tag or "")
        slot = repo, tag, version, e["rolle"] and e["stack"]
        base = by.get(slot) or {"hit": [], "tagrat": None}
        row = dict(base, server=e.get("server", "-"), stack=e.get("stack"), image=e["image"], version=e.get("version") or "",
                   repo=repo, tag=tag, rule=e["regel"], tag_unbekannt=e.get("tag_unbekannt"))
        if base.get("umgerechnet"):
            row["hit"] = []  # zaehlt anders als die Tags
        if row["rule"] and row["rule"].get("grund") == basis.OWN:
            continue
        done.append(row)
        if slot not in by:
            loose.append(row)
    tags.advise(store, loose, log, offline)
    return done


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
    cands = [match.Candidate(c, r, mitre.get(c), nvd.get(c), products, vague, rule.get("vorbehalt")) for c, r in kb.items()]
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
    for vendor, product, n, v, p in store.products_like(base):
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
    mapping = load(args.produkte, {})
    # noch nicht zugeordnete Images auch: Wer sie spaeter als eigene einordnet, braucht dann keinen neuen Abruf
    own = lambda repo: basis.is_own(mapping.get(repo)) or not stacks.usable(mapping.get(repo))
    entries, notes, missing = arcane.collect(arcane.Client(args.url, arcane.read_key()), log, args.gestoppte, own)
    if missing and not entries:
        raise SourceError("Kein Server konnte gelesen werden. " + "; ".join(notes))
    data = arcane.merge(old, entries, notes, missing)
    data["hinweise"] += tags.find_versions(data["eintraege"], mapping, log)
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
    # Umgeleitet nutzt Windows teils cp1252: fremde Zeichen in CVE-Titeln sollen den Bericht nicht abbrechen
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(errors="replace")
    try:
        load_env()
    except SourceError as exc:
        print("Fehler: %s" % exc, file=sys.stderr)
        return 1
    ap = argparse.ArgumentParser(prog="cveabgleich", description="Welche Upgrades beheben welche CVEs der Anwendungen?")
    ap.add_argument("--daten", default=os.path.expanduser("~/.cache/cve-abgleich"), help="Ordner für Daten und Index")
    ap.add_argument("--inventar", help="Vorgabe: %s, sonst inventar.json" % ARCANE_FILE)
    ap.add_argument("--produkte", default="produkte.json")
    ap.add_argument("--stacks", default="stacks.json", help="eigene Stack-Regeln, zusätzlich zu den mitgelieferten")
    ap.add_argument("--bewertungen", default=bewertung.FILE, help="als nicht relevant bewertete Lücken")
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
    t = sub.add_parser("tags", help="Tags empfehlen, unter denen nur Fehlerkorrekturen ankommen")
    t.add_argument("--offline", action="store_true", help="nur bereits geladene Daten nutzen")
    w = sub.add_parser("web", help="Bericht im Browser anzeigen und aktualisieren (ohne eigene Anmeldung)")
    w.add_argument("--host", default="127.0.0.1", help="Vorgabe: nur von diesem Rechner aus erreichbar")
    w.add_argument("--port", type=int, default=8080)
    args = ap.parse_args(argv)
    log = lambda m: print(m, file=sys.stderr)
    try:
        if args.cmd == "arcane":
            return read_arcane(args, log)
        if args.cmd == "web":
            options = ["--daten", args.daten, "--produkte", args.produkte, "--stacks", args.stacks, "--bewertungen", args.bewertungen]
            if args.inventar:
                options += ["--inventar", args.inventar]
            from . import angaben, web  # greifen selbst auf dieses Modul zu
            return web.serve(args.host, args.port, options,
                             web.Files(args.daten, args.produkte, lambda: angaben.inventory_path(args.inventar), args.bewertungen))
        store = Store(args.daten)
        if args.cmd == "aktualisieren":
            store.update_kb(log)
            return 0
        if not store.meta("commit"):
            raise SourceError("Noch keine Daten vorhanden, bitte zuerst 'aktualisieren' ausführen")
        mapping = load(args.produkte, {})
        if args.cmd == "zuordnen":
            images = [args.image] if args.image else [
                e.get("image", "") for e in stacks.assign(load_inventory(args.inventar)[0], mapping) if not e["rolle"]]
            for repo in sorted({split_image(i)[0] for i in images}):
                if args.image or repo not in mapping:
                    print(repo)
                    for name, n in suggest(store, repo, args.suche) or [("keine Vorschläge, --suche verwenden", 0)]:
                        print("  %-55s %d CVEs" % (name, n))
            return 0
        inventory, notes = load_inventory(args.inventar)
        if args.cmd == "tags":
            print(tags.as_text(tag_rows(store, inventory, mapping, args.offline, log, stacks.Catalog(load(args.stacks, [])),
                                        bewertung.read(args.bewertungen))))
            for p in store.problems + notes:
                print("Hinweis: " + p)
            return 0
        before = len(store.problems)
        rows = evaluate(store, inventory, mapping, args.offline, log, stacks.Catalog(load(args.stacks, [])),
                        bewertung.read(args.bewertungen))
        store.problems[before:before] = notes + hidden(inventory, mapping, basis.covered(rows))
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
