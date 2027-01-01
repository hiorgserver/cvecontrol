"""Bewertungen: Luecken einer Komponente, die im Zusammenhang ihres Stacks nicht ausnutzbar sind.

Eine Bewertung gilt nur fuer den geprueften Stand: gleicher Stack, gleiches Image, gleiche Version, gleiche Version der
Anwendung. Danach zaehlt die Luecke wieder, denn neue Versionen koennen eine bisher ungenutzte Funktion verwenden.
"""
import json
import os
import time

from .sources import SourceError

FILE = "bewertungen.json"
IGNORE = "ignorieren"
MIN_TEXT, MAX_TEXT = 30, 800


def read(path):
    if not os.path.exists(path):
        return []
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)["bewertungen"]
    except (OSError, ValueError, KeyError, TypeError) as exc:
        raise SourceError("%s: nicht lesbar (%s)" % (path, exc))


def state(rating):
    return rating.get("version"), rating.get("stack_version")


def ident(rating):
    return (rating.get("stack") or "", rating["image"], rating["cve"]) + state(rating)


def split(ratings, stack, repos, version, stack_version):
    """({CVE: gueltige Bewertung}, {CVE: ueberholte}) einer Zeile des Berichts."""
    valid, old = {}, {}
    for r in ratings:
        if (r.get("stack") or "") == (stack or "") and r["image"] in repos:
            (valid if state(r) == (version, stack_version) else old)[r["cve"]] = r
    return valid, {c: r for c, r in old.items() if c not in valid}


def components(report):
    """Bestandteile aus bericht.json, auch die in komplett gepflegten Stacks."""
    for entry in report.get("eintraege", []):
        for part in entry.get("komponenten") or [entry]:
            if part.get("image") and not part.get("fehler"):
                yield part


def _find(report, item):
    for part in components(report):
        if (part.get("stack") or "") == (item.get("stack") or "") and item.get("image") in part["images"] \
                and item.get("version") == part["version"]:
            return part
    raise SourceError("diese Komponente steht nicht im Bericht (stack, image und version genau aus der Liste übernehmen)")


def check(items, report):
    """(Bewertungen, Probleme)"""
    if not isinstance(items, list):
        raise SourceError("'bewertungen' muss eine Liste sein")
    out, problems = {}, []
    for item in items:
        label = "Eintrag"
        try:
            if not isinstance(item, dict):
                raise SourceError("muss ein Objekt sein")
            label = "%s/%s" % (str(item.get("stack") or "-")[:80], str(item.get("image"))[:120])
            part = _find(report, item)
            if item.get("urteil") != IGNORE:
                raise SourceError("'urteil' kennt nur den Wert '%s'; relevante Lücken einfach weglassen" % IGNORE)
            text = item.get("begruendung")
            if not isinstance(text, str) or not MIN_TEXT <= len(text.strip()) <= MAX_TEXT:
                raise SourceError("'begruendung' muss %d bis %d Zeichen lang sein" % (MIN_TEXT, MAX_TEXT))
            cves = item.get("cves")
            if not isinstance(cves, list) or not cves:
                raise SourceError("'cves' muss eine Liste von CVE-Nummern sein")
            known = {c["id"]: c for c in part["betroffen"] + part["unklar"]}
            unknown = [str(c)[:30] for c in cves if not isinstance(c, str) or c not in known]
            if unknown:
                problems.append("%s: für diese Komponente nicht gemeldet: %s" % (label, ", ".join(unknown)))
            for cve in cves:
                if isinstance(cve, str) and cve in known:
                    r = {"stack": part.get("stack"), "image": item["image"], "version": part["version"],
                         "stack_version": part.get("stack_version"), "cve": cve, "begruendung": " ".join(text.split())}
                    out[ident(r)] = dict(r, name=part["name"], titel=known[cve]["titel"], cvss=known[cve]["cvss"],
                                         ausgenutzt=known[cve]["ausgenutzt"])
        except SourceError as exc:
            problems.append("%s: %s" % (label, exc))
    return list(out.values()), problems


FIELDS = ("stack", "image", "version", "stack_version", "cve", "begruendung")


def add(path, changes, write):
    new = {ident(c): dict({f: c[f] for f in FIELDS}, datum=time.strftime("%Y-%m-%d")) for c in changes}
    write(path, {"bewertungen": [r for r in read(path) if ident(r) not in new] + list(new.values())})


def remove(path, idents, write):
    write(path, {"bewertungen": [r for r in read(path) if ident(r) not in idents]})


def listing(report, ratings, view, unclear=False, only=None):
    """Offene Luecken je Komponente, mit only nur eines Stacks; nennt keine Server."""
    from . import angaben  # greift ueber cli auf dieses Modul zu
    stacks = {s["name"]: s for s in view.stacks}
    out, unsure = {}, 0
    for part in components(report):
        if only and part.get("stack") != only:
            continue
        valid, old = split(ratings, part.get("stack"), part["images"], part["version"], part.get("stack_version"))
        cves = []
        for kind in ("betroffen", "unklar") if unclear else ("betroffen",):
            for c in part[kind]:
                if c["id"] in valid:
                    continue
                item = {"id": c["id"], "titel": c["titel"], "cvss": c["cvss"], "aktiv_ausgenutzt": c["ausgenutzt"]}
                if kind == "unklar":
                    item["versionsabgleich_unklar"] = c.get("grund")
                if c["id"] in old:
                    item["fruehere_bewertung"] = {f: old[c["id"]][f] for f in ("version", "stack_version", "begruendung")}
                cves.append(item)
        unsure += sum(c["id"] not in valid for c in part["unklar"])
        if not cves:
            continue
        stack = stacks.get(part.get("stack"))
        group = out.setdefault((part.get("stack"), part.get("stack_version")), {
            "stack": part.get("stack"), "anwendung": part.get("anwendung"), "stack_version": part.get("stack_version"),
            "herkunft": part.get("herkunft"), "alle_images": sorted(stack["images"]) if stack else part["images"], "komponenten": []})
        based = bool(part.get("basis_von"))
        main = not based and (not stack or angaben.main_image(stack) in part["images"])
        group["komponenten"].append({"image": part["image"], "name": part["name"], "version": part["version"],
                                     "dienste": part.get("dienste") or [], "ist_die_anwendung_selbst": main,
                                     "basis_eines_eigenen_images": based, "cves": cves})
    return {"stacks": list(out.values()), "versionsabgleich_unklar": unsure}


def many_details(store, text):
    cves = [c.strip() for c in text.split(",") if c.strip()]
    if not 0 < len(cves) <= 20:
        raise SourceError("Erwartet werden 1 bis 20 CVE-Nummern: cve?id=CVE-...,CVE-...")
    return {"cves": [details(store, c) for c in cves]}


def details(store, cve):
    """Was die Quellen zu einer CVE sagen."""
    record = store.kb_records([cve]).get(cve) if cve.startswith("CVE-") and cve.replace("-", "").isalnum() else None
    if not record:
        raise SourceError("%s ist in OpenCVE nicht bekannt" % cve[:30])
    data = record.get("opencve") or {}
    field = lambda name: (data.get(name) or {}).get("data")
    metrics = field("metrics") or data.get("metrics") or {}
    urls = [r.get("url") if isinstance(r, dict) else r for r in field("references") or []]
    row = store.db.execute("SELECT body FROM mitre WHERE cve=?", (cve,)).fetchone()
    cna = ((json.loads(row[0]) if row and row[0] else {}) or {}).get("cna") or {}
    texts = lambda name: [str(t.get("value"))[:1500] for t in cna.get(name) or [] if isinstance(t, dict) and t.get("value")]
    return {"id": cve, "titel": field("title"), "beschreibung": field("description"),
            "cvss": {k: {"wert": v["data"].get("score"), "vektor": v["data"].get("vector")} for k, v in metrics.items()
                     if k.startswith("cvss") and isinstance(v, dict) and v.get("data")},
            "schwachstellentyp": field("weaknesses"), "verweise": [u for u in urls if isinstance(u, str)][:25],
            "betroffen_laut_melder": (cna.get("affected") or [])[:10], "voraussetzungen": texts("configurations"),
            "umgehung": texts("workarounds")}
