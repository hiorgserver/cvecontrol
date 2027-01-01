"""Angaben, die das Programm nicht selbst ermitteln kann: fehlende Versionen und die Zuordnung von Images.

Geschrieben wird in dieselben Dateien, die auch von Hand gepflegt werden; Felder, die hier nicht vorkommen, bleiben erhalten.
"""
import os
import shutil

from . import cli
from . import versions as V
from .arcane import write_private
from .images import split_image
from .sources import SourceError

OWN = "eigene Images"
UNKNOWN = "kein Produkt in OpenCVE gefunden"


def inventory_path(path):
    return path or (cli.ARCANE_FILE if os.path.exists(cli.ARCANE_FILE) else "inventar.json")


def _read(path, default):
    return cli.load(path, default) if os.path.exists(path) else default


def _entries(data):
    return data if isinstance(data, list) else data.get("eintraege", [])


def _write(path, data):
    """Der vorige Stand bleibt als .alt liegen: Die Dateien enthalten Handarbeit."""
    if os.path.exists(path):
        shutil.copy2(path, path + ".alt")
    write_private(path, data)


def assigned(rule):
    return bool(rule and (rule.get("produkte") or rule.get("sammel") or rule.get("ignorieren") or rule.get("pruefen")))


def overview(inventory, mapping):
    """(fehlende Versionen, von Hand eingetragene, nicht zugeordnete Images, alle Images); gleiche Images nur einmal."""
    entries, rules = _entries(_read(inventory, [])), _read(mapping, {})
    missing, manual, repos = {}, {}, {}
    for e in entries:
        repo, tag = split_image(e.get("image", ""))
        rule = rules.get(repo) or {}
        where = "%s (%s)" % (e.get("server", "-"), e["stack"]) if e.get("stack") else e.get("server", "-")
        repos.setdefault(repo, {"repo": repo, "orte": [], "regel": rules.get(repo)})["orte"].append(where)
        if rule.get("ignorieren") or rule.get("pruefen"):
            continue
        by_hand = e.get("versionsquelle") == "von Hand"
        known = V.parse(str(e.get("version") or tag or ""), lenient=True) is not None
        if known and not by_hand:
            continue
        group = manual if known else missing
        item = group.setdefault((e.get("image"), e.get("imageId")), {
            "image": e.get("image", ""), "id": e.get("imageId") or "", "name": rule.get("name") or repo,
            "version": e.get("version") or "", "zuletzt": None, "orte": []})
        item["orte"].append(where)
        item["zuletzt"] = item["zuletzt"] or e.get("zuletzt")
    every = [repos[r] for r in sorted(repos)]
    return list(missing.values()), list(manual.values()), [r for r in every if not assigned(r["regel"])], every


def set_version(inventory, image, image_id, version):
    """Gilt fuer alle Container mit genau diesem Image; leer entfernt eine eigene Angabe wieder."""
    version = version.strip()
    if version and (len(version) > 80 or V.parse(version, lenient=True) is None):
        raise SourceError("„%s“ ist keine lesbare Version, erwartet wird z. B. 2.45.6" % version[:80])
    data = _read(inventory, [])
    tag = split_image(image)[1]
    hits = [e for e in _entries(data) if e.get("image") == image and (e.get("imageId") or "") == image_id
            and (e.get("versionsquelle") == "von Hand" or V.parse(str(e.get("version") or tag or ""), lenient=True) is None)]
    if not hits:
        raise SourceError("Dieses Image steht nicht mehr so im Inventar, bitte die Seite neu laden")
    for e in hits:
        e["version"], e["versionsquelle"] = version or None, "von Hand" if version else None
        e.pop("zuletzt", None)
    _write(inventory, data)


def set_rule(mapping, repo, action, products=(), name="", known=()):
    """action: zuordnen, eigen oder ohne. known: in OpenCVE vorhandene Produktnamen."""
    rules = _read(mapping, {})
    rule = dict(rules.get(repo) or {})
    if action == "zuordnen":
        unknown = [p for p in products if p not in known and p not in (rule.get("produkte") or [])]
        if unknown:
            raise SourceError("Unbekanntes Produkt: %s" % ", ".join(unknown)[:200])
        if not products and not rule.get("sammel"):
            raise SourceError("Bitte mindestens ein Produkt auswählen")
        rule["produkte"] = list(dict.fromkeys(products))
        for field in ("ignorieren", "grund", "pruefen"):
            rule.pop(field, None)
        rule.pop("name", None)
        if name.strip():
            rule["name"] = name.strip()[:80]
    elif action in ("eigen", "ohne"):
        rule.update(ignorieren=True, grund=OWN if action == "eigen" else UNKNOWN)
    else:
        raise SourceError("Unbekannte Aktion")
    rules[repo] = rule
    _write(mapping, rules)
