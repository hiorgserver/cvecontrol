"""Angaben, die das Programm nicht selbst ermitteln kann: fehlende Versionen und die Zuordnung von Images.

Geschrieben wird in dieselben Dateien, die auch von Hand gepflegt werden; Felder, die hier nicht vorkommen, bleiben erhalten.
"""
import os
import re
import shutil
from collections import namedtuple

from . import basis, cli, match, stacks
from . import versions as V
from .arcane import write_private
from .images import split_image
from .sources import SourceError

OWN = basis.OWN
_FILLER = {"self", "hosted", "selfhosted", "docker", "compose", "stack", "app", "server", "local", "prod", "test", "dev", "new", "the"}
UNKNOWN = "kein Produkt in OpenCVE gefunden"


def inventory_path(path):
    return path or (cli.ARCANE_FILE if os.path.exists(cli.ARCANE_FILE) else "inventar.json")


def _read(path, default):
    return cli.load(path, default) if os.path.exists(path) else default


def _entries(data):
    return data if isinstance(data, list) else data.get("eintraege", [])


def write(path, data):
    """Der vorige Stand bleibt als .alt liegen: Die Dateien enthalten Handarbeit."""
    if os.path.exists(path):
        shutil.copy2(path, path + ".alt")
    write_private(path, data)


assigned = stacks.usable
# every: alle Images, loose: die nicht zugeordneten davon
View = namedtuple("View", "missing manual loose every stacks")


def change_rules(mapping, action):
    rules = _read(mapping, {})
    action(rules)
    write(mapping, rules)


def stack_words(name):
    """Aussagekraeftige Teile eines Stack-Namens: 'sentry-self-hosted' -> ['sentry']"""
    words = [w for w in re.split(r"[^a-z0-9]+", name.lower()) if w]
    return [w for w in words if len(w) > 2 and w not in _FILLER] or words


def main_image(stack):
    """Vermutlich das Image, um das es im Stack geht: kein Beiwerk, verwandter Name, moeglichst mit Version."""
    words = [match.norm(w) for w in stack_words(stack["name"])]

    def rank(repo):
        return (stacks.base(repo) in stacks.SIDE, not any(w in match.norm(repo) for w in words), not stack["images"][repo],
                not any(match.norm(stacks.base(repo)).startswith(w) for w in words), len(repo), repo)
    return min(stack["images"], key=rank)


def overview(inventory, mapping):
    """Was fehlt und was es gibt; gleiche Images nur einmal, gleichnamige Stacks mehrerer Server gemeinsam."""
    entries, rules = _entries(_read(inventory, [])), _read(mapping, {})
    missing, manual, repos, groups = {}, {}, {}, {}
    for e in entries:
        repo, tag = split_image(e.get("image", ""))
        rule, role = stacks.rule_of(e, rules)
        where = "%s (%s)" % (e.get("server", "-"), e["stack"]) if e.get("stack") else e.get("server", "-")
        by_hand = e.get("versionsquelle") == "von Hand"
        known = V.parse(str(e.get("version") or tag or ""), lenient=True) is not None
        item = repos.setdefault(repo, {"repo": repo, "orte": [], "stacks": set(), "regel": rules.get(repo), "einzeln": False})
        item["orte"].append(where)
        item["einzeln"] |= role is None
        if e.get("stack"):
            item["stacks"].add(e["stack"])
            s = groups.setdefault(e["stack"], {"name": e["stack"], "orte": [], "images": {}, "regel": rules.get(stacks.PREFIX + e["stack"]),
                                                 "dienste": {}, "aus": {}})
            s["orte"].append(e.get("server", "-"))
            s["dienste"].setdefault(repo, set()).update(e.get("dienste") or [])
            if role == "aus":
                s["aus"][repo] = rule.get("grund") or "ohne Angabe"
            s["images"][repo] = s["images"].get(repo, True) and known
        if role == "teil" or rule.get("ignorieren") or rule.get("pruefen"):
            continue
        if known and not by_hand:
            continue
        group = manual if known else missing
        item = group.setdefault((e.get("image"), e.get("imageId")), {
            "image": e.get("image", ""), "id": e.get("imageId") or "", "name": rule.get("name") or repo,
            "version": e.get("version") or "", "zuletzt": None, "orte": []})
        item["orte"].append(where)
        item["zuletzt"] = item["zuletzt"] or e.get("zuletzt")
    every = [repos[r] for r in sorted(repos)]
    loose = [r for r in every if r["einzeln"] and not assigned(r["regel"])]
    return View(list(missing.values()), list(manual.values()), loose, every, [groups[s] for s in sorted(groups)])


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
    write(inventory, data)


def ignored(stack):
    return bool((stack["regel"] or {}).get("ignorieren"))


def ignore(mapping, names, known, reason=None):
    """Blendet Stacks ("shop") oder Images nur in einem Stack ("shop/phpmyadmin") dauerhaft aus; ohne reason kommen sie zurueck, mit ihrer frueheren Zuordnung. known: aus overview()"""
    there = {s["name"] for s in known} | {"%s/%s" % (s["name"], repo) for s in known for repo in s["images"]}
    if not names or set(names) - there:
        raise SourceError("Bitte mindestens einen Eintrag aus der Liste auswählen")
    if reason is not None:
        reason = " ".join(reason.split())
        if not 3 <= len(reason) <= 200:
            raise SourceError("Bitte einen kurzen Grund angeben (3 bis 200 Zeichen), er steht später im Bericht")

    def update(rules):
        for name in names:
            rule = dict(rules.get(stacks.PREFIX + name) or {})
            if reason is not None:
                rule.update(ignorieren=True, grund=reason)
            else:
                rule.pop("ignorieren", None)
                rule.pop("grund", None)
            rules[stacks.PREFIX + name] = rule
            if not assigned(rule):
                del rules[stacks.PREFIX + name]
    change_rules(mapping, update)


def set_rule(mapping, repo, action, products=(), name="", known=(), stack=None, source=""):
    """action: zuordnen, eigen, ohne oder einzeln. known: in OpenCVE vorhandene Produktnamen.

    stack: Eintrag aus overview(), dann gilt die Regel fuer den ganzen Stack; source ist das Image mit seiner Version.
    """
    rules = _read(mapping, {})
    if stack:
        repo = stacks.PREFIX + stack["name"]
        if action == "einzeln":
            rules.pop(repo, None)
            return write(mapping, rules)
        if action == "zuordnen" and source not in stack["images"]:
            raise SourceError("Bitte das Image auswählen, das die Version des Stacks bestimmt")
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
        if stack:
            rule["version_von"] = source
    elif action in ("eigen", "ohne"):
        rule.update(ignorieren=True, grund=OWN if action == "eigen" else UNKNOWN)
    else:
        raise SourceError("Unbekannte Aktion")
    rules[repo] = rule
    write(mapping, rules)
