import os
import tempfile
import unittest
from unittest import mock

from cveabgleich import cli, match, report, stacks
from cveabgleich import versions as V
from cveabgleich.sources import SourceError, Store

COMPOSE = """
x-gemeinsam: &g
  image: falsch/falsch:1
services:
  # Kommentar
  bouncer:
    image: "edoburu/pgbouncer:v1.26.2-p0"
  db:
    image: postgres:${PG:-16}
  cache:
    image: redis:${CACHE_TAG}   # aus .env
  click:
    image: click-local
    build:
      args:
        BASE_IMAGE: "clickhouse/clickhouse-server:26.8.36.3@sha256:aa"
  web:
    image: "$APP_IMAGE"
volumes:
  daten:
    image: auch/falsch:1
"""
RULE = {"name": "Suite", "art": "komplett", "erkennung": ["acme/suite"], "eigene": ["acme/*"], "github": "acme/suite",
        "compose": "docker-compose.yml", "env": ".env"}


class FakeCve:
    """Betroffen unterhalb von 'fix'."""
    cvss, epss, level, points_score, title = (9.0, "AV:N/PR:N"), 0, 1, 90, "t"

    def __init__(self, cve, fix, exploited=False):
        self.id, self.fix, self.exploited = cve, V.parse(fix), exploited

    def status(self, k, exact=True):
        return match.YES if k < self.fix else match.NO

    def reason(self, *_):
        return ""


def row(repo, version, tag=None, hit=(), targets=None, status="aktuell", **kw):
    return {"name": repo, "server": "s", "stack": "x", "repo": repo, "version": version, "tag": version if tag is None else tag,
            "key": V.parse(version, True), "exact": True, "hit": list(hit), "unclear": [], "total": 1, "notes": [],
            "targets": targets or {}, "dienste": [], "arcane": {"status": status}, "ways": [], **kw}


def goal(version, fixed=("A",)):
    return {"version": V.parse(version), "fixed": set(fixed), "left": set(), "new": set()}


class Compose(unittest.TestCase):
    def test_parse(self):
        env = stacks.parse_env("# X=1\nCACHE_TAG='8-alpine'\nAPP_IMAGE=ghcr.io/acme/suite:2.0.0\n")
        self.assertEqual(stacks.parse_compose(COMPOSE, env), {
            "bouncer": ("edoburu/pgbouncer:v1.26.2-p0", False), "db": ("postgres:16", False),
            "cache": ("redis:8-alpine", False), "web": ("ghcr.io/acme/suite:2.0.0", False),
            "click": ("clickhouse/clickhouse-server:26.8.36.3@sha256:aa", True)})

    def test_moving_tags(self):
        self.assertTrue(stacks.moving("16-alpine", "16.4"))
        self.assertTrue(stacks.moving("alpine", "7.4.2"))
        self.assertFalse(stacks.moving("16.4", "16.4-1.pgdg120+1"))
        self.assertTrue(stacks.within("16", V.parse("16.16")))
        self.assertFalse(stacks.within("16", V.parse("17.1")))

    def test_catalog(self):
        cat = stacks.Catalog([RULE])
        self.assertEqual(cat.find({"redis", "acme/suite"})["name"], "Suite")
        self.assertEqual(cat.find({"getsentry/snuba"})["art"], "komplett")
        self.assertIsNone(cat.find({"getsentry/relay"}))


class Advice(unittest.TestCase):
    def ways(self, r, app="App", rule=None, state=None):
        return " | ".join(stacks.advice(r, rule, state, app, {}))

    def test_side_containers(self):
        text = self.ways(row("postgres", "16.4", "16", [FakeCve("A", "16.16")], {"zweig": goal("16.16")}, "update"))
        self.assertIn("neu ziehen", text)
        self.assertIn("Upgrade von App allein", text)
        self.assertNotIn("Vorsicht", text)
        self.assertIn("ändern: postgres:16.3 auf 16.16", self.ways(row("postgres", "16.3", None, (), {"zweig": goal("16.16")})))

    def test_open_or_unknown_tags(self):
        up = {"zweig": goal("7.4.11"), "gesamt": goal("8.12.2")}
        self.assertIn("Vorsicht", self.ways(row("redis", "7.4.2", "alpine", (), up, "update")))
        text = self.ways(row("postgres", "17.11", "", (), {"zweig": goal("17.12")}, "update", tag_unbekannt=True))
        self.assertIn("ohne Tag", text)
        self.assertNotIn("beweglich", text)

    def test_template(self):
        rule = dict(RULE, art="vorlage")
        state = {"version": "v3", "dienste": {"mc": ["memcached:1.6.47-alpine", False]}}
        r = row("memcached", "1.6.45", None, [FakeCve("A", "1.6.47")], {"zweig": goal("1.6.47")})
        self.assertIn("Vorlage von Suite v3: 1.6.47-alpine, behebt 1 von 1", self.ways(r, rule=rule, state=state))


    def test_other_numbering(self):
        r = row("x/app", "7.6.4", None, [FakeCve("A", "3.8")], {"zweig": goal("3.8")}, key=V.parse("3.6.5"),
                own=V.parse("7.6.4"), umgerechnet=True)
        self.assertEqual(stacks.effect(r, "7.6.4"), (set(), "unverändert 7.6.4"))
        self.assertEqual(stacks.effect(r, "7.6.3")[1], "7.6.3, älter als eure")
        self.assertIn("nicht berechnet", stacks.effect(r, "7.7.0")[1])


class Bundle(unittest.TestCase):
    def rows(self):
        return [row("acme/suite", "1.0.0"),
                row("edoburu/pgbouncer", "v1.26.1-p0", None, [FakeCve("A", "1.26.2")]),
                row("click-local", "26.8.1", "", [FakeCve("B", "99", True)], dienste=["click"])]

    def state(self, **kw):
        services = {"bouncer": ["edoburu/pgbouncer:v1.26.2-p0", False], "click": ["clickhouse/clickhouse-server:26.8.1", True]}
        return {"version": "2.0.0", "datum": "2026-12-23", "dienste": services, "kommend": None, **kw}

    def test_release_contains_fix(self):
        got = stacks.bundle(RULE, self.state(), self.rows(), {})
        self.assertEqual((got["version"], got["fixed"]), ("1.0", {"A"}))
        self.assertEqual(report.LEVELS[report.grade(got)], "Diese Woche")
        self.assertIn("2.0.0 (2026-12-23) behebt 1 von 2", got["ways"][0])
        self.assertIn("B", got["warning"])
        self.assertIn("behebt 1 von 1", report.as_text([got], [], "x"))
        self.assertIn("behebt 1 von 1", report.as_html([got], [], "x"))
        self.assertEqual(report.as_dict([got], [], "x")["eintraege"][0]["behebt"], ["A"])

    def test_waiting(self):
        old = {"bouncer": ["edoburu/pgbouncer:v1.26.1-p0", False]}
        got = stacks.bundle(RULE, self.state(dienste=old, kommend=self.state()["dienste"]), self.rows(), {})
        self.assertEqual(report.LEVELS[report.grade(got)], "Wartet auf Hersteller")
        self.assertEqual(got["coming"], {"A"})
        self.assertIn("ist unbekannt", stacks.bundle(RULE, None, self.rows(), {})["ways"][0])


class Upstream(unittest.TestCase):
    def test_fetch_cache_and_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(tmp)
            files = lambda url: COMPOSE if url.endswith("yml") else "APP_IMAGE=acme/suite:2.0.0"
            with mock.patch.object(stacks, "fetch_json", return_value={"tag_name": "x/v2.0.0", "published_at": "2026-12-23T"}) as api, \
                    mock.patch.object(stacks, "fetch_text", side_effect=files):
                first = stacks.upstream(store, RULE)
                self.assertEqual((first["version"], first["datum"]), ("v2.0.0", "2026-12-23"))
                stacks.upstream(store, RULE)
                self.assertEqual(api.call_count, 1)
            other = dict(RULE, name="Neu")
            with mock.patch.object(stacks, "fetch_json", side_effect=SourceError("limit")):
                self.assertIsNone(stacks.upstream(store, other))
                self.assertIn("limit", store.problems[0])
            self.assertIsNone(stacks.upstream(store, other, offline=True))
            store.db.close()

    def test_same_app_in_different_stacks_stays_separate(self):
        inv = [{"image": "postgres:16", "version": "16.4", "server": s, "stack": st} for s, st in
               (("a", "x"), ("b", "x"), ("a", "y"))]
        self.assertEqual([g["servers"] for g in cli.grouped(inv, {})], [["a", "b"], ["a"]])
        self.assertEqual(len(cli.grouped(inv, {}, {("a", "x"), ("b", "x")})), 3)


if __name__ == "__main__":
    unittest.main()


class WholeStack(unittest.TestCase):
    RULE = {"name": "Suite", "produkte": ["acme/suite"], "version_von": "acme/web"}

    def entry(self, image, version, server="a", stack="s"):
        return {"server": server, "stack": stack, "image": image, "version": version, "versionsquelle": "Tag"}

    def test_roles(self):
        rules = {"stack:s": self.RULE, "acme/web": {"produkte": ["acme/suite"], "zaehlt_als": {"*": "1"}, "quelle": "docker.io/x"},
                 "postgres": {"produkte": ["postgresql/postgresql"]}}
        inventory = [self.entry("acme/web:2.0.0", "2.0.0"), self.entry("postgres:16.1", "16.1"),
                     self.entry("postgres:16.1", "16.1", stack="anderer"), self.entry("postgres:16.1", "16.1", server="b")]
        web, db, other, lost = stacks.assign(inventory, rules)
        self.assertEqual([e["rolle"] for e in (web, db, other, lost)], ["ganz", "teil", None, "ganz"])
        self.assertEqual((web["regel"]["zaehlt_als"], web["regel"]["quelle"]), ({"*": "1"}, "docker.io/x"))
        self.assertEqual(other["regel"], rules["postgres"])
        self.assertIn("acme/web nicht", lost["regel"]["pruefen"])  # darf nicht still verschwinden
        rows = cli.grouped(inventory, rules)
        self.assertEqual(sorted(r["name"] for r in rows), ["Suite", "Suite", "postgres"])
        self.assertIn("nicht einzeln abgeglichen: postgres", cli.hidden(inventory, rules)[0])
        # anderes Produkt: die Umrechnung des Images passt nicht mehr
        other = dict(self.RULE, produkte=["acme/other"])
        self.assertNotIn("zaehlt_als", stacks.assign(inventory, dict(rules, **{"stack:s": other}))[0]["regel"])

    def test_hidden_or_unfinished_rule(self):
        inventory = [self.entry("acme/web:2.0.0", "2.0.0"), self.entry("postgres:16.1", "16.1")]
        self.assertEqual(cli.grouped(inventory, {"stack:s": {"ignorieren": True, "grund": "eigene Images"}}), [])
        self.assertEqual([e["rolle"] for e in stacks.assign(inventory, {"stack:s": {"name": "x"}})], [None, None])
