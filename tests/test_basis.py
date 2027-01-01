import unittest
from unittest import mock

from cveabgleich import basis, bewertung, cli, report, stacks, tags
from cveabgleich import versions as V
from tests.test_abgleich import aff, cand, cna, kb

OWN = {"ignorieren": True, "grund": "eigene Images"}


class Find(unittest.TestCase):
    def find(self, *env, **labels):
        return {b["name"]: b["version"] for b in basis.find({"env": list(env), "labels": {k.replace("__", "."): v for k, v in labels.items()}})}

    def test_environment(self):
        self.assertEqual(self.find("PATH=/x", "PHP_VERSION=8.4.29", "NODE_VERSION=22.1.0", "APP_VERSION=1.2.3", "kaputt"),
                         {"php": "8.4.29", "node": "22.1.0"})
        self.assertEqual(self.find("PHP_VERSION=", "NGINX_VERSION=neu"), {})
        self.assertEqual(basis.find(None), [])
        self.assertEqual(basis.find({"env": None, "labels": None}), [])

    def test_labels(self):
        name = "org__opencontainers__image__base__name"
        self.assertEqual(self.find("PHP_VERSION=8.4", cvecontrol__basis="php:8.4.29, nginx:1.30.9"), {"php": "8.4.29", "nginx": "1.30.9"})
        self.assertEqual(self.find(**{name: "docker.io/library/php:8.4.29-fpm-alpine"}), {"php": "8.4.29"})
        # ungenaueres Label verdraengt die genaue Variable nicht, fremde Images gleichen Namens zaehlen nicht
        self.assertEqual(self.find("PHP_VERSION=8.4.29", **{name: "php:8.4-fpm"}), {"php": "8.4.29"})
        self.assertEqual(self.find(**{name: "firma/php:1.0.0"}), {})
        self.assertEqual(self.find(**{name: "docker.io/library/ubuntu:noble"}), {})


class Evaluate(unittest.TestCase):
    CVES = [cand(kb("CVE-2026-1"), cna(aff("8.3.0", lessThan="8.3.5"), aff("8.4.0", lessThan="8.4.2"))),
            cand(kb("CVE-2026-2"), cna(aff("8.0", lessThan="8.4.1")))]

    def run_report(self, version="8.3.1", rule=OWN, repo="firma/web", ratings=(), stack="s", more=(), images=None):
        store = mock.Mock(problems=[])
        inv = [{"image": repo + ":main", "server": "a", "stack": stack, "version": None, "basis": [{"name": "php", "version": version}]}]
        inv += more
        with mock.patch.object(cli, "candidates", return_value=self.CVES) as asked, mock.patch.object(cli.tags, "advise"), \
                mock.patch.object(cli.tags, "published", return_value={"php": [V.parse(v) for v in images]} if images else {}), \
                mock.patch.object(stacks, "upstream", return_value={"services": {}, "version": None, "datum": None}):
            rows = cli.evaluate(store, inv, {repo: rule} if rule else {}, True, lambda *_: None, ratings=ratings)
        return rows, asked, inv

    def test_rebuild(self):
        rows, asked, inv = self.run_report()
        self.assertEqual(len(rows), 1)
        self.assertEqual(asked.call_args[0][1]["produkte"], ["php/php", "php_group/php"])
        self.assertEqual(report.title(rows[0]), ("PHP 8.3.1 (Basis von firma/web)", "Stack s auf a"))
        self.assertEqual(rows[0]["ways"], ["Image neu bauen mit PHP 8.3.5 oder neuer (behebt 1 von 2)",
                                           "Mit größerem Versionssprung: PHP 8.4.2 (behebt 2 von 2)",
                                           "Ob es dazu ein Image gibt, ließ sich nicht prüfen"])
        got = cli.hidden(inv, {"firma/web": OWN}, basis.covered(rows))
        self.assertEqual(got, ["Ausgeblendet (eigene Images, nur die Basis ist abgeglichen): firma/web"])
        self.assertEqual(cli.hidden(inv, {"firma/web": OWN}), ["Ausgeblendet (eigene Images): firma/web"])

    def test_only_published_images(self):
        ways = lambda version, *images: self.run_report(version, images=images)[0][0]["ways"]
        self.assertEqual(ways("8.3.1", "8.3.1", "8.3.5", "8.3.7", "8.4.1", "8.4.3", "8.5.0"), [
            "Image neu bauen mit PHP 8.3.7 oder neuer (behebt 1 von 2)", "Mit größerem Versionssprung: PHP 8.4.3 (behebt 2 von 2)"])
        # der Fix ist angekuendigt, das Image fehlt noch
        self.assertEqual(ways("8.3.1", "8.3.1", "8.3.4"), [
            "Neu bauen hilft noch nicht: 1 behebt erst PHP 8.3.5, dazu gibt es noch kein offizielles Image"])
        self.assertEqual(ways("8.2.1", "8.2.9", "8.4.3"), ["Image neu bauen und dabei auf PHP 8.4.3 wechseln (behebt 1 von 1), "
                                                           "im bisherigen Zweig hilft keine neuere Version"])
        self.assertEqual(ways("8.4.9", "8.4.10"), [])

    def test_published(self):
        registry = mock.Mock(tags=lambda host, repo: {"library/php": ["8.4.2-fpm", "8.4.10", "8.5.0RC1", "8.5.0-rc.1-alpine", "8.4", "latest"]}[repo])
        store = mock.Mock(problems=[], meta=mock.Mock(return_value=None))
        self.assertEqual(tags.published(store, {"php"}, lambda *_: None, registry=registry), {"php": [V.parse("8.4.2"), V.parse("8.4.10")]})

    def test_vague_version_is_named(self):
        row = self.run_report("8.3")[0][0]
        self.assertIn('cvecontrol.basis="php:<genaue Version>"', row["error"])
        self.assertEqual(row["hit"], [])

    def test_only_own_images(self):
        for rule in ({"ignorieren": True, "grund": "kein Produkt in OpenCVE gefunden"}, {"pruefen": "x"}, None):
            self.assertFalse([r for r in self.run_report(rule=rule)[0] if r.get("basis_von")])
        # in komplett gepflegten Stacks baut der Hersteller
        more = [{"image": "getsentry/snuba:26.1.0", "server": "a", "stack": "s", "version": "26.1.0"}]
        rows = self.run_report(more=more)[0]
        self.assertTrue(rows[0]["parts"])
        self.assertNotIn("PHP", [p["name"] for p in rows[0]["parts"]])

    def test_ignored_stack(self):
        store, rules = mock.Mock(problems=[]), {"firma/web": OWN, "stack:s": {"ignorieren": True, "grund": "nur intern"}}
        inv = self.run_report(more=[{"image": "getsentry/snuba:26.1.0", "server": "a", "stack": "s", "version": "26.1.0"}])[2]
        with mock.patch.object(stacks, "upstream") as asked:
            self.assertEqual(cli.evaluate(store, inv, rules, True, lambda *_: None), [])
            self.assertEqual(cli.tag_rows(store, inv, rules, True, lambda *_: None, stacks.Catalog()), [])
        asked.assert_not_called()
        self.assertEqual(cli.hidden(inv, rules), ["Stack s wird ignoriert (nur intern), nicht abgeglichen: firma/web, getsentry/snuba"])

    def test_image_ignored_in_one_stack(self):
        store = mock.Mock(problems=[])
        rule = {"name": "PHP", "produkte": ["php/php"]}
        rules = {"php": rule, "x/app": rule, "stack:s/php": {"ignorieren": True, "grund": "hinter Anmeldung"}}
        inv = [{"image": i + ":8.3.1", "server": "a", "stack": s, "version": "8.3.1"} for i, s in (("php", "s"), ("php", "t"), ("x/app", "s"))]
        with mock.patch.object(cli, "candidates", return_value=self.CVES), mock.patch.object(cli.tags, "advise"):
            rows = cli.evaluate(store, inv, rules, True, lambda *_: None)
            self.assertEqual(sorted((r["repo"], r["stack"]) for r in cli.tag_rows(store, inv, rules, True, lambda *_: None, stacks.Catalog())),
                             [("php", "t"), ("x/app", "s")])
        self.assertEqual(sorted((r["repo"], r["stack"]) for r in rows), [("php", "t"), ("x/app", "s")])
        self.assertEqual(cli.hidden(inv, rules), ["Im Stack s ignoriert (hinter Anmeldung): php"])
        # ist der ganze Stack geregelt, zaehlt nur das
        whole = dict(rules, **{"stack:s": {"ignorieren": True, "grund": "alles"}})
        self.assertEqual(len(cli.hidden(inv, whole)), 1)

    def test_official_image_stays_apart(self):
        more = [{"image": "php:8.3.1", "server": "a", "stack": "s", "version": "8.3.1"},
                {"image": "firma/cron:main", "server": "b", "stack": "s", "basis": [{"name": "php", "version": "8.3.1"}]}]
        store = mock.Mock(problems=[])
        inv = self.run_report(more=more)[2]
        rules = {"firma/web": OWN, "firma/cron": OWN, "php": {"name": "PHP", "produkte": ["php/php", "php_group/php"]}}
        with mock.patch.object(cli, "candidates", return_value=self.CVES), mock.patch.object(cli.tags, "advise"), \
                mock.patch.object(cli.tags, "published", return_value={}):
            rows = cli.evaluate(store, inv, rules, True, lambda *_: None)
        self.assertEqual(sorted((r.get("basis_von") or [], r["server"]) for r in rows), [([], "a"), (["firma/web", "firma/cron"], "a, b")])

    def test_rating(self):
        rating = {"stack": "s", "image": "firma/web", "version": "8.3.1", "stack_version": None, "cve": "CVE-2026-1", "begruendung": "x" * 40}
        rows, _, _ = self.run_report(ratings=[rating])
        self.assertEqual(([c.id for c in rows[0]["hit"]], len(rows[0]["ignored"])), (["CVE-2026-2"], 1))
        data = report.as_dict(rows, [], "x")
        part = bewertung.listing(data, [], mock.Mock(stacks=[]))["stacks"][0]["komponenten"][0]
        self.assertEqual((part["name"], part["ist_die_anwendung_selbst"], part["basis_eines_eigenen_images"]), ("PHP", False, True))
        self.assertIn("Basis von firma/web", report.as_html(rows, [], "x"))
        self.assertIn("Image neu bauen", report.as_text(rows, [], "x"))
