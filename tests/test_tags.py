import http.client
import json
import tempfile
import unittest
from unittest import mock

from cveabgleich import tags
from cveabgleich import versions as V
from cveabgleich.sources import SourceError, Store

from .test_stacks import FakeCve, row


class FakeRegistry:
    """Bewegliche Tags haben die Pruefsumme der Version, auf die sie zeigen."""

    def __init__(self, listed, points):
        self.listed, self.points, self.calls = listed, points, 0

    def tags(self, host, repo):
        self.calls += 1
        if repo not in self.listed:
            raise SourceError("fehlt")
        return self.listed[repo]

    def digest(self, host, repo, tag):
        return "sha256:" + self.points.get(tag, tag)


class Tags(unittest.TestCase):
    def advise(self, r, listed, points=None, repo=None):
        with tempfile.TemporaryDirectory() as tmp:
            store = Store(tmp)
            r = dict(r, image=r.get("image") or r["repo"] + (":" + r["tag"] if r["tag"] else ""))
            tags.advise(store, [r], lambda *_: None, registry=FakeRegistry({repo or "library/" + r["repo"]: listed}, points or {}))
            store.db.close()
        return r

    def test_locate(self):
        self.assertEqual(tags.locate("postgres:16"), ("docker.io", "library/postgres"))
        self.assertEqual(tags.locate("ghcr.io/a/b:1@sha256:x"), ("ghcr.io", "a/b"))
        self.assertIsNone(tags.locate("reg.example.com/a/b:1"))
        self.assertIsNone(tags.locate("localhost:5000/b"))
        self.assertEqual(tags.locate("reg.example.com/hub/postgres:16", {"quelle": "docker.io/library/postgres"}),
                         ("docker.io", "library/postgres"))

    def test_two_part_versions(self):
        listed = ["16", "16.3", "16.16", "16-alpine", "16.16-alpine", "17", "17.12", "latest", "16.17-rc1"]
        r = self.advise(row("postgres", "16.3-1.pgdg120+1", "16.3", [FakeCve("A", "16.16")]), listed, {"16": "16.16"})
        self.assertIn("postgres:16, derzeit 16.16, behebt 1 von 1", tags.sentence(r))
        self.assertIsNone(r["tagrat"]["fern"])

    def test_variant_is_kept_and_branch_changes_are_marked(self):
        listed = ["v3.6", "v3.6.7", "v3.7", "v3.7.2", "v3.7.9-alpine", "v3.8", "v3.8.1"]
        points = {"v3.6": "v3.6.7", "v3.7": "v3.7.2", "v3.8": "v3.8.1"}
        got = tags.sentence(self.advise(row("traefik", "v3.6.7", None, [FakeCve("A", "3.7.1")]), listed, points))
        self.assertIn("traefik:v3.7 (Wechsel von 3.6", got)
        self.assertIn("derzeit v3.7.2,", got)

    def test_partial_running_version(self):
        r = self.advise(row("meili", "v1.10", "v1.10"), ["v1", "v1.10", "v1.10.3", "v1.60", "v1.60.1"], {"v1.10": "v1.10.3"})
        self.assertIn("meili:v1.10 (bleibt), derzeit v1.10.3", tags.sentence(r))

    def test_new_major_uses_newest_branch(self):
        listed = ["7.4-alpine", "7.4.12-alpine", "8.10-alpine", "8.10.5-alpine", "8.12-alpine", "8.12.2-alpine", "alpine"]
        points = {"7.4-alpine": "7.4.12-alpine", "8.12-alpine": "8.12.2-alpine"}
        r = self.advise(row("redis", "7.4.2", "alpine", [FakeCve("A", "7.4.6"), FakeCve("B", "8.2")]), listed, points)
        got = tags.sentence(r)
        self.assertIn("redis:7.4-alpine, derzeit 7.4.12-alpine, behebt 1 von 2", got)
        self.assertIn("Hauptversion: redis:8.12-alpine, derzeit 8.12.2-alpine, behebt 2 von 2", got)

    def test_without_or_with_stale_branch_tag(self):
        r = self.advise(row("app", "2.50.7-alpine", None), ["2.50.7-alpine", "2.50.20-alpine"])
        self.assertIn("app:2.50.20-alpine (die Registry bietet keinen Tag für 2.50.x", tags.sentence(r))
        self.assertEqual(tags.labels(r["tagrat"]["nah"])["com.getarcaneapp.arcane.updater.constraint"], "2.50.x")
        self.assertIn("2.50.20", tags.as_text([r]))
        r = self.advise(row("app", "1.2.3", None), ["1.2", "1.2.3", "1.2.9"], {"1.2": "1.2.3"})
        self.assertIsNone(r["tagrat"]["nah"]["tag"])
        self.assertIn("veraltet", tags.sentence(r))

    def test_lts_channel_and_unusable_schemes(self):
        r = self.advise(row("portainer", "2.45.5", "latest"), ["lts", "latest", "2.45.5", "2.45.6"], {"lts": "2.45.6"})
        self.assertIn("portainer:lts", tags.sentence(r))
        self.assertIsNone(tags.sentence(self.advise(row("hc", "v5.1", None), ["v5.1", "v5.0"])))
        self.assertIsNone(tags.sentence(self.advise(row("x", "1.0.0", None), [], repo="library/anders")))

    def test_private_registry_is_never_asked(self):
        r = self.advise(row("app", "1.0.0", None, image="reg.example.com/app:1.0.0"), ["1.0"])
        self.assertIsNone(r["tagrat"])
        self.assertIn("nicht öffentlich", tags.as_text([r]))

    def test_cache(self):
        with tempfile.TemporaryDirectory() as tmp:
            store, reg = Store(tmp), FakeRegistry({"library/app": ["1.0", "1.0.0"]}, {"1.0": "1.0.0"})
            for _ in range(2):
                tags.advise(store, [row("app", "1.0.0", None, image="app:1.0.0")], lambda *_: None, registry=reg)
            self.assertEqual(reg.calls, 1)
            store.db.close()

    def test_dropped_connection(self):
        listed = {"library/app": ["1.0", "1.0.0"]}
        for drops, problems in ((2, 0), (9, 1)):
            with tempfile.TemporaryDirectory() as tmp, mock.patch("time.sleep"):
                store, reg = Store(tmp), FakeRegistry(listed, {"1.0": "1.0.0"})
                good, errors = reg.tags, [http.client.IncompleteRead(b"")] * drops
                reg.tags = lambda *a: good(*a) if not errors else self.fail_with(errors.pop())
                tags.advise(store, [row("app", "1.0.0", None, image="app:1.0.0")], lambda *_: None, registry=reg)
                self.assertEqual(len(store.problems), problems)
                store.db.close()

    def fail_with(self, exc):
        raise exc

    def test_paging_stays_on_the_registry(self):
        reg = tags.Registry()
        with self.assertRaisesRegex(SourceError, "fremden Server"):
            reg._open("ghcr.io", "https://evil.example.com/v2/a/tags/list")


if __name__ == "__main__":
    unittest.main()
