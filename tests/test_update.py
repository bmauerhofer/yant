"""Update notice (update.py): version compare, release parsing, notes as plain text, errors stay quiet."""
import io
import json
import unittest
import urllib.error

from switchtopo import update


class Resp(io.BytesIO):
    def __enter__(self):
        return self

    def __exit__(self, *a):
        self.close()


def opener_for(payload=None, exc=None, repo_exc=None):
    def op(req, timeout=None):
        assert req.full_url in (update.API, update.REPO_API)          # the source is fixed
        if req.full_url == update.REPO_API:
            if repo_exc:
                raise repo_exc
            return Resp(b'{"full_name": "bmauerhofer/yant"}')
        if exc:
            raise exc
        return Resp(json.dumps(payload).encode())
    return op


def e(code):
    return urllib.error.HTTPError(update.API, code, "x", {}, None)


class Versions(unittest.TestCase):
    def test_compare(self):
        self.assertTrue(update.is_newer("1.0.5", "1.0.4"))
        self.assertTrue(update.is_newer("v1.1", "1.0.9"))
        self.assertTrue(update.is_newer("1.0.10", "1.0.9"))
        self.assertFalse(update.is_newer("1.0.4", "1.0.4"))
        self.assertFalse(update.is_newer("1.0.3", "1.0.4"))        # never offer an older version
        self.assertFalse(update.is_newer("v2.0-beta", "1.0.4"))     # not a plain version number
        self.assertFalse(update.is_newer("", "1.0.4"))


class Release(unittest.TestCase):
    REL = {"tag_name": "v9.9.9", "html_url": "https://github.com/bmauerhofer/yant/releases/tag/v9.9.9",
           "published_at": "2026-12-14T10:00:00Z",
           "body": "## Changes\r\n- **Paramiko 5** warning\n- [Docs](https://x.y) updated\n\n<script>alert(1)</script>"}

    def test_newer_release(self):
        s = update.check(True, opener_for(self.REL))
        self.assertTrue(s["newer"])
        self.assertEqual(s["state"], "newer")
        self.assertEqual((s["latest"], s["date"], s["error"]), ("9.9.9", "2026-12-14", None))
        self.assertTrue(s["url"].startswith("https://github.com/bmauerhofer/yant/"))
        self.assertIn("• Paramiko 5 warning", s["notes"])
        self.assertIn("• Docs updated", s["notes"])
        self.assertNotIn("**", s["notes"])

    def test_foreign_link_is_replaced(self):
        s = update.check(True, opener_for(dict(self.REL, html_url="https://evil.example/yant.zip")))
        self.assertEqual(s["url"], update.PAGE + "releases/latest")

    def test_same_version_no_notice(self):
        s = update.check(True, opener_for(dict(self.REL, tag_name="v" + update.__version__)))
        self.assertFalse(s["newer"])
        self.assertEqual(s["state"], "current")

    def test_no_release_is_not_an_error(self):
        s = update.check(True, opener_for(exc=e(404)))
        self.assertEqual((s["state"], s["error"], s["newer"]), ("no_release", None, False))

    def test_repository_not_visible(self):
        s = update.check(True, opener_for(exc=e(404), repo_exc=e(404)))
        self.assertEqual((s["state"], s["newer"]), ("no_repo", False))

    def test_no_connection(self):
        s = update.check(True, opener_for(exc=urllib.error.URLError("proxy refused")))
        self.assertEqual((s["state"], s["newer"]), ("failed", False))
        self.assertIn("proxy refused", s["error"])
        s = update.check(True, opener_for(exc=e(403)))                       # rate limit
        self.assertEqual(s["state"], "failed")

    def test_a_new_check_clears_the_old_result(self):
        update.check(True, opener_for(self.REL))
        s = update.check(True, opener_for(exc=e(404)))
        self.assertEqual((s["newer"], s["latest"]), (False, None))

    def test_disabled_asks_nothing(self):
        def boom(*a, **k):
            raise AssertionError("must not connect")
        s = update.check(False, boom)
        self.assertEqual((s["enabled"], s["state"]), (False, "off"))

    def tearDown(self):
        update._state.update(enabled=True, checked=None, latest=None, newer=False, url=None, date=None, notes="",
                             error=None, state="checking")


if __name__ == "__main__":
    unittest.main()
