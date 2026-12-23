import unittest
from datetime import datetime, timezone

from recon_server.scope import Scope, ScopeError, engagement_dir, parse_target

TEXT = """
program: test
authorized: yes   # comment
allow: *.example.com
allow: api.other.test
allow: 10.0.0.0/30
deny: admin.example.com
deny: *.internal.example.com
rate_limit: 300 req/min
"""


class ScopeTests(unittest.TestCase):
    def setUp(self):
        self.scope = Scope.parse(TEXT)

    def allowed(self, host):
        return self.scope.check_host(host)[0]

    def test_matching(self):
        for host in ("a.example.com", "x.y.example.com", "api.other.test", "10.0.0.1"):
            self.assertTrue(self.allowed(host), host)
        for host in ("example.com", "evilexample.com", "a.example.com.evil.test",
                     "admin.example.com", "internal.example.com",
                     "db.internal.example.com", "10.0.0.9", "other.test"):
            self.assertFalse(self.allowed(host), host)

    def test_rate_and_authorization(self):
        self.assertEqual(self.scope.rate, 5)
        self.assertTrue(self.scope.authorized)
        self.assertFalse(Scope.parse("authorized: no").authorized)
        self.assertFalse(Scope.parse("").authorized)

    def test_fails_closed(self):
        for text in ("denny: a.example.com", "deny: example.com/login",
                     "rate_limit: fast", "rate_limit: 10 req/min",
                     "hours: nights", "authorized: no\nauthorized: yes"):
            with self.assertRaises(ScopeError, msg=text):
                Scope.parse(text)

    def test_targets(self):
        self.assertEqual(parse_target("HTTPS://A.Example.com.:8443/x"),
                         ("a.example.com", 8443, "https"))
        for bad in ("-oX", "a.com,b.com", "a b", "ftp://a.example.com",
                    "https://a.example.com@evil.test", "https://evil.test\\@a.example.com",
                    "127.1", "0x7f000001", "a.example.com/path", "ａ.example.com", ""):
            with self.assertRaises(ScopeError, msg=bad):
                parse_target(bad)

    def test_engagement_name(self):
        for bad in ("..", "../x", "a/b", ""):
            with self.assertRaises(ScopeError, msg=bad):
                engagement_dir("engagements", bad)

    def test_window_wraps_midnight(self):
        scope = Scope.parse("hours: 23:00-01:00 UTC")
        at = lambda h: datetime(2026, 1, 1, h, 30, tzinfo=timezone.utc)
        self.assertEqual(scope.seconds_left(at(0)), 1800)
        self.assertEqual(scope.seconds_left(at(23)), 5400)
        self.assertEqual(scope.seconds_left(at(12)), 0)

    def test_enumeration(self):
        self.assertTrue(self.scope.check_enumeration("example.com")[0])
        self.assertFalse(self.scope.check_enumeration("other.test")[0])
        self.assertFalse(self.scope.check_enumeration("internal.example.com")[0])


if __name__ == "__main__":
    unittest.main()
