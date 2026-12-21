"""Times on the approval site are shown in the viewer's zone: `<time datetime=UTC data-lt=...>` with a UTC
fallback text, formatted in the browser by localtime.JS (under the page's script nonce). Server-made text with no
browser (the YOLO push body) uses `display_timezone`."""
import os
import re
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

import _fast  # noqa: F401,E402
from secret_broker import localtime  # noqa: E402

T = 1797545109          # 2026-12-17T22:05:09Z, a Thursday; 14:05:09 PST


class Tag(unittest.TestCase):
    def test_markup_carries_the_utc_instant_and_a_fallback_that_says_utc(self):
        self.assertEqual(localtime.tag(T, now=T),
                         "<time datetime='2026-12-17T22:05:09Z' data-lt=dt title='2026-12-17 22:05:09 UTC'>"
                         "2026-12-17 22:05 UTC</time>")
        for fmt, text in (("dts", "2026-12-17 22:05:09 UTC"), ("d", "2026-12-17 UTC"), ("t", "22:05 UTC"),
                          ("ts", "22:05:09 UTC")):
            self.assertIn(f"data-lt={fmt} ", localtime.tag(T, fmt))
            self.assertIn(f">{text}</time>", localtime.tag(T, fmt))

    def test_auto_drops_the_date_only_today(self):
        self.assertIn(">22:05 UTC<", localtime.tag(T, "auto", now=T + 60))
        self.assertIn(">12-17 22:05 UTC<", localtime.tag(T, "auto", now=T + 2 * 86400))

    def test_relative_text_stays_and_the_title_becomes_local(self):
        out = localtime.tag(T, "title", text="3m ago")
        self.assertIn("data-lt=title", out)
        self.assertIn(">3m ago</time>", out)

    def test_iso_and_legacy_utc_text_are_read(self):
        for t in ("2026-12-17T22:05:09Z", "2026-12-17 22:05:09 UTC", "2026-12-17T22:05:09.123Z"):
            self.assertIn("datetime='2026-12-17T22:05:09Z'", localtime.tag(t), t)
        self.assertIn("datetime='2026-12-17T22:05:00Z'", localtime.tag("2026-12-17 22:05 UTC"))

    def test_nothing_for_no_time_and_escaped_text_for_a_non_time(self):
        for t in (None, "", 0, -5, True, [], {}):
            self.assertEqual(localtime.tag(t), "", repr(t))
        self.assertEqual(localtime.tag("<b>soon</b>"), "&lt;b&gt;soon&lt;/b&gt;")
        with self.assertRaises(ValueError):
            localtime.tag(T, "nope")

    def test_the_formatter_uses_intl_and_handles_late_content(self):
        js = localtime.JS
        self.assertIn("Intl.DateTimeFormat(undefined", js)       # the browser's own locale and zone
        self.assertIn("timeZoneName:'short'", js)
        self.assertIn("MutationObserver", js)                     # poll results and dialogs too
        self.assertIn("window.asbLT", js)
        self.assertNotIn("</script", js)


class DeliveryLines(unittest.TestCase):
    def test_a_time_over_a_day_old_is_a_local_time_and_recent_ones_stay_relative(self):
        from secret_broker import broker as broker_mod
        self.assertEqual(broker_mod._ago_html(T - 300, T), "5 min ago")
        self.assertEqual(broker_mod._ago_html(T - 2 * 86400, T), "on " + localtime.tag(T - 2 * 86400))


class DisplayZone(unittest.TestCase):
    def test_default_is_los_angeles(self):
        self.assertEqual(str(localtime.parse_config(None)), "America/Los_Angeles")
        self.assertEqual(localtime.text(T, localtime.parse_config(None)), "2:05 PM PST")
        self.assertEqual(localtime.text(T + 180 * 86400, localtime.parse_config(None)), "3:05 PM PDT")

    def test_configured_zone(self):
        self.assertEqual(localtime.text(T, localtime.parse_config("Europe/Berlin")), "11:05 PM CET")
        self.assertEqual(localtime.text(T, localtime.parse_config("UTC"), seconds=True), "10:05:09 PM UTC")

    def test_bad_zone_is_a_config_error_naming_the_field(self):
        for bad in ("Mars/Olympus", "", 5, "../../etc/passwd"):
            with self.assertRaises(ValueError) as cm:
                localtime.parse_config(bad)
            self.assertIn("display_timezone", str(cm.exception))


import test_yolo as ty  # noqa: E402


class OnTheSite(ty.YoloBase):
    def page(self, path):
        import urllib.request
        r = urllib.request.urlopen(urllib.request.Request(self.abase + path,
                                                          headers={"X-authentik-username": "alice"}))
        return r.read().decode(), r.headers["Content-Security-Policy"]

    def test_the_formatter_runs_under_the_page_nonce(self):
        body, csp = self.page("/settings")
        nonce = re.search(r"script-src 'nonce-([^']+)'", csp).group(1)
        self.assertNotIn("unsafe-inline'; script", csp)
        scripts = re.findall(r"<script([^>]*)>", body)
        self.assertTrue(scripts)
        for attrs in scripts:              # every script is nonced: none inline without it
            self.assertIn(f"nonce='{nonce}'", attrs)
        self.assertIn("window.asbLT", body)
        self.assertLess(body.index("window.asbLT"), body.index("window.ASB_PAGE"))   # before the page's own

    def test_history_and_request_details_render_time_elements(self):
        self.turn_on(5)
        rid = self.http_req("GET")
        self.http_result(rid)
        body, _ = self.page("/")
        self.assertRegex(body, r"<span class=when><time datetime='\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ' data-lt=auto ")
        self.assertIn("if(window.asbLT)window.asbLT(d);", body)       # the poll compares formatted with formatted
        body, _ = self.page(f"/request/{rid}")
        self.assertRegex(body, r"<dt>Requested</dt><dd><time datetime='[^']+Z' data-lt=dts [^>]*>[^<]+ UTC</time>")
        self.assertRegex(body, r"<ol class=tl><li><time datetime='[^']+Z' data-lt=ts [^>]*>\d\d:\d\d:\d\d UTC</time><b>")

    def test_the_yolo_push_says_the_display_zone(self):
        sent = []
        self.broker._yolo_notify = lambda tag, title, text, exp: sent.append(text)
        self.broker.display_tz = localtime.parse_config("UTC")
        st = self.broker.yolo_enable(5, "alice", "dashboard")
        self.assertIn(f"until {localtime.text(st['until'], self.broker.display_tz)} (5 minutes)", sent[0])
        self.assertRegex(sent[0], r"until \d{1,2}:\d\d [AP]M UTC ")


if __name__ == "__main__":
    unittest.main()
