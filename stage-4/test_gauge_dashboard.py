"""Public HTML and optional Playwright checks against a private loopback service.

To include the real browser workflow run this module with Playwright and its
headless Chromium shell available. No browser dependency is needed by the app.
"""

from importlib.util import find_spec
import os
import unittest
from urllib.parse import urlsplit

from test_contract import ApiCase, RESET, advisory
from test_gauge_ecosystems import item


SUMMARY = ("day", "open_exposures", "overdue", "exploited_open", "risk")
ECOSYSTEMS = ("", "crane", "heron", "plain", "wren")
CLIENTS = [f"client-{i:02}-" + "x" * 54 for i in range(26)]

# Read the actual visible text. Scope field selectors to their respective row
# since a legal advisory ID could itself end in "-state" or "-version".
VIEW = """() => {
  function content(root, key) {
    const node = root.querySelector('[data-testid="' + key + '"]');
    return node && node.checkVisibility() ? node.innerText.trim() : null;
  }
  const ids = ['day', 'open-exposures', 'overdue', 'exploited-open', 'risk'];
  const container = document.querySelector('[data-testid="exposures"]');
  return [ids.map(k => content(document, 'summary-' + k)),
          container ? Array.from(container.children, row => {
            const id = row.dataset.testid;
            return [id, ...['package', 'version', 'due', 'state'].map(k => content(row, id + '-' + k))];
          }) : null];
}"""


class DashboardTests(ApiCase):
    def test_public_html(self):
        for caller in (None, "invalid", "east"):
            code, mime, data = self.server.exchange("/dashboard", caller)
            self.assertEqual(code, 200)
            self.assertEqual(mime.partition(";")[0].lower(), "text/html")
            self.assertIn("<html", data.decode("utf-8").lower())

    def populate(self):
        ids = ["A.:_" + "x" * 60, "B-2", "Z"]
        self.call("/_test/reset", None, dict(RESET, deployments=[
            dict(RESET["deployments"][0], deployment_id=dep) for dep in ids]), status=204)
        package = "long-" + "p" * 59
        versions = [item("heron", "1.2rc3", package), item("plain", "1.2.3"),
                    item("crane", "1:2.001~a-01"), item("wren", "1.2.3+" + "x" * 58, package)]
        for record in versions:
            self.call("/releases", "feed", dict(record, day=0), status=201)
        # Fill all 30 installation positions. The unexposed clients have
        # maximal names and each points to the same exposed package.
        clients = [item("heron", "1", name) for name in reversed(CLIENTS)]
        deps = [{"package": package, "range": {"introduced": None, "fixed": None}}]
        for client in clients:
            self.call("/releases", "feed", dict(client, day=0, requires=deps), status=201)
        for dep in ids:
            self.report(dep, {"day": 0, "packages": versions + clients})
        for n, record in enumerate(versions + [versions[0]] * 17):
            aid = f"a{n:02}" if n else "a00:" + "9" * 60
            self.publish(dict(advisory(aid, record["package"], [91, 90, 69][n % 3], (None, None)),
                              ecosystem=record["ecosystem"]))
        self.call("/advisories/a00:" + "9" * 60 + "/exploited", "feed", {"day": 9})
        self.assertEqual(self.call("/summary")["open_exposures"], 63)
        return package

    def expected_view(self, ecosystem, dates=""):
        summary = self.call("/summary" + ("?" + dates if dates else ""))
        path = "/exposures?limit=50" + ("&ecosystem=" + ecosystem if ecosystem else "")
        if dates:
            path += "&" + dates
        expected = []
        for row in self.call(path)["exposures"]:
            state = "exploited" if row["exploited"] else "overdue" if row["overdue"] else "open"
            expected.append(["exposure-" + row["deployment_id"] + "/" + row["advisory_id"],
                             row["ecosystem"] + " " + row["package"], row["version"],
                             str(row["fix_by"]), state])
        return [[str(summary[name]) for name in SUMMARY], expected]

    def verify_view(self, page, ecosystem, dates=""):
        from playwright.sync_api import TimeoutError as PlaywrightTimeout
        expected = self.expected_view(ecosystem, dates)
        try:
            page.wait_for_function("expected => JSON.stringify((" + VIEW + ")()) === JSON.stringify(expected)",
                                   arg=expected, timeout=5000)
        except PlaywrightTimeout:
            self.assertEqual(page.evaluate(VIEW), expected)
        self.assertFalse(page.get_by_test_id("dashboard-error").is_visible())
        self.assertEqual(page.get_by_test_id("exposures-ecosystem").input_value(), ecosystem)
        self.assertEqual(page.get_by_test_id("dashboard-token").input_value(), RESET["ops_token"])
        self.assertLessEqual(page.evaluate("document.documentElement.scrollWidth"),
                             page.evaluate("innerWidth"))

    def verify_private(self, page, error):
        notice = page.get_by_test_id("dashboard-error")
        if error:
            notice.wait_for(state="visible")
            self.assertTrue(notice.inner_text().strip())
        else:
            self.assertFalse(notice.is_visible())
        self.assertEqual(page.locator('[data-testid^="summary-"]:visible,'
                                      '[data-testid^="exposure-"]:visible').count(), 0)

    @unittest.skipUnless(find_spec("playwright") and os.environ.get("PLAYWRIGHT_BROWSERS_PATH"),
                         "requires Playwright and PLAYWRIGHT_BROWSERS_PATH with a headless Chromium shell")
    def test_browser_open_all_filters_refresh_and_lost_access(self):
        from playwright.sync_api import sync_playwright
        package = self.populate()
        until = 10**23 + 7
        aid = "a00:" + "9" * 60
        self.call("/acceptances", "east", dict(day=9, deployment_id="A.:_" + "x" * 60,
                                               advisory_id=aid, until=until), status=201)
        origin = "http://127.0.0.1:" + str(self.server.port)
        unexpected, errors = [], []

        def local_only(route):
            target = urlsplit(route.request.url)
            if target.scheme not in ("blob", "data") and (target.scheme + "://" + target.netloc) != origin:
                unexpected.append(target.scheme)
                route.abort()
            else:
                route.continue_()

        with sync_playwright() as pw:
            browser = pw.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1280, "height": 850}, service_workers="block")
            try:
                context.route("**/*", local_only)
                page = context.new_page()
                page.set_default_timeout(5000)
                page.on("pageerror", lambda exc: errors.append(type(exc).__name__))
                page.goto(origin + "/dashboard")
                field, submit = [page.get_by_test_id("dashboard-" + name) for name in ("token", "open")]
                self.verify_private(page, False)
                self.assertEqual(field.evaluate("node => node.tagName"), "INPUT")
                self.assertEqual(submit.evaluate("node => node.tagName"), "BUTTON")
                field.fill("east")
                submit.click()
                self.verify_private(page, True)
                field.fill(RESET["ops_token"])
                submit.focus()
                page.keyboard.press("Enter")
                self.verify_view(page, "")
                select = page.get_by_test_id("exposures-ecosystem")
                self.assertEqual(select.evaluate("el => el.tagName"), "SELECT")
                self.assertEqual(select.evaluate("el => Array.from(el.options, o => o.value).sort()"),
                                 list(ECOSYSTEMS))
                for eco in ("plain", "crane", "heron", "", "wren"):
                    select.select_option(eco)
                    self.verify_view(page, eco)
                page.set_viewport_size({"width": 320, "height": 720})
                self.verify_view(page, "wren")
                select.select_option("heron")
                self.verify_view(page, "heron")
                paths = page.get_by_test_id("exposures").locator("details").first
                paths.locator("summary").press("Enter")
                listing = paths.locator("div")
                self.assertTrue(listing.is_visible())
                self.assertEqual(listing.text_content(), ", ".join(CLIENTS))
                self.assertTrue(listing.evaluate("n => n.scrollWidth <= n.clientWidth"))
                self.verify_view(page, "heron")
                paths.locator("summary").press("Enter")
                self.assertFalse(listing.is_visible())
                # The accepted pair still displays its independent exploited
                # state. The expiry must survive both large integers and wrapping.
                note = page.locator(".accepted")
                self.assertEqual(note.inner_text(), "Risk accepted through day " + str(until))
                self.assertTrue(note.evaluate("n => n.scrollWidth <= n.clientWidth"))
                self.call(f"/advisories/{aid}/amendments", "feed", dict(day=10, severity=40))
                self.report("B-2", dict(day=4, packages=[]))
                choose = page.locator('button[aria-controls="picker"]')
                end, known = page.locator("#as-of"), page.locator("#known")
                for cutoff in ("9", ""):
                    choose.press("Enter")
                    end.fill("9")
                    end.press("Tab")
                    self.assertTrue(known.evaluate("n => n === document.activeElement"))
                    known.fill(cutoff)
                    known.press("Enter")
                    page.locator("#picker").wait_for(state="hidden")
                    dates = "as_of=9" + ("&known=9" if cutoff else "")
                    self.verify_view(page, "heron", dates)
                    self.assertTrue(choose.evaluate("n => n === document.activeElement"))
                    self.assertEqual(note.inner_text(), "Risk accepted through day " + str(until))
                choose.press("Enter")
                page.locator("#latest").press("Enter")
                self.verify_view(page, "heron")
                # Both day and due date must remain exact plain decimal integers.
                update = dict(advisory("-new", package, 99, (None, None)), ecosystem="heron", day=10**20 + 123)
                self.publish(update)
                refresh = page.get_by_test_id("dashboard-refresh")
                self.assertEqual(refresh.evaluate("node => node.tagName"), "BUTTON")
                refresh.click()
                self.verify_view(page, "heron")
                # Hold an ops request in flight while a team token replaces
                # it. A late successful response must never repopulate rows.
                pending = []
                target = origin + "/exposures**"

                def delay_ops(route):
                    if route.request.headers.get("authorization") == "Bearer " + RESET["ops_token"]:
                        pending.append(route)
                    else:
                        route.fallback()

                page.route(target, delay_ops)
                with page.expect_request(target):
                    refresh.click()
                field.fill("east")  # still allowed to read some /exposures
                submit.click()
                self.verify_private(page, True)
                self.assertEqual(len(pending), 1)
                pending[0].fulfill(json=self.call("/exposures?limit=50&ecosystem=heron"))
                page.unroute(target, delay_ops)
                page.evaluate("new Promise(resolve => requestAnimationFrame(() => requestAnimationFrame(resolve)))")
                self.verify_private(page, True)
                field.fill("invalid")
                submit.click()
                self.verify_private(page, True)
                self.assertEqual(unexpected, [])
                self.assertEqual(errors, [])
            finally:
                context.close()
                browser.close()


if __name__ == "__main__":
    unittest.main()
