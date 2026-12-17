"""Exercise the real dashboard with a fresh headless Playwright context.

Optional developer check. Playwright and its Chromium headless shell are
test-only dependencies. No external page, identity or browser profile is used.
"""

import argparse
import json
from pathlib import Path
from threading import Thread
from urllib.parse import quote

from playwright.sync_api import expect, sync_playwright

from server import Server, Service
from storage import encode


def seed(service, size=57):
    seq = 0

    def post(url, token, **body):
        nonlocal seq
        seq += 1
        result, _ = service.handle("POST", url, "Bearer " + token, str(seq), encode(body))
        assert result in (200, 201), (url, result)

    names = ["atlas-eu", "atlas-us", "billing.api", "cdn:origin", "ledger-1", "worker-5"]
    names.extend(f"zone-{i:02}" for i in range(len(names), size))
    if size > 50:
        names[42] = "storage-" + "a" * 56
    setup = dict(teams=[dict(team_id="t", token="team")],
                 deployments=[dict(deployment_id=d, team_id="t", criticality=i % 5 + 1,
                                   windows=[0, 3]) for i, d in enumerate(names[:size])],
                 feed_token="feed", scanner_token="scanner", ops_token="operations")
    assert service.handle("POST", "/_test/reset", raw=encode(setup))[0] == 204
    items = []
    for eco, package, release, scan in [
            ("heron", "parser", "2", "2.0.0"),
            ("crane", "libz", "1.2~beta-2", "01.2~beta-02"),
            ("plain", "router", "1.17.2", "1.17.2"),
            ("wren", "auth-core", "4.7.1-rc.3", "4.7.1-rc.3+prod")]:
        post("/releases", "feed", ecosystem=eco, package=package, version=release, day=0)
        items.append(dict(ecosystem=eco, package=package, version=scan))
    for did in names[:size]:
        post(f"/deployments/{did}/scans", "scanner", day=0, packages=items)
    for i, item in enumerate(items):
        post("/advisories", "feed", ecosystem=item["ecosystem"], package=item["package"],
             day=0, advisory_id=f"ADV-{1410 + i}", severity=[92, 73, 32, 98][i],
             likelihood=20, ranges=[dict(introduced=None, fixed=None)])
    post("/advisories/ADV-1413/exploited", "feed", day=12)
    return post


def test(page, api, origin, output):
    def get(path):
        status, data = api.handle("GET", path, "Bearer operations")
        assert status == 200
        return json.loads(data)

    def screenshot(label):
        if output:
            page.evaluate("document.getAnimations().forEach(a => a.finish())")
            page.screenshot(path=output / f"{label}.png", animations="disabled")

    def fit():
        assert page.evaluate("document.documentElement.scrollWidth <= innerWidth")
        clipped = page.evaluate("""() => [...document.querySelectorAll('td, dd, .button, select')]
            .filter(e=>e.clientWidth && e.scrollWidth > e.clientWidth + 1)
            .map(e => e.tagName)""")
        assert not clipped, clipped
        # Check the contrast of visible controls and text against their
        # first opaque background, including the compact signed-in header.
        low = page.evaluate("""() => {
          function luminance(s) {
            const [r,g,b] = s.match(/[0-9.]+/g).slice(0,3).map(v=>v/255)
              .map(v=>v<=.04045?v/12.92:Math.pow((v+.055)/1.055,2.4));
            return .2126*r + .7152*g + .0722*b;
          }
          const problems=[];
          for(const node of document.querySelectorAll('button,input,select,th,td,dd,dt,.eco,.state,.note,.error,.accepted,.history-caption,.hint')) {
            if(!node.clientWidth) continue;
            let bg=node;
            while(bg.parentElement && getComputedStyle(bg).backgroundColor==='rgba(0, 0, 0, 0)')
              bg=bg.parentElement;
            const a=luminance(getComputedStyle(node).color), b=luminance(getComputedStyle(bg).backgroundColor);
            if((Math.max(a,b)+.05)/(Math.min(a,b)+.05)<4.5)
              problems.push(node.id||node.className||node.tagName);
          }
          return [...new Set(problems)];
        }""")
        assert not low, low

    by_id = page.get_by_test_id
    token, submit, refresh = map(by_id, ("dashboard-token", "dashboard-open", "dashboard-refresh"))
    scope, error, table = map(by_id, ("exposures-ecosystem", "dashboard-error", "exposures"))
    post = seed(api)
    page.goto(origin + "/dashboard")
    expect(token).to_be_visible()
    expect(error).to_be_hidden()
    assert page.locator('[data-testid^="summary-"]:visible,[data-testid^="exposure-"]:visible').count() == 0
    assert scope.locator("option").evaluate_all("opts=>opts.map(x=>x.value).sort()") == [
        "", "crane", "heron", "plain", "wren"]
    fit()
    screenshot("access")
    page.set_viewport_size({"width": 375, "height": 812})
    fit()
    screenshot("access-mobile")
    page.set_viewport_size({"width": 1360, "height": 910})
    for bad in ("", "unlisted", "team", "feed", "scanner"):
        token.fill(bad)
        submit.click()
        expect(error).to_be_visible()
        assert error.inner_text().strip()
        expect(table).to_be_hidden()
        expect(by_id("summary-risk")).to_be_hidden()
    token.fill("operations")
    token.press("Enter")

    def verify(filter_value="", day=None, known=None):
        dates = "" if day is None else f"as_of={day}"
        if known is not None:
            dates += f"&known={known}"
        stats = get("/summary" if day is None else "/summary?" + dates)
        expected = get("/exposures?limit=50" + ("&ecosystem=" + filter_value if filter_value else "")
                       + ("&" + dates if dates else ""))
        expect(table).to_be_visible()
        expect(error).to_be_hidden()
        expect(scope).to_have_value(filter_value)
        expect(token).to_have_value("operations")
        for key, value in stats.items():
            expect(by_id("summary-" + key.replace("_", "-"))).to_have_text(str(value))
        ids = []
        for item in expected["exposures"]:
            prefix = "exposure-" + item["deployment_id"] + "/" + item["advisory_id"]
            ids.append([prefix, item["ecosystem"] + " " + item["package"], item["version"],
                        str(item["fix_by"]), "exploited" if item["exploited"] else
                        "overdue" if item["overdue"] else "open"])
        expect(table.locator(":scope > *")).to_have_count(len(ids))
        if ids:
            expect(by_id(ids[0][0] + "-package")).to_have_text(ids[0][1])
        actual = table.evaluate("""el => [...el.children].map(row => [row.dataset.testid,
            ...['package', 'version', 'due', 'state'].map(s =>
            row.querySelector('[data-testid="' + row.dataset.testid + '-' + s + '"]').textContent)])""")
        assert actual == ids
        fit()

    verify()
    screenshot("fleet")
    for width in (320, 375, 520, 640, 790, 791, 860, 1000, 1064, 1440):
        page.set_viewport_size({"width": width, "height": 820})
        fit()
        if width == 375:
            screenshot("fleet-mobile")
    for eco in ("wren", "heron", "plain", "crane", ""):
        scope.select_option(eco)
        verify(eco)
    scope.select_option("heron")
    verify("heron")
    post("/advisories/ADV-1410/exploited", "feed", day=35, since=7)
    post("/acceptances", "team", day=35, deployment_id="atlas-eu",
         advisory_id="ADV-1410", until=42)
    refresh.click()
    verify("heron")
    expect(table.locator(".accepted")).to_have_text("Risk accepted through day 42")
    # Multiple changes in the same event turn must leave the last choice live.
    scope.evaluate("""el => { for (const v of ['plain', 'crane', 'wren']) {
        el.value=v; el.dispatchEvent(new Event('change')); } }""")
    verify("wren")
    # Two clients reach the same package. Expose their names without
    # changing the package text used by screen readers and API clients.
    source = dict(ecosystem="wren", package="auth-core", version="4.7.1-rc.3+prod")
    requires = [dict(package="auth-core", range=dict(introduced=None, fixed=None))]
    clients = [dict(ecosystem="wren", package=p, version="1.0.0") for p in ("worker", "api")]
    for client in clients:
        post("/releases", "feed", **client, requires=requires, day=35)
    post("/deployments/atlas-eu/scans", "scanner", packages=[source, *clients], day=35)
    refresh.click()
    via = table.locator("tr").first.locator(".via")
    expect(via.locator("summary")).to_have_text("Via 2 top-level packages")
    via.locator("summary").press("Enter")
    expect(via.locator("div")).to_be_visible()
    expect(via.locator("div")).to_have_text("api, worker")
    day_button, day_field = page.locator(".day"), page.get_by_label("End of day")
    day_button.press("Enter")
    expect(day_field).to_be_focused()
    day_field.fill("-1")
    day_field.press("Enter")
    expect(page.locator("#date-error")).to_contain_text("whole day")
    day_field.fill("36")
    day_field.press("Enter")
    expect(page.locator("#date-error")).to_contain_text("outside")
    verify("wren")
    day_field.fill("0011")
    day_field.press("Enter")
    verify("wren", 11)
    expect(day_button).to_be_focused()
    expect(via).to_have_text("Top level")
    scope.select_option("heron")
    verify("heron", 11)
    refresh.click()
    verify("heron", 11)
    expect(page.get_by_role("status")).to_contain_text("Fleet updated")
    day_button.click()
    knowledge = page.get_by_label("Known by day", exact=True)
    knowledge.fill("10")
    knowledge.press("Enter")
    expect(knowledge).to_be_focused()
    expect(page.locator("#date-error")).to_contain_text("or later")
    knowledge.fill("099")
    knowledge.press("Enter")
    expect(page.locator("#date-error")).to_contain_text("outside")
    verify("heron", 11)
    knowledge.fill("0012")
    knowledge.press("Enter")
    verify("heron", 11, 12)
    expect(page.locator(".history-caption")).to_contain_text("Reports through day 12")
    expect(table.locator(".accepted")).to_have_count(0)
    refresh.click()
    verify("heron", 11, 12)
    scope.select_option("wren")
    verify("wren", 11, 12)
    scope.select_option("heron")
    verify("heron", 11, 12)
    day_button.click()
    expect(knowledge).to_have_value("12")
    for width in (1440, 791, 520, 320):
        page.set_viewport_size({"width": width, "height": 820})
        fit()
        if width in (320, 1440):
            screenshot("historical-" + str(width))
    day_field.press("Escape")
    expect(day_button).to_be_focused()
    day_button.press("Enter")
    page.locator("#latest").click()
    verify("heron")
    expect(page.locator(".history-caption")).to_be_hidden()
    # The scan at day 35 removed the accepted pair, so it must not appear.
    expect(table.locator(".accepted")).to_have_count(0)
    scope.select_option("wren")
    verify("wren")
    token.fill("team")
    submit.click()
    expect(error).to_be_visible()
    assert table.locator(":scope > *").count() == 0
    assert not any(page.locator('[data-testid^="summary-"]').all_text_contents())
    token.fill("operations")
    submit.click()
    verify("wren")
    post("/advisories/ADV-1411/exploited", "feed", day=10**30 + 17)
    refresh.click()
    verify("wren")
    for width in (320, 790, 791, 1024, 1440):
        page.set_viewport_size({"width": width, "height": 840})
        fit()
    seed(api, 0)
    refresh.click()
    verify("wren")
    expect(page.locator(".empty")).to_be_visible()
    page.get_by_role("button", name="Lock fleet").click()
    expect(token).to_have_value("")
    expect(token).to_be_focused()
    expect(table).to_be_hidden()
    assert not page.evaluate("localStorage.length || sessionStorage.length")

    # A raw percent sequence and the character it encodes can belong to
    # different principals. Check both directions without sharing identity.
    for original in (" leading ", " ", "\t", "caf\u00e9", "\u96ea\U0001f604",
                     "\x00inside", "a\r\nb", "x+y %20"):
        wire = quote(original, safe="")
        for ops, other in ((original, wire), (wire, original)):
            doc = dict(teams=[dict(team_id="t", token=other)], deployments=[],
                       feed_token="feed", scanner_token="scanner", ops_token=ops)
            assert api.handle("POST", "/_test/reset", raw=encode(doc))[0] == 204
            token.fill(other)
            submit.click()
            expect(error).to_be_visible()
            expect(table).to_be_hidden()
            token.fill(ops)
            submit.click()
            expect(by_id("summary-risk")).to_be_visible()
            expect(error).to_be_hidden()
            refresh.click()
            expect(page.get_by_role("status")).to_contain_text("Fleet updated")
            page.get_by_role("button", name="Lock fleet").click()
            expect(token).to_have_value("")
    # A preview symbol is just another valid literal token character.
    # Backspace should preserve any remaining actual CR and LF.
    doc = dict(teams=[dict(team_id="t", token="a␍␊b")], deployments=[],
               feed_token="feed", scanner_token="scanner", ops_token="a\r\nb")
    assert api.handle("POST", "/_test/reset", raw=encode(doc))[0] == 204
    token.fill("a␍␊b")
    submit.click()
    expect(error).to_be_visible()
    token.fill("a\r\nbx")
    token.press("End")
    token.press("Backspace")
    submit.click()
    expect(by_id("summary-risk")).to_be_visible()
    page.get_by_role("button", name="Lock fleet").click()


def run(output=None):
    api = Service(":memory:")
    with Server(("127.0.0.1", 0), api) as httpd, sync_playwright() as pw:
        origin = f"http://127.0.0.1:{httpd.server_port}"
        thread = Thread(target=httpd.serve_forever, daemon=True)
        thread.start()
        errors = []
        try:
            browser = pw.chromium.launch(headless=True)
            context = browser.new_context(viewport={"width": 1360, "height": 910},
                                          reduced_motion="reduce", service_workers="block")
            def allow_local(route):
                if route.request.url.startswith(origin + "/"):
                    route.continue_()
                else:
                    errors.append("off-origin request")
                    route.abort()
            context.route("**/*", allow_local)
            page = context.new_page()
            page.on("pageerror", lambda error: errors.append(str(error)))
            test(page, api, origin, output)
            assert not errors, errors
            context.close()
            browser.close()
            print("Dashboard passed. Token identities, 50-row ordering, filters, refresh, races, "
                  "historical knowledge, accepted risk, dependency roots, empty fleet, lock, 320–1440px and same origin.")
        finally:
            httpd.shutdown()
            thread.join()
            api.journal.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--screenshots", type=Path, help="existing directory for optional PNGs")
    run(parser.parse_args().screenshots)
