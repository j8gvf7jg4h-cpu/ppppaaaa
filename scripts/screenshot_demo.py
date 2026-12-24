"""Drive the WitnessSeal dashboard with Playwright and capture real screenshots.

Usage:  python scripts/screenshot_demo.py [--out docs/screenshots]

Starts the Flask demo on a local port in a background thread, walks through
the demo flow by clicking the real UI controls, checks layout overflow, and
saves full-page screenshots.  Requires the ``playwright`` package and its
Chromium browser.
"""

from __future__ import annotations

import argparse
import json
import sys
import threading
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from werkzeug.serving import make_server  # noqa: E402

from witnessseal.web import create_app  # noqa: E402

LAYOUT_JS = """
() => {
  const vw = document.documentElement.clientWidth;
  const overflowX = document.documentElement.scrollWidth - vw;
  const bad = [];
  document.querySelectorAll('main *').forEach(el => {
    const r = el.getBoundingClientRect();
    if (r.width > 0 && r.right > vw + 1) bad.push(el.tagName + '.' + (el.className || ''));
  });
  return {overflowX, badCount: bad.length, bad: bad.slice(0, 8)};
}
"""


def _serve(port: int):
    app = create_app()
    srv = make_server("127.0.0.1", port, app, threaded=True)
    t = threading.Thread(target=srv.serve_forever, daemon=True)
    t.start()
    return srv


def main(argv=None) -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--out", default=str(ROOT / "docs" / "screenshots"))
    parser.add_argument("--port", type=int, default=8077)
    args = parser.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)

    srv_desktop = _serve(args.port)
    srv_mobile = _serve(args.port + 1)
    base = f"http://127.0.0.1:{args.port}"
    base_mobile = f"http://127.0.0.1:{args.port + 1}"
    time.sleep(0.8)

    from playwright.sync_api import sync_playwright

    report = {"shots": [], "layout": []}
    problems = []

    def check(page, name):
        res = page.evaluate(LAYOUT_JS)
        report["layout"].append({"shot": name, **res})
        if res["overflowX"] > 1 or res["badCount"] > 0:
            problems.append((name, res))

    with sync_playwright() as pw:
        browser = pw.chromium.launch(headless=True)
        ctx = browser.new_context(viewport={"width": 1440, "height": 1000}, device_scale_factor=1)
        page = ctx.new_page()
        page.goto(base + "/", wait_until="networkidle")
        page.wait_for_selector("#btn-normal")
        page.wait_for_timeout(400)

        def shot(name, full=True):
            page.screenshot(path=str(out / name), full_page=full)
            report["shots"].append(name)
            check(page, name)

        shot("01_dashboard_idle.png")

        page.click("#btn-normal"); page.wait_for_timeout(500)
        assert "No distress signal" in page.inner_text("#journey-body")
        shot("02_normal_journey.png")

        page.click("#btn-distress"); page.wait_for_timeout(500)
        assert "Possible distress signals" in page.inner_text("#journey-body")
        shot("03_distress_checkin_prompt.png")

        page.click("#btn-im-ok"); page.wait_for_timeout(500)
        assert "No alert was sent" in page.inner_text("#journey-body")

        page.click("#btn-act-duress_pin"); page.wait_for_timeout(500)
        assert "Incorrect PIN. Try again." in page.inner_text("#phone")
        shot("04_duress_pin_decoy_armed.png")

        page.fill("#cancel-pin", "7315")
        page.click("#btn-cancel"); page.wait_for_timeout(500)
        assert "CANCELLED_FALSE_ALARM" in page.inner_text("#chip-incident") or "Cancelled" in page.inner_text("#chip-incident")
        shot("05_false_alarm_cancelled.png")

        page.click("#btn-distress"); page.wait_for_timeout(500)
        page.click("#btn-act-triple_tap"); page.wait_for_timeout(500)
        page.click("#btn-let-expire"); page.wait_for_timeout(600)
        assert "DELIVERED" in page.inner_text("#outbox")
        shot("06_dispatched_delivered.png")

        page.click('[data-ack="rcp_sister"]'); page.wait_for_timeout(500)
        assert "ACKNOWLEDGED" in page.inner_text("#outbox")
        shot("07_acknowledged.png")

        page.click("#btn-network"); page.wait_for_timeout(400)  # go offline
        page.click("#btn-distress"); page.wait_for_timeout(500)
        page.click("#btn-act-safe_phrase"); page.wait_for_timeout(400)
        page.click("#btn-let-expire"); page.wait_for_timeout(600)
        assert "pending delivery" in page.inner_text("#outbox")
        shot("08_offline_queued_pending.png")

        page.click("#btn-network"); page.wait_for_timeout(600)  # reconnect + sync
        assert "pending delivery" not in page.inner_text("#outbox")
        shot("09_reconnected_synced.png")

        page.click("#btn-stage-audio"); page.wait_for_timeout(400)
        page.click("#btn-stage-note"); page.wait_for_timeout(400)
        page.click("#btn-anchor"); page.wait_for_timeout(400)
        page.click("#btn-verify"); page.wait_for_timeout(400)
        assert "Integrity verified" in page.inner_text("#vault-banner")
        shot("10_vault_verified.png")

        page.click('[data-tamper="ciphertext_bitflip"]'); page.wait_for_timeout(600)
        assert "Tamper detected" in page.inner_text("#tamper-result")
        shot("11_tamper_detected.png")

        page.click("#btn-restore"); page.wait_for_timeout(500)
        assert "Integrity verified" in page.inner_text("#vault-banner")

        rep = ctx.new_page()
        rep.goto(base + "/report", wait_until="networkidle")
        rep.wait_for_timeout(400)
        rep.screenshot(path=str(out / "12_incident_report.png"), full_page=True)
        report["shots"].append("12_incident_report.png")
        ctx.close()

        # mobile viewport, fresh state
        mctx = browser.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=1)
        mpage = mctx.new_page()
        mpage.goto(base_mobile + "/", wait_until="networkidle")
        mpage.wait_for_selector("#btn-normal")
        mpage.wait_for_timeout(400)
        mpage.screenshot(path=str(out / "13_mobile_idle.png"), full_page=True)
        report["shots"].append("13_mobile_idle.png")
        mres = mpage.evaluate(LAYOUT_JS)
        report["layout"].append({"shot": "13_mobile_idle.png", **mres})
        if mres["overflowX"] > 1 or mres["badCount"] > 0:
            problems.append(("13_mobile_idle.png", mres))
        mpage.click("#btn-distress"); mpage.wait_for_timeout(500)
        mpage.screenshot(path=str(out / "14_mobile_distress.png"), full_page=True)
        report["shots"].append("14_mobile_distress.png")
        mres = mpage.evaluate(LAYOUT_JS)
        report["layout"].append({"shot": "14_mobile_distress.png", **mres})
        if mres["overflowX"] > 1 or mres["badCount"] > 0:
            problems.append(("14_mobile_distress.png", mres))
        mctx.close()
        browser.close()

    srv_desktop.shutdown()
    srv_mobile.shutdown()
    (out / "layout_report.json").write_text(json.dumps(report, indent=1), encoding="utf-8")
    print(json.dumps({"shots": len(report["shots"]), "layout_problems": problems}, ensure_ascii=False))
    return 1 if problems else 0


if __name__ == "__main__":
    sys.exit(main())
