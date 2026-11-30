"""Happy-path UI test + screenshots (Playwright, mobile viewport).
Run: python scripts/screenshots.py  (needs dev servers on :5173 online and :5174 OFFLINE=1)"""
import sys
from playwright.sync_api import sync_playwright

OUT = "screenshots-docs"
ON, OFF = "http://localhost:5173", "http://localhost:5174"
errors = []

with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    ctx = b.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True, has_touch=True)
    # full-page captures: un-stick header/nav so they don't float mid-image
    ctx.add_init_script("document.addEventListener('DOMContentLoaded',()=>{const s=document.createElement('style');s.textContent='.topbar{position:static}.bottomnav{position:static}body{padding-bottom:0}';document.head.appendChild(s)})")
    pg = ctx.new_page()
    pg.on("pageerror", lambda e: errors.append(str(e)))
    pg.on("console", lambda m: m.type == "error" and errors.append(m.text))

    pg.goto(ON + "/#/"); pg.wait_for_selector("#msg"); pg.wait_for_timeout(500)
    pg.screenshot(path=f"{OUT}/01-home-check.png")

    pg.click("[data-ex=ex_power]"); pg.wait_for_selector(".result.v-scam")
    assert "cloud" in pg.inner_text(".where").lower() or "क्लाउड" in pg.inner_text(".where")
    pg.screenshot(path=f"{OUT}/02-verdict-scam-electricity.png", full_page=True)

    pg.click("#openReport"); pg.fill("input[name=city]", "Bengaluru"); pg.select_option("select[name=channel]", "sms")
    pg.screenshot(path=f"{OUT}/03-report-form.png", full_page=True)
    pg.click("#reportForm button[type=submit]"); pg.wait_for_selector(".ok-msg")

    pg.click("[data-ex=ex_safe]"); pg.wait_for_selector(".result.v-safe")
    pg.locator(".result").screenshot(path=f"{OUT}/04-verdict-safe-otp.png")

    pg.click("[data-ex=ex_job]"); pg.wait_for_selector(".result.v-suspicious, .result.v-scam")
    pg.locator(".result").screenshot(path=f"{OUT}/05-verdict-job-task.png")

    pg.goto(ON + "/#/trends"); pg.wait_for_selector(".map"); pg.wait_for_timeout(300)
    real = pg.inner_text(".k-real b"); assert int(real) >= 1, real
    pg.screenshot(path=f"{OUT}/06-scam-map-trends.png", full_page=True)

    pg.goto(ON + "/#/family"); pg.wait_for_selector(".share-card")
    pg.screenshot(path=f"{OUT}/07-family-mode.png")

    pg.goto(ON + "/#/help"); pg.wait_for_selector(".fact")
    pg.screenshot(path=f"{OUT}/08-help-facts.png", full_page=True)

    # Hindi
    pg.goto(ON + "/#/"); pg.select_option("#langSel", "hi"); pg.click("[data-ex=ex_arrest]"); pg.wait_for_selector(".result.v-scam")
    pg.screenshot(path=f"{OUT}/09-hindi-digital-arrest.png", full_page=True)
    pg.select_option("#langSel", "en")

    # Offline mode: API down -> detector runs on device
    ctx2 = b.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True)
    p2 = ctx2.new_page(); p2.on("pageerror", lambda e: errors.append(str(e)))
    p2.goto(OFF + "/#/"); p2.wait_for_selector("#msg")
    p2.click("[data-ex=ex_kyc]"); p2.wait_for_selector(".result.v-scam")
    assert "phone" in p2.inner_text(".where").lower()
    p2.screenshot(path=f"{OUT}/10-offline-mode-kyc.png", full_page=True)
    p2.click("#openReport"); p2.click("#reportForm button[type=submit]"); p2.wait_for_selector(".ok-msg")
    p2.goto(OFF + "/#/trends"); p2.wait_for_selector(".map")
    assert int(p2.inner_text(".k-real b")) >= 1

    # desktop view
    ctx3 = b.new_context(viewport={"width": 1280, "height": 860})
    p3 = ctx3.new_page(); p3.goto(ON + "/#/"); p3.wait_for_selector("#msg"); p3.click("[data-ex=ex_parcel]"); p3.wait_for_selector(".result")
    p3.screenshot(path=f"{OUT}/11-desktop-parcel.png")
    b.close()

if errors:
    print("JS errors:", errors); sys.exit(1)
print("happy path OK, screenshots saved to", OUT)
