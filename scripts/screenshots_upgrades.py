"""Screenshots of the upgrade features for the docs. Needs a dev server: node scripts/dev-server.js 5173"""
import sys
from playwright.sync_api import sync_playwright
ON = sys.argv[1] if len(sys.argv) > 1 else "http://localhost:5173"
OUT = "screenshots-docs"
with sync_playwright() as p:
    b = p.chromium.launch(executable_path="/usr/bin/google-chrome", args=["--no-sandbox"])
    ctx = b.new_context(viewport={"width": 390, "height": 844}, device_scale_factor=2, is_mobile=True, has_touch=True)
    ctx.add_init_script("window.speechSynthesis&&(window.speechSynthesis.speak=()=>0);")
    pg = ctx.new_page()
    pg.goto(ON + "/#/"); pg.wait_for_selector("#msg")
    pg.select_option("#langSel", "kn"); pg.click("[data-ex=ex_kn]"); pg.wait_for_selector(".result.v-scam")
    pg.evaluate("document.querySelector('.result').scrollIntoView()"); pg.wait_for_timeout(300); pg.screenshot(path=f"{OUT}/12-kannada-electricity.png")
    pg.select_option("#langSel", "ta"); pg.click("[data-ex=ex_ta]"); pg.wait_for_selector(".result.v-scam")
    pg.evaluate("document.querySelector('.result').scrollIntoView()"); pg.wait_for_timeout(300); pg.screenshot(path=f"{OUT}/13-tamil-kyc.png")
    pg.select_option("#langSel", "en"); pg.click("[data-ex=ex_kyc]"); pg.wait_for_selector("#hlMsg mark")
    pg.locator("#hlMsg mark").nth(1).focus(); pg.evaluate("document.querySelector('#hlMsg').scrollIntoView({block:'start'}); scrollBy(0,-90)"); pg.wait_for_timeout(300)
    pg.screenshot(path=f"{OUT}/14-explainable-highlights.png")
    pg.evaluate("document.querySelector('#authPanel').scrollIntoView({block:'start'}); scrollBy(0,-70)"); pg.wait_for_timeout(300); pg.screenshot(path=f"{OUT}/15-report-to-1930-complaint.png")
    pg.click("#alertCardBtn"); pg.wait_for_selector("#alertCardImg"); pg.wait_for_timeout(300)
    pg.evaluate("document.querySelector('#alertCardBox').scrollIntoView({block:'start'}); scrollBy(0,-70)"); pg.wait_for_timeout(300); pg.screenshot(path=f"{OUT}/16-scam-alert-card.png")
    pg.fill("#msg", "Your electricity will be cut tonight. Call officer 9876543210 immediately or pay to bescom.help@ybl"); pg.click("#checkBtn"); pg.wait_for_selector(".ids")
    pg.fill("#lookupId", "9876543210"); pg.click("#lookupForm button"); pg.wait_for_selector("#lookupRes")
    pg.evaluate("document.querySelector('.ids').scrollIntoView({block:'start'}); scrollBy(0,-90)"); pg.wait_for_timeout(300); pg.screenshot(path=f"{OUT}/17-upi-phone-reports.png")
    pg.evaluate("document.querySelector('.lookup').scrollIntoView({block:'center'})"); pg.wait_for_timeout(300); pg.screenshot(path=f"{OUT}/18-lookup.png")
    pg.click("#simpleBtn"); pg.click("[data-ex=ex_power]"); pg.wait_for_selector(".result.v-scam"); pg.evaluate("document.querySelector('.result').scrollIntoView()"); pg.wait_for_timeout(300)
    pg.screenshot(path=f"{OUT}/19-simple-mode.png")
    b.close()
print("ok")
