"""End-to-end UI tests for the upgrades (Playwright, mobile viewport).
Run against a dev server:  node scripts/dev-server.js 5181 &   python scripts/e2e_upgrades.py http://localhost:5181
or against the live site:  python scripts/e2e_upgrades.py https://<api-id>.execute-api.ap-south-1.amazonaws.com
Set NO_REPORT=1 to skip the test that submits a report (keeps live data clean)."""
import os, sys, tempfile
from playwright.sync_api import sync_playwright
BASE = (sys.argv[1] if len(sys.argv) > 1 else "http://localhost:5181").rstrip("/")
CHROME = os.environ.get("CHROME", "/usr/bin/google-chrome")
results, errors = [], []

def check(name, fn):
    try: fn(); results.append(("PASS", name))
    except Exception as e:
        results.append(("FAIL", f"{name}: {(str(e).splitlines() or [repr(e)])[0]}"))
        try: pg.screenshot(path=os.path.join(tempfile.gettempdir(), "e2e-fail-" + name.split()[0] + ".png"))
        except Exception: pass

def make_shot():
    from PIL import Image, ImageDraw, ImageFont
    img = Image.new("RGB", (900, 360), "white"); d = ImageDraw.Draw(img)
    f = ImageFont.truetype("/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf", 30)
    lines = ["Dear Customer, your SBI account will be", "blocked today. Update your PAN KYC", "immediately: http://sbi-kyc-update.xyz", "or call 9876543210"]
    for i, l in enumerate(lines): d.text((30, 30 + i * 70), l, fill="black", font=f)
    p = os.path.join(tempfile.mkdtemp(), "scam-shot.png"); img.save(p); return p

with sync_playwright() as p:
    b = p.chromium.launch(executable_path=CHROME, args=["--no-sandbox"])
    ctx = b.new_context(viewport={"width": 400, "height": 860}, is_mobile=True, has_touch=True)
    ctx.add_init_script("""window.__spoken=[];window.speechSynthesis&&(window.speechSynthesis.speak=(u)=>window.__spoken.push({text:u.text,lang:u.lang}));
      window.open=(u)=>{window.__opened=u;return null};""")
    pg = ctx.new_page()
    pg.on("pageerror", lambda e: errors.append(str(e)))
    if os.environ.get("DEBUG"): pg.on("framenavigated", lambda f: print("NAV", f.url))
    pg.goto(BASE + "/#/"); pg.wait_for_selector("#msg"); pg.wait_for_timeout(800)

    def kannada():
        pg.select_option("#langSel", "kn"); pg.wait_for_timeout(200)
        assert "ಪರಿಶೀಲಿಸಿ" in pg.inner_text(".bottomnav"), "kn nav"
        pg.click("[data-ex=ex_kn]"); pg.wait_for_selector(".result.v-scam")
        assert "ವಂಚನೆಯ ಸಾಧ್ಯತೆ" in pg.inner_text(".verdict-head h2")
        assert "ವಿದ್ಯುತ್" in pg.inner_text(".signals"), "kn reasons"
    check("1a Kannada UI + Kannada scam rules", kannada)

    def tamil():
        pg.select_option("#langSel", "ta"); pg.wait_for_timeout(200)
        pg.click("[data-ex=ex_ta]"); pg.wait_for_selector(".result.v-scam")
        assert "மோசடி" in pg.inner_text(".verdict-head h2")
        assert "KYC" in pg.inner_text(".signals") and "கணக்கு" in pg.inner_text(".signals")
        pg.select_option("#langSel", "en"); pg.wait_for_timeout(200)
        assert "Likely scam" in pg.inner_text(".verdict-head h2")
    check("1b Tamil UI + Tamil scam rules, back to English", tamil)

    def highlight():
        pg.click("[data-ex=ex_kyc]"); pg.wait_for_selector(".result.v-scam #hlMsg mark.hl")
        marks = pg.locator("#hlMsg mark.hl"); assert marks.count() >= 2, marks.count()
        texts = [marks.nth(i).inner_text() for i in range(marks.count())]
        assert any("sbi-kyc-update" in x for x in texts), texts
        tip = marks.first.get_attribute("data-tip"); assert tip and "+" in tip
        marks.first.focus(); pg.wait_for_timeout(100)
        assert pg.is_visible("#hlTip") and pg.inner_text("#hlTip").strip() == tip.strip()
    check("2 Explainability highlights with reason tooltip", highlight)

    def authorities():
        assert pg.get_attribute("#call1930", "href") == "tel:1930"
        assert pg.get_attribute("#openPortal", "href").startswith("https://cybercrime.gov.in")
        s = pg.input_value("#complaintText")
        for w in ["CYBER FRAUD COMPLAINT SUMMARY", "sbi-kyc-update.xyz", "/100", "SBI YONO"]: assert w in s, w
        ctx.grant_permissions(["clipboard-read", "clipboard-write"], origin=BASE)
        pg.click("#copyComplaint"); pg.wait_for_function("document.querySelector('#copyComplaint').textContent.includes('✅')", timeout=5000)
    check("4 One-tap report: tel:1930, cybercrime.gov.in, pre-filled complaint", authorities)

    def card():
        pg.click("#alertCardBtn"); pg.wait_for_selector("#alertCardImg")
        src = pg.get_attribute("#alertCardImg", "src"); assert src.startswith("data:image/png;base64,") and len(src) > 50000, len(src)
        w = pg.evaluate("document.querySelector('#alertCardImg').naturalWidth"); assert w == 1080, w
        pg.click("#shareCard"); pg.wait_for_timeout(300)
        opened = pg.evaluate("window.__opened || ''"); assert opened.startswith("https://wa.me/?text="), opened
        assert "1930" in opened and "SCAM" in opened.upper()
    check("b Shareable scam-alert card (PNG + wa.me)", card)

    def simple():
        pg.click("#simpleBtn"); pg.wait_for_timeout(200)
        assert pg.evaluate("document.body.classList.contains('simple')")
        fs = pg.evaluate("parseFloat(getComputedStyle(document.body).fontSize)"); assert fs >= 20, fs
        spoken = pg.evaluate("window.__spoken"); assert spoken and "Likely scam" in spoken[-1]["text"] and spoken[-1]["lang"] == "en-IN", spoken
        pg.select_option("#langSel", "hi"); pg.click("#speakBtn"); pg.wait_for_timeout(100)
        sp = pg.evaluate("window.__spoken"); assert sp[-1]["lang"] == "hi-IN" and "ठगी" in sp[-1]["text"], sp[-1]
        pg.select_option("#langSel", "en"); pg.click("#simpleBtn")
        assert not pg.evaluate("document.body.classList.contains('simple')")
    check("5 Simple mode (large text, contrast) + voice readout", simple)

    def ids_and_lookup():
        pg.fill("#msg", "Your electricity will be disconnected tonight 9.30 pm. Call officer 98765 43210 immediately or pay bill to bescom.help@ybl")
        pg.click("#checkBtn"); pg.wait_for_selector(".result .ids li")
        before = pg.inner_text(".ids")
        assert "98XXXXXX10" in before and "be***@ybl" in before, before
        if not os.environ.get("NO_REPORT"):
            pg.click("#openReport"); pg.wait_for_selector("#reportForm input[name=countIds]")
            pg.click("#reportForm button[type=submit]"); pg.wait_for_selector(".ok-msg")
            pg.click("#checkBtn"); pg.wait_for_selector(".result .ids li.id-hot")
            assert "reported" in pg.inner_text(".ids")
        pg.fill("#lookupId", "+91 98765 43210"); pg.click("#lookupForm button"); pg.wait_for_selector("#lookupRes")
        res = pg.inner_text("#lookupRes"); assert "98XXXXXX10" in res, res
        if not os.environ.get("NO_REPORT"): assert "reported" in res, res
        pg.fill("#lookupId", "hello"); pg.click("#lookupForm button"); pg.wait_for_timeout(200)
        assert "10-digit" in pg.inner_text("#lookupRes")
    check("3 UPI/phone extraction, hashed report counts, lookup", ids_and_lookup)

    def ocr():
        pg.click("#clearBtn")
        pg.set_input_files("#ocrFile", make_shot())
        pg.wait_for_selector(".result", timeout=120000)
        assert pg.input_value("#msg").lower().count("kyc") >= 1, pg.input_value("#msg")
        assert pg.locator(".result.v-scam").count() == 1
    if not os.environ.get("NO_OCR"): check("a Screenshot OCR (tesseract.js in browser) -> verdict", ocr)
    b.close()

for r in results: print(r[0], r[1])
if errors: print("JS errors:", errors)
fails = [r for r in results if r[0] == "FAIL"]
print(f"{len(results) - len(fails)}/{len(results)} UI checks passed")
sys.exit(1 if fails or errors else 0)
