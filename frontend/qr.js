/*
 * QR decode for browsers without BarcodeDetector (Windows Chrome/Edge, Firefox, Safari).
 * The library is bundled at /jsqr.min.js so a scan still works offline.
 * The jsDelivr copy is only a fallback if the local file is missing.
 */
(function () {
  const LOCAL = "/jsqr.min.js";
  const CDN = "https://cdn.jsdelivr.net/npm/jsqr@1.4.0/dist/jsQR.min.js";
  let loading = null;
  const scratch = document.createElement("canvas");

  function loadScript(src) {
    return new Promise((ok, fail) => {
      const s = document.createElement("script");
      s.src = src;
      s.async = true;
      s.onload = () => (typeof window.jsQR === "function" ? ok(window.jsQR) : fail(new Error("jsqr-missing")));
      s.onerror = () => fail(new Error("jsqr-load"));
      document.head.appendChild(s);
    });
  }
  function load() {
    if (typeof window.jsQR === "function") return Promise.resolve(window.jsQR);
    if (!loading) loading = loadScript(LOCAL).catch(() => loadScript(CDN));
    return loading;
  }

  function fromImageData(imageData, inversion) {
    if (typeof window.jsQR !== "function" || !imageData) return null;
    try {
      const code = window.jsQR(imageData.data, imageData.width, imageData.height, { inversionAttempts: inversion || "dontInvert" });
      return code && code.data ? String(code.data) : null;
    } catch { return null; }
  }

  function draw(source, w, h) {
    scratch.width = w;
    scratch.height = h;
    const ctx = scratch.getContext("2d", { willReadFrequently: true });
    ctx.drawImage(source, 0, 0, w, h);
    return ctx.getImageData(0, 0, w, h);
  }

  async function decodeDrawable(source, inversion) {
    await load();
    const sw = source.naturalWidth || source.videoWidth || source.width;
    const sh = source.naturalHeight || source.videoHeight || source.height;
    if (!sw || !sh) return null;
    const widths = [];
    const push = (w) => { const n = Math.max(1, Math.round(w)); if (!widths.includes(n)) widths.push(n); };
    push(Math.min(sw, 800));
    if (sw > 800) push(Math.min(sw, 1600));
    if (sw <= 2400) push(sw);
    for (const w of widths) {
      const h = Math.max(1, Math.round(sh * (w / sw)));
      const text = fromImageData(draw(source, w, h), inversion || "attemptBoth");
      if (text) return text;
    }
    return null;
  }

  function loadImage(file) {
    return new Promise((resolve, reject) => {
      const url = URL.createObjectURL(file);
      const img = new Image();
      img.onload = () => { URL.revokeObjectURL(url); resolve(img); };
      img.onerror = () => { URL.revokeObjectURL(url); reject(new Error("image")); };
      img.src = url;
    });
  }

  async function decodeFile(file) {
    if (!file) return null;
    const img = await loadImage(file);
    if (typeof window.BarcodeDetector === "function") {
      try {
        const det = new window.BarcodeDetector({ formats: ["qr_code"] });
        const codes = await det.detect(img);
        const value = codes && codes[0] && codes[0].rawValue;
        if (value) return String(value);
      } catch { /* fall through to jsQR */ }
    }
    return decodeDrawable(img, "attemptBoth");
  }

  async function decodeVideo(video) {
    if (!video || video.readyState < 2) return null;
    await load();
    const sw = video.videoWidth;
    const sh = video.videoHeight;
    if (!sw || !sh) return null;
    const w = Math.max(1, Math.min(sw, 640));
    const h = Math.max(1, Math.round(sh * (w / sw)));
    return fromImageData(draw(video, w, h), "dontInvert");
  }

  async function decodeCanvas(canvas) {
    if (!canvas || !canvas.width || !canvas.height) return null;
    await load();
    const ctx = canvas.getContext("2d", { willReadFrequently: true });
    return fromImageData(ctx.getImageData(0, 0, canvas.width, canvas.height), "attemptBoth");
  }

  window.Qr = { load, decodeFile, decodeVideo, decodeCanvas };
})();
