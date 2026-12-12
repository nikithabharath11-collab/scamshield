/*
 * Screenshot -> text, fully in the browser with tesseract.js (WebAssembly OCR).
 * No server, no AWS cost: the library and language data load from a public CDN only when
 * the user picks a screenshot. English is always included, plus the current UI language.
 */
(function () {
  const SRC = "https://cdn.jsdelivr.net/npm/tesseract.js@5.1.1/dist/tesseract.min.js";
  const LANG = { en: "eng", hi: "eng+hin", kn: "eng+kan", ta: "eng+tam" };
  let loading = null;
  function load() {
    if (window.Tesseract) return Promise.resolve(window.Tesseract);
    if (!loading) loading = new Promise((ok, fail) => {
      const s = document.createElement("script"); s.src = SRC; s.async = true; s.crossOrigin = "anonymous";
      s.onload = () => ok(window.Tesseract); s.onerror = () => { loading = null; fail(new Error("ocr-load")); };
      document.head.appendChild(s);
    });
    return loading;
  }
  window.Ocr = {
    async read(file, lang, onProgress) {
      if (!file || !/^image\//.test(file.type || "image/")) throw new Error("not-image");
      const T = await load();
      // workerBlobURL keeps the worker on a blob: URL (CSP worker-src). The worker,
      // WASM core, and language data are fetched from cdn.jsdelivr.net (CSP connect-src).
      const worker = await T.createWorker(LANG[lang] || "eng", 1, {
        workerBlobURL: true,
        logger: (m) => { if (m.status === "recognizing text" && onProgress) onProgress(m.progress || 0); },
      });
      try { const { data } = await worker.recognize(file); return (data && data.text || "").replace(/[ \t]+\n/g, "\n").trim(); }
      finally { await worker.terminate(); }
    },
  };
})();
