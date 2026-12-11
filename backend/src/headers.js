/*
 * Security headers for HTML and API responses.
 * camera and microphone stay allowed on this origin so a QR scan or voice feature can run.
 * style-src 'unsafe-inline' is required for the result meter and highlight markup.
 * cdn.jsdelivr.net is tesseract.js (screenshot OCR), loaded only after the user picks an image.
 */
const CSP = [
  "default-src 'self'",
  "base-uri 'self'",
  "object-src 'none'",
  "frame-ancestors 'none'",
  "form-action 'self'",
  "script-src 'self' https://cdn.jsdelivr.net 'wasm-unsafe-eval'",
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self' data:",
  "connect-src 'self' https: data: blob:",
  "worker-src 'self' blob: https://cdn.jsdelivr.net",
  "media-src 'self' blob:",
].join("; ");

const SECURITY_HEADERS = {
  "x-frame-options": "DENY",
  "strict-transport-security": "max-age=63072000; includeSubDomains",
  "permissions-policy": "camera=(self), microphone=(self), geolocation=()",
  "content-security-policy": CSP,
  "x-content-type-options": "nosniff",
  "referrer-policy": "strict-origin-when-cross-origin",
};

function withSecurity(headers, opts) {
  const out = Object.assign({}, SECURITY_HEADERS, headers || {});
  if (opts && opts.hsts === false) delete out["strict-transport-security"];
  return out;
}

module.exports = { CSP, SECURITY_HEADERS, withSecurity };
