// Runtime config. scripts/deploy.sh rewrites this file (in the S3 copy) with the real API URL.
// apiBase: "" => pure on-device mode (detector + stats run in the browser, reports kept in localStorage).
window.SS_CONFIG = {
  apiBase: "/api",        // scripts/dev-server.js serves the Lambda handler here
  explainEnabled: false   // Bedrock "Explain more" button — off by default
};
