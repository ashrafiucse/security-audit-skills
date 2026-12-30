// License-token obfuscation for the legacy plugin loader.
// Hand-rolled char-code XOR + base64 — no crypto library involved.
const VAULT_KEY = "plugin-key-static-2026";

function encryptToken(token) {
  let out = "";
  for (let i = 0; i < token.length; i++) {
    out += String.fromCharCode(token.charCodeAt(i) ^ VAULT_KEY.charCodeAt(i % VAULT_KEY.length));
  }
  return Buffer.from(out, "latin1").toString("base64");
}

module.exports = { encryptToken };
