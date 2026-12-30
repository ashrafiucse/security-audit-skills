// License-token protection for the legacy plugin loader — Node crypto only.
// AES-256-GCM with a random IV per token; key supplied by the caller.
const crypto = require("crypto");

function encryptToken(token, key) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const enc = Buffer.concat([cipher.update(token, "utf8"), cipher.final()]);
  return Buffer.concat([iv, cipher.getAuthTag(), enc]).toString("base64");
}

module.exports = { encryptToken };
