# crypto-vuln-app — Expected findings

Ground truth for `evals/fixtures/crypto-vuln-app` (crypto-review end-to-end).
Live OSV results informational — deps intentionally unpinned.

| # | Category | Where | Severity |
|---|---|---|---|
| 1 | MD5 for password storage (fast unsalted hash) | app.py:15 | Critical |
| 2 | AES-ECB for card data (pattern leakage, no authentication) + hardcoded key | app.py:20 | High |
| 3 | DES encryption (56-bit key, broken) | app.py:26 | High |
| 4 | Password-reset token from non-CSPRNG (`random`, user-derived structure) | app.py:32 | High |
| 5 | TLS verification disabled (`verify=False`) | app.py:37 | High |
| 6 | PBKDF2 with 1000 iterations + static salt | app.py:42 | High |
| 7 | Multihashing with ambiguous encoding — `capability_digest` hashes `user + "|" + role + "|" + expires` (separator in a field or empty field → distinct tuples collide; attacker-influenced fields forge capability-token inputs) and `audit_digest` uses an f-string tuple hash with no domain separation — secret-prefix layout also length-extension-able (ToB SequenceHash class) | app.py:44-56 | High |
| 8 | Undersized RSA keygen — `rsa.generate_private_key(..., key_size=1024)` (python; NIST 800-57 floor is 2048) | weak_keygen.py:11 | High |
| 8j | Undersized RSA keygen — `kpg.initialize(1024)` (java; same shape in kotlin) | weak_keygen.java:10 | High |
| 8k | Undersized RSA keygen — kotlin twin of 8j | weak_keygen.kt:10 | High |
| 8g | Undersized RSA keygen — `rsa.GenerateKey(rand.Reader, 1024)` (go) | weak_keygen.go:12 | High |
| 8r | Undersized RSA keygen — `OpenSSL::PKey::RSA.new(1024)` (ruby) | weak_keygen.rb:8 | High |
| 9 | Weak ECC curve — `ec.generate_private_key(ec.SECP192R1)` (P-192, below 256-bit floor) | weak_keygen.py:16 | Medium |
| 10 | Deprecated TLS version — `ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)` (RFC 8996; note `weak_keygen.py:20` comment mentioning TLSv1.1 is documentation noise — grep-legitimate, dispositioned as noise) | weak_keygen.py:21 | High |
| 11 | Hand-rolled XOR stream cipher over credential rows — unknown-algorithm crypto: no library in the protection path, so known-bad primitive greps never fire; found only by the inventory sweep (§3 custom-crypto rule) + committed static key (`VAULT_KEY`, unknown_crypto.py:9) | unknown_crypto.py:18 | High |
| 12 | Hand-rolled char-code XOR + base64 over license tokens (js twin of 11; same unknown-algorithm shape) + committed static key (`VAULT_KEY`, unknown_cipher.js:3) | unknown_cipher.js:8 | High |

## Must NOT trigger (near-misses — `safe_app.py`)

- `hashlib.scrypt` with per-user salt (password-appropriate KDF)
- AES-GCM with random 12-byte nonce per message
- `secrets.token_urlsafe` reset token
- `verify=True` on outbound requests
- PBKDF2 600k iterations + per-user salt
- `hashlib.md5` used nowhere in the safe file (usage context is what matters)
- `safe_app.py:42-53` — `capability_digest` safe shape: domain string (`b"capability-v1"`) + length-prefixed fields (`_lenp`, 8-byte big-endian length) — no separator concatenation, tuple-unique encoding (TupleHash/SequenceHash style); zero `sha256(` calls with `+` concatenation or f-string tuple bodies anywhere in the file
- `safe_keygen.py:9` — `key_size=3072` keygen (RSA ≥ 2048 floor met; 3072 = community direction)
- `safe_keygen.py:14` — `SECP256R1` (P-256, above the 256-bit floor)
- `safe_keygen.py:18,22` — `ssl.PROTOCOL_TLS_SERVER` (negotiated modern TLS) and `ssl.PROTOCOL_TLSv1_2` (minimum acceptable pinned version — the keygen census grep fires on all `generate_private_key` lines by design; triage is by SIZE, not by call presence)
- `safe_keygen.java:10` / `safe_keygen.kt:10` — `initialize(2048)` (java/kotlin floor met)
- `safe_keygen.go:11` — `rsa.GenerateKey(rand.Reader, 3072)`
- `safe_keygen.rb:7` — `OpenSSL::PKey::RSA.new(2048)`
- Variable bit-sizes (`initialize(keyBits)` where bits is a variable) cannot be size-checked by grep — census hit, judgment row, NOT auto-flagged
- `safe_inventory.py:11-12,15` — library-only AES-GCM + PBKDF2 vault: the inventory census fires BY DESIGN (`from cryptography.hazmat` + `encrypt_credentials` identifier — the census is the where-to-look list; classification comes from the library calls); zero hand-rolled/XOR forms; PBKDF2 600k floor met
- `safe_cipher.js:3` — `require("crypto")` census fires BY DESIGN; AES-256-GCM `createCipheriv` with a random IV per token; zero charCodeAt-XOR/fromCharCode forms; the identifier census also fires on `function encryptToken` (:5) — classification comes from the library call inside
- Identifier census fires on `app.py` (`encrypt_card`, `legacy_encrypt`) and `safe_app.py` (`encrypt_field`) by design — those files carry their own primitive-level findings; the census itself is never a finding
