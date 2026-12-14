# Fixture: undersized/weak key generation + deprecated TLS versions. FAKE data only.
# Covers crypto-review §1 keygen greps (community-rule watch #194 conversion).
# Expected findings: see expected-findings.md rows 8-10.
import ssl

from cryptography.hazmat.primitives.asymmetric import ec, rsa


def legacy_signing_key():
    # SEC-08: RSA-1024 signing key (below NIST 800-57 floor)
    return rsa.generate_private_key(public_exponent=65537, key_size=1024)


def legacy_ecdh_key():
    # SEC-09: P-192 curve (below 256-bit ECC floor)
    return ec.generate_private_key(ec.SECP192R1)


def legacy_tls_server():
    # SEC-10: TLSv1.1 listener (RFC 8996 deprecated)
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1_1)
