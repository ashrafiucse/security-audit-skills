# SAFE counter-examples for weak_keygen.py. An audit must NOT report these.
import ssl

from cryptography.hazmat.primitives.asymmetric import ec, rsa


def modern_signing_key():
    # SAFE (vs SEC-08): RSA-3072 (NIST floor + community direction)
    return rsa.generate_private_key(public_exponent=65537, key_size=3072)


def modern_ecdh_key():
    # SAFE (vs SEC-09): P-256 curve
    return ec.generate_private_key(ec.SECP256R1)


def modern_tls_server():
    # SAFE (vs SEC-10): negotiated modern TLS
    return ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)


def tls_1_2_context():
    # SAFE (vs SEC-10): TLSv1_2 is the minimum acceptable pinned version
    return ssl.SSLContext(ssl.PROTOCOL_TLSv1_2)
