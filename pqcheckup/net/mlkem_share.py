"""Real key shares for the "realistic client" probe (IMPLEMENTATION_PLAN §5.3, probe #15).

The realistic ClientHello carries a genuine X25519MLKEM768 share, exactly like a browser:
ML-KEM-768 encapsulation key (1184 bytes, FIPS 203) followed by an X25519 public key (32 bytes),
1216 bytes in total (RFC 10024 §4.1). A server that accepts it answers with a ServerHello whose
share is 1120 bytes (1088-byte ML-KEM ciphertext + 32-byte X25519 key).

The private halves are thrown away immediately: the probe stops at the ServerHello and never
derives a secret. pyca/cryptography's ``mlkem`` module is optional at runtime (older OpenSSL
builds lack ML-KEM); :func:`mlkem_available` lets the caller skip the probe gracefully.
"""

from __future__ import annotations

from functools import cache

from cryptography.hazmat.primitives.asymmetric import x25519

__all__ = [
    "MLKEM768_EK_LEN",
    "X25519MLKEM768",
    "X25519MLKEM768_CLIENT_SHARE_LEN",
    "X25519MLKEM768_SERVER_SHARE_LEN",
    "X25519_SHARE_LEN",
    "mlkem_available",
    "realistic_key_shares",
    "x25519_share",
    "x25519mlkem768_share",
]

X25519MLKEM768 = 0x11EC
X25519 = 0x001D
MLKEM768_EK_LEN = 1184
X25519_SHARE_LEN = 32
X25519MLKEM768_CLIENT_SHARE_LEN = MLKEM768_EK_LEN + X25519_SHARE_LEN  # 1216
X25519MLKEM768_SERVER_SHARE_LEN = 1088 + X25519_SHARE_LEN  # 1120


@cache
def mlkem_available() -> bool:
    """True when pyca/cryptography can generate an ML-KEM-768 key on this build."""
    try:
        from cryptography.hazmat.primitives.asymmetric import mlkem

        key = mlkem.MLKEM768PrivateKey.generate()
        return len(key.public_key().public_bytes_raw()) == MLKEM768_EK_LEN
    except Exception:  # ImportError, UnsupportedAlgorithm, missing symbols on old builds
        return False


def x25519_share() -> bytes:
    """A fresh X25519 public key (32 bytes)."""
    return x25519.X25519PrivateKey.generate().public_key().public_bytes_raw()


def x25519mlkem768_share() -> bytes:
    """ML-KEM-768 encapsulation key ‖ X25519 public key (1216 bytes, ML-KEM part first)."""
    from cryptography.hazmat.primitives.asymmetric import mlkem

    ek = mlkem.MLKEM768PrivateKey.generate().public_key().public_bytes_raw()
    share = ek + x25519_share()
    if len(share) != X25519MLKEM768_CLIENT_SHARE_LEN:
        raise ValueError(f"unexpected X25519MLKEM768 share length {len(share)}")
    return share


def realistic_key_shares() -> dict[int, bytes]:
    """Key shares a modern browser sends: X25519MLKEM768 and X25519."""
    return {X25519MLKEM768: x25519mlkem768_share(), X25519: x25519_share()}
