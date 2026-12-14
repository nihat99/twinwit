"""BN254 scalar field helpers (the field Noir uses by default)."""

# BN254 scalar field modulus, written in hex.
P = 0x30644E72E131A029B85045B68181585D2833E84879B9709143E1F593F0000001
HALF = P // 2


def from_bytes(b: bytes) -> int:
    v = int.from_bytes(b, "big")
    if v >= P:
        raise ValueError("field element out of range")
    return v


def signed(v: int) -> int:
    """Small signed representative, so that -1 is printed and encoded as -1."""
    v %= P
    return v - P if v > HALF else v


def fmt(v: int) -> str:
    s = signed(v)
    if abs(s) < 1 << 64:
        return str(s)
    return hex(v % P)
