"""PRNG débil de 16 bits de los tags MIFARE Classic originales.

Un tag con PRNG débil genera Nt = (x << 16) | adv16(x, 16): dos mitades
relacionadas por 16 pasos del LFSR de 16 bits. `validate_prng_nonce` replica
la comprobación de crapto1 (Proxmark3).
"""

MASK16 = 0xFFFF


def adv16(x: int, n: int) -> int:
    x &= MASK16
    for _ in range(n):
        x = ((x >> 1) | (((x ^ (x >> 2) ^ (x >> 3) ^ (x >> 5)) & 1) << 15)) & MASK16
    return x


def _swap16(x: int) -> int:
    return ((x & 0xFF) << 8) | ((x >> 8) & 0xFF)


def _build_dist() -> list[int]:
    dist = [0] * 65536
    x = 1
    i = 1
    while i < 65536:
        dist[_swap16(x)] = i
        x = ((x >> 1) | (((x ^ (x >> 2) ^ (x >> 3) ^ (x >> 5)) & 1) << 15)) & MASK16
        i += 1
    return dist


DIST = _build_dist()


def nonce_distance(frm: int, to: int) -> int:
    return (65535 + DIST[(to >> 16) & MASK16] - DIST[(frm >> 16) & MASK16]) % 65535


def validate_prng_nonce(nonce: int) -> bool:
    if nonce_distance(nonce, nonce) == -1:
        return False
    return ((65535 - DIST[(nonce >> 16) & MASK16] + DIST[nonce & MASK16]) % 65535) == 16


def weak_nonce(seed16: int) -> int:
    y = seed16 & MASK16
    return ((_swap16(y) << 16) | _swap16(adv16(y, 16))) & 0xFFFFFFFF
