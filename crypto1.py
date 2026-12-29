"""Núcleo de Crypto1 (MIFARE Classic) para el laboratorio.

Implementación independiente en Python de las primitivas públicas descritas en
Nohl & Plötz (2007), Garcia et al. (2008) y Courtois et al. (2008), equivalente
a `crapto1` (Proxmark3): LFSR de 48 bits en dos registros de 24 (odd/even),
función de filtro no lineal, generador de flujo, rollback y PRNG débil de 16
bits. Solo para trazas sintéticas de laboratorio.
"""

LF_POLY_ODD = 0x29CE5C
LF_POLY_EVEN = 0x870804
MASK24 = 0xFFFFFF
MASK32 = 0xFFFFFFFF


def parity32(x: int) -> int:
    return x.bit_count() & 1


def bebit(x: int, n: int) -> int:
    return (x >> (n ^ 24)) & 1


def _filter_raw(x: int) -> int:
    f = (0xF22C0 >> (x & 0xF)) & 16
    f |= (0x6C9C0 >> ((x >> 4) & 0xF)) & 8
    f |= (0x3C8B0 >> ((x >> 8) & 0xF)) & 4
    f |= (0x1E458 >> ((x >> 12) & 0xF)) & 2
    f |= (0x0D938 >> ((x >> 16) & 0xF)) & 1
    return (0xEC57E80A >> f) & 1


FILTER = bytearray(_filter_raw(i) for i in range(1 << 20))


def filter_bit(odd_or_state: int) -> int:
    return FILTER[odd_or_state & 0xFFFFF]


def swap_endian(x: int) -> int:
    x &= MASK32
    x = ((x >> 8) & 0x00FF00FF) | ((x & 0x00FF00FF) << 8)
    return ((x >> 16) | (x << 16)) & MASK32


def prng_successor(x: int, n: int) -> int:
    """Avanza n relojes el PRNG LFSR de 16 bits (crapto1)."""
    x = swap_endian(x)
    for _ in range(n):
        x = ((x >> 1) | (((x >> 16) ^ (x >> 18) ^ (x >> 19) ^ (x >> 21)) & 1) << 31) & MASK32
    return swap_endian(x)


def prng_advance16(x: int, n: int) -> int:
    """LFSR de 16 bits del PRNG débil (xorshift), n pasos."""
    x &= 0xFFFF
    for _ in range(n):
        x = ((x >> 1) | (((x ^ (x >> 2) ^ (x >> 3) ^ (x >> 5)) & 1) << 15)) & 0xFFFF
    return x


class Crypto1:
    __slots__ = ("odd", "even")

    def __init__(self, key: int = 0, *, odd: int = 0, even: int = 0, from_regs: bool = False):
        if from_regs:
            self.odd = odd & MASK24
            self.even = even & MASK24
        else:
            self.init(key)

    def init(self, key: int) -> None:
        key &= (1 << 48) - 1
        self.odd = 0
        self.even = 0
        for i in range(47, 0, -2):
            self.odd = ((self.odd << 1) | ((key >> ((i - 1) ^ 7)) & 1)) & MASK24
            self.even = ((self.even << 1) | ((key >> (i ^ 7)) & 1)) & MASK24

    def get_lfsr(self) -> int:
        lfsr = 0
        for i in range(23, -1, -1):
            lfsr = (lfsr << 1) | ((self.odd >> (i ^ 3)) & 1)
            lfsr = (lfsr << 1) | ((self.even >> (i ^ 3)) & 1)
        return lfsr

    def bit(self, in_bit: int, is_encrypted: int = 0) -> int:
        ret = FILTER[self.odd & 0xFFFFF]
        feedin = (ret & 1 if is_encrypted else 0) ^ (in_bit & 1)
        feedin ^= LF_POLY_ODD & self.odd
        feedin ^= LF_POLY_EVEN & self.even
        self.even = ((self.even << 1) | parity32(feedin)) & MASK24
        t = self.odd
        self.odd = self.even
        self.even = t
        return ret

    def word(self, value: int, is_encrypted: int = 0) -> int:
        ret = 0
        for i in range(32):
            b = bebit(value, i)
            ret |= self.bit(b, is_encrypted) << (i ^ 24)
        return ret

    def byte(self, value: int, is_encrypted: int = 0) -> int:
        ret = 0
        for i in range(8):
            ret |= self.bit((value >> i) & 1, is_encrypted) << i
        return ret

    def rollback_bit(self, in_bit: int, fb: int) -> int:
        self.odd &= MASK24
        self.odd, self.even = self.even, self.odd
        out = self.even & 1
        self.even >>= 1
        out ^= LF_POLY_EVEN & self.even
        out ^= LF_POLY_ODD & self.odd
        out ^= in_bit & 1
        ret = FILTER[self.odd & 0xFFFFF]
        out ^= ret & (fb & 1)
        self.even |= parity32(out) << 23
        return ret

    def rollback_word(self, value: int, fb: int) -> int:
        ret = 0
        for i in range(31, -1, -1):
            r = self.rollback_bit(bebit(value, i), fb)
            ret |= r << (i ^ 24)
        return ret
