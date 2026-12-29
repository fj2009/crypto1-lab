"""Port a Python de `lfsr_recovery32` de crapto1 (GPL-3.0, bla / Proxmark3).

Dado un flujo de 32 bits (ks2) y el valor de entrada que alimentó el LFSR
durante esos 32 relojes (`in`, 0 al cifrar {Ar}), devuelve todos los estados
Crypto1 (odd, even) compatibles. Son ~2^16 candidatos; con una segunda traza
se aísla la clave verdadera.
"""

from crypto1 import (
    FILTER,
    LF_POLY_EVEN,
    LF_POLY_ODD,
    MASK24,
    MASK32,
    bebit,
    parity32,
    swap_endian,
)


def _update_contrib(item: int, m1: int, m2: int) -> int:
    p = item >> 25
    p = (p << 1) | parity32(item & m1)
    p = (p << 1) | parity32(item & m2)
    return ((p << 24) | (item & MASK24)) & MASK32


def _extend_simple(tbl: list[int], bit: int) -> list[int]:
    out = []
    ap = out.append
    for s in tbl:
        s = (s << 1) & MASK32
        f0 = FILTER[s & 0xFFFFF]
        f1 = FILTER[(s | 1) & 0xFFFFF]
        if f0 ^ f1:
            ap(s | (f0 ^ bit))
        elif f0 == bit:
            ap(s)
            ap(s | 1)
    return out


def _extend_table(tbl: list[int], bit: int, m1: int, m2: int, in_mask: int) -> list[int]:
    inb = (in_mask << 24) & MASK32
    out = []
    ap = out.append
    for s in tbl:
        s = (s << 1) & MASK32
        f0 = FILTER[s & 0xFFFFF]
        f1 = FILTER[(s | 1) & 0xFFFFF]
        if f0 ^ f1:
            s |= f0 ^ bit
            ap(_update_contrib(s, m1, m2) ^ inb)
        elif f0 == bit:
            ap(_update_contrib(s, m1, m2) ^ inb)
            ap(_update_contrib(s | 1, m1, m2) ^ inb)
    return out


def _recover(o_tbl, oks, e_tbl, eks, rem, inb, res):
    if rem == -1:
        for e in e_tbl:
            e2 = (((e << 1) & MASK32) ^ parity32(e & LF_POLY_EVEN) ^ (1 if (inb & 4) else 0)) & MASK32
            for o in o_tbl:
                odd = e2 ^ parity32(o & LF_POLY_ODD)
                res.append((odd & MASK24, o & MASK24))
        return

    o = o_tbl
    e = e_tbl
    i = 0
    while i < 4:
        if rem == 0:
            rem = -1
            break
        rem -= 1
        oks >>= 1
        eks >>= 1
        inb >>= 2
        o = _extend_table(o, oks & 1, (LF_POLY_EVEN << 1) | 1, LF_POLY_ODD << 1, 0)
        if not o:
            return
        e = _extend_table(e, eks & 1, LF_POLY_ODD, (LF_POLY_EVEN << 1) | 1, inb & 3)
        if not e:
            return
        i += 1

    eb = {}
    for s in e:
        eb.setdefault((s >> 24) & 0xFF, []).append(s)
    ob = {}
    for s in o:
        ob.setdefault((s >> 24) & 0xFF, []).append(s)
    for k, obk in ob.items():
        ebk = eb.get(k)
        if ebk:
            _recover(obk, oks, ebk, eks, rem, inb, res)


def lfsr_recovery32(ks2: int, in_value: int = 0) -> list[tuple[int, int]]:
    ks2 &= MASK32
    oks = 0
    eks = 0
    for i in range(31, -1, -2):
        oks = (oks << 1) | bebit(ks2, i)
    for i in range(30, -1, -2):
        eks = (eks << 1) | bebit(ks2, i)

    o = [i for i in range((1 << 20) + 1) if FILTER[i & 0xFFFFF] == (oks & 1)]
    e = [i for i in range((1 << 20) + 1) if FILTER[i & 0xFFFFF] == (eks & 1)]
    for _ in range(4):
        oks >>= 1
        eks >>= 1
        o = _extend_simple(o, oks & 1)
        e = _extend_simple(e, eks & 1)

    inb = swap_endian(in_value & MASK32)
    res: list[tuple[int, int]] = []
    _recover(o, oks, e, eks, 11, (inb << 1) & MASK32, res)
    return res
