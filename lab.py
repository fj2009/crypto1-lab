#!/usr/bin/env python3
"""CLI del laboratorio Crypto1: demos y ataques offline sobre trazas sintéticas.

Uso:
  python3 lab.py demo
  python3 lab.py mfkey32 <uid> <nt0> <nr0_enc> <ar0_enc> <nt1> <nr1_enc> <ar1_enc>
  python3 lab.py mfkey64 <uid> <nt> <nr_enc> <ar_enc> <at_enc>
  python3 lab.py sim <key> [--uid HEX] [--seed N] [--hardened] [--random-nonce]
"""

import argparse
import random
import sys
import time

from crypto1 import Crypto1, prng_successor
from mfkey import mfkey32v2, mfkey64
from nonces import DIST, adv16, validate_prng_nonce, weak_nonce
from simulate import make_pair, make_trace, mfkey32_pair, mfkey64_one


def h32(x: int) -> str:
    return f"{x:08x}"


def h48(x: int) -> str:
    return f"{x:012x}"


def cmd_mfkey32(a) -> int:
    t0 = time.time()
    key = mfkey32v2(a.uid, a.nt0, a.nr0, a.ar0, a.nt1, a.nr1, a.ar1)
    print(f"clave: {h48(key) if key is not None else 'no encontrada'} ({time.time() - t0:.2f}s)")
    return 0 if key is not None else 1


def cmd_mfkey64(a) -> int:
    t0 = time.time()
    key = mfkey64(a.uid, a.nt, a.nr, a.ar, a.at)
    print(f"clave: {h48(key) if key is not None else 'no encontrada'} ({time.time() - t0:.2f}s)")
    return 0 if key is not None else 1


def cmd_sim(a) -> int:
    rng = random.Random(a.seed)
    t = make_trace(a.uid, a.key, rng=rng, hardened=a.hardened,
                   nonce_source="random" if a.random_nonce else "weak")
    print(f"uid    = {h32(t.uid)}")
    print(f"nt     = {h32(t.nt)}  (débil={validate_prng_nonce(t.nt)})")
    print(f"nr_enc = {h32(t.nr_enc)}")
    print(f"ar_enc = {h32(t.ar_enc)}")
    print(f"at_enc = {h32(t.at_enc)}")
    if a.hardened:
        print("tarjeta endurecida: Ar/At aleatorios (mfkey32v2 no aplica)")
    return 0


def cmd_demo(_a) -> int:
    print("== 1. Primitivas Crypto1: vector ChameleonUltra ==")
    uid, nt, nr, key = 0x65535D33, 0xBE2B7B5D, 0x0B4271BA, 0x974C262B9278
    s = Crypto1(key)
    ks0 = s.word(uid ^ nt, 0)
    ks1 = s.word(nr, 0)
    ar = prng_successor(nt, 64)
    ks2 = s.word(0, 0)
    print(f"ks0={h32(ks0)} ks1={h32(ks1)} nr_enc={h32(nr ^ ks1)} "
          f"ar={h32(ar)} ks2={h32(ks2)} ar_enc={h32(ar ^ ks2)}")
    ok = (ks0 == 0xAC93C1A4 and ks1 == 0xBAA3C92B and (nr ^ ks1) == 0xB1E1B891
          and ar == 0xF0928568 and ks2 == 0xDC652720 and (ar ^ ks2) == 0x2CF7A248)
    print(f"vector C: {'OK' if ok else 'FALLO'}")

    print("\n== 2. mfkey32v2: dos trazas {Nr},{Ar} con la misma clave ==")
    uid, key = 0x2A234F80, 0xA0A1A2A3A4A5
    t0, t1 = make_pair(uid, key, seed=7)
    print(f"uid={h32(uid)} clave real={h48(key)}")
    print(f"traza 0: nt={h32(t0.nt)} nr_enc={h32(t0.nr_enc)} ar_enc={h32(t0.ar_enc)}")
    print(f"traza 1: nt={h32(t1.nt)} nr_enc={h32(t1.nr_enc)} ar_enc={h32(t1.ar_enc)}")
    ini = time.time()
    rec = mfkey32_pair(t0, t1)
    print(f"clave recuperada: {h48(rec) if rec is not None else 'no encontrada'} "
          f"({time.time() - ini:.2f}s) -> {'OK' if rec == key else 'FALLO'}")

    print("\n== 3. mfkey64: una traza completa (Nt,{Nr},{Ar},{At}) ==")
    ini = time.time()
    rec64 = mfkey64_one(t0)
    print(f"clave recuperada: {h48(rec64) if rec64 is not None else 'no encontrada'} "
          f"({time.time() - ini:.2f}s) -> {'OK' if rec64 == key else 'FALLO'}")

    print("\n== 4. PRNG débil vs nonce aleatorio ==")
    rng = random.Random(1)
    sample = [weak_nonce(rng.randrange(1, 1 << 16)) for _ in range(5)]
    print("nonces débiles generados (mitad baja = adv16(mitad alta, 16)):")
    for n in sample:
        steps = (DIST[n & 0xFFFF] - DIST[n >> 16]) % 65535
        print(f"  {h32(n)} débil={validate_prng_nonce(n)} pasos_entre_mitades={steps}")
    random_hits = sum(validate_prng_nonce(rng.getrandbits(32)) for _ in range(20000))
    print(f"20000 nonces aleatorios que pasan el filtro: {random_hits} (~1/65535 esperado)")
    print(f"adv16(0x1234,16)={adv16(0x1234, 16):04x}")

    print("\n== 5. Tarjeta endurecida (Ar/At aleatorios): mfkey32v2 no aplica ==")
    h0, h1 = make_pair(uid, key, hardened=True, seed=7)
    print(f"ar0_enc ^ suc^64(nt0) = {h32(h0.ar_enc ^ prng_successor(h0.nt, 64))} "
          "(ya no es un keystream coherente)")
    ini = time.time()
    rec_h = mfkey32_pair(h0, h1)
    print(f"clave recuperada: {h48(rec_h) if rec_h is not None else 'no encontrada'} "
          f"({time.time() - ini:.2f}s) -> {'FALLO esperado' if rec_h != key else 'inesperado'}")

    print("\n== 6. Por qué no se implementa hardnested aquí ==")
    print("Con PRNG endurecido y Ar/At aleatorios hace falta la variante hardnested")
    print("(Meijer & Verdult, CCS 2015): requiere una clave conocida, ~1600-2200")
    print("trazas con fuga de paridad y una búsqueda de 2^30-2^40 estados en C")
    print("bitsliced; no es viable en Python puro y queda fuera del alcance del lab.")
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(description="Laboratorio Crypto1 sobre trazas sintéticas")
    sub = p.add_subparsers(dest="cmd", required=True)

    d = sub.add_parser("demo", help="ejecuta todos los experimentos sintéticos")
    d.set_defaults(fn=cmd_demo)

    a = sub.add_parser("mfkey32", help="recupera clave con dos trazas {Nr},{Ar}")
    for name in ("uid", "nt0", "nr0", "ar0", "nt1", "nr1", "ar1"):
        a.add_argument(name, type=lambda x: int(x, 16))
    a.set_defaults(fn=cmd_mfkey32)

    b = sub.add_parser("mfkey64", help="recupera clave con una traza completa")
    for name in ("uid", "nt", "nr", "ar", "at"):
        b.add_argument(name, type=lambda x: int(x, 16))
    b.set_defaults(fn=cmd_mfkey64)

    c = sub.add_parser("sim", help="genera una traza sintética a partir de una clave")
    c.add_argument("key", type=lambda x: int(x, 16))
    c.add_argument("--uid", type=lambda x: int(x, 16), default=0x2A234F80)
    c.add_argument("--seed", type=int, default=1)
    c.add_argument("--hardened", action="store_true")
    c.add_argument("--random-nonce", action="store_true")
    c.set_defaults(fn=cmd_sim)

    args = p.parse_args(argv)
    return args.fn(args)


if __name__ == "__main__":
    sys.exit(main())
