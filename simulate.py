"""Simulador de autenticaciones MIFARE Classic (tarjeta + lector) en memoria.

Genera trazas con la misma estructura que capturaría un lector real
(Nt, {Nr}, {Ar}, {At}) pero a partir de una clave conocida, sin hardware.
Modela:

- tarjeta con PRNG débil (Nt relacionado por el LFSR de 16 bits),
- tarjeta con nonces aleatorios y respuestas Ar/At aleatorias ("endurecida").

Con PRNG débil y Ar = suc^64(Nt), mfkey32v2/mfkey64 recuperan la clave.
Con Ar/At aleatorios, mfkey32v2 falla porque `ar_enc ^ suc^64(nt)` ya no es
el keystream de Ar.
"""

from dataclasses import dataclass
import random

from crypto1 import Crypto1, prng_successor
from mfkey import mfkey32v2 as _mfkey32v2, mfkey64 as _mfkey64
from nonces import weak_nonce


@dataclass(frozen=True)
class Trace:
    uid: int
    nt: int
    nr: int
    nr_enc: int
    ar: int
    ar_enc: int
    at: int
    at_enc: int
    hardened: bool = False


def make_trace(uid: int, key: int, *, rng: random.Random | None = None,
               nt: int | None = None, nr: int | None = None,
               hardened: bool = False, nonce_source: str = "weak") -> Trace:
    rng = rng or random.Random()
    if nt is None:
        if hardened or nonce_source == "random":
            nt = rng.getrandbits(32)
        else:
            nt = weak_nonce(rng.randrange(1, 1 << 16))
    if nr is None:
        nr = rng.getrandbits(32)

    s = Crypto1(key)
    s.word(uid ^ nt, 0)
    nr_enc = nr ^ s.word(nr, 0)

    if hardened:
        ar = rng.getrandbits(32)
        at = rng.getrandbits(32)
    else:
        ar = prng_successor(nt, 64)
        at = prng_successor(nt, 96)
    ar_enc = ar ^ s.word(0, 0)
    at_enc = at ^ s.word(0, 0)
    return Trace(uid, nt, nr, nr_enc, ar, ar_enc, at, at_enc, hardened)


def mfkey32_pair(t0: Trace, t1: Trace) -> int | None:
    return _mfkey32v2(t0.uid, t0.nt, t0.nr_enc, t0.ar_enc,
                      t1.nt, t1.nr_enc, t1.ar_enc)


def mfkey64_one(t: Trace) -> int | None:
    return _mfkey64(t.uid, t.nt, t.nr_enc, t.ar_enc, t.at_enc)


def make_pair(uid: int, key: int, *, hardened: bool = False,
              seed: int | None = None) -> tuple[Trace, Trace]:
    rng = random.Random(seed)
    return (make_trace(uid, key, rng=rng, hardened=hardened),
            make_trace(uid, key, rng=rng, hardened=hardened))
