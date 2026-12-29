import os
import random
import sys
import unittest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from crypto1 import Crypto1, prng_successor
from mfkey import mfkey32v2, mfkey64
from nonces import adv16, nonce_distance, validate_prng_nonce, weak_nonce
from simulate import make_pair, make_trace, mfkey32_pair, mfkey64_one


class TestCrypto1(unittest.TestCase):
    def test_chameleon_vector(self):
        uid, nt, nr, key = 0x65535D33, 0xBE2B7B5D, 0x0B4271BA, 0x974C262B9278
        s = Crypto1(key)
        self.assertEqual(s.get_lfsr(), key)
        self.assertEqual(s.word(uid ^ nt, 0), 0xAC93C1A4)
        ks1 = s.word(nr, 0)
        self.assertEqual(ks1, 0xBAA3C92B)
        self.assertEqual(nr ^ ks1, 0xB1E1B891)
        ar = prng_successor(nt, 64)
        self.assertEqual(ar, 0xF0928568)
        ks2 = s.word(0, 0)
        self.assertEqual(ks2, 0xDC652720)
        self.assertEqual(ar ^ ks2, 0x2CF7A248)
        self.assertEqual(s.word(0, 0), 0xC6F4A093)
        self.assertEqual(prng_successor(0x2C198BE4, 64), 0xCC14C013)

    def test_rollback_roundtrip(self):
        uid, nt, nr, key = 0x65535D33, 0xBE2B7B5D, 0x0B4271BA, 0x974C262B9278
        s = Crypto1(key)
        s.word(uid ^ nt, 0)
        nr_enc = nr ^ s.word(nr, 0)
        s.word(0, 0)
        s.word(0, 0)
        self.assertEqual(s.rollback_word(0, 0), 0xC6F4A093)
        self.assertEqual(s.rollback_word(0, 0), 0xDC652720)
        self.assertEqual(s.rollback_word(nr_enc, 1), 0xBAA3C92B)
        self.assertEqual(s.rollback_word(uid ^ nt, 0), 0xAC93C1A4)
        self.assertEqual(s.get_lfsr(), key)


class TestNonces(unittest.TestCase):
    def test_weak_nonce_relation(self):
        for seed in (1, 0x1234, 0xABCD, 0xFFFF):
            n = weak_nonce(seed)
            self.assertTrue(validate_prng_nonce(n))
            hi = n >> 16
            lo = n & 0xFFFF
            self.assertEqual(((hi & 0xFF) << 8) | (hi >> 8), seed)
            self.assertEqual(((lo & 0xFF) << 8) | (lo >> 8), adv16(seed, 16))
        for seed, k in ((1, 1), (0x1234, 37), (0xABCD, 500)):
            n1 = weak_nonce(seed)
            n2 = weak_nonce(adv16(seed, k))
            self.assertEqual(nonce_distance(n1, n2), k)

    def test_random_nonce_mostly_rejected(self):
        rng = random.Random(123)
        hits = sum(validate_prng_nonce(rng.getrandbits(32)) for _ in range(1000))
        self.assertLessEqual(hits, 1)


class TestAttacks(unittest.TestCase):
    UID = 0x2A234F80
    KEY = 0xA0A1A2A3A4A5

    def test_mfkey32v2_readme_vector(self):
        key = mfkey32v2(0x2A234F80, 0x240BD022, 0xAD2E1687, 0x57E6F7E4,
                        0x18A4BD3E, 0xACCC1A23, 0x6F10E401)
        self.assertEqual(key, self.KEY)

    def test_mfkey32v2_synthetic(self):
        t0, t1 = make_pair(self.UID, self.KEY, seed=7)
        self.assertEqual(mfkey32_pair(t0, t1), self.KEY)

    def test_mfkey64_synthetic(self):
        rng = random.Random(7)
        t = make_trace(self.UID, self.KEY, rng=rng)
        self.assertEqual(mfkey64_one(t), self.KEY)

    def test_mfkey64_chameleon(self):
        uid, nt, nr, key = 0x65535D33, 0xBE2B7B5D, 0x0B4271BA, 0x974C262B9278
        t = make_trace(uid, key, nt=nt, nr=nr, nonce_source="random")
        self.assertEqual(mfkey64(uid, t.nt, t.nr_enc, t.ar_enc, t.at_enc), key)

    def test_hardened_ar_fails(self):
        t0, t1 = make_pair(self.UID, self.KEY, hardened=True, seed=7)
        self.assertNotEqual(mfkey32_pair(t0, t1), self.KEY)


if __name__ == "__main__":
    unittest.main()
