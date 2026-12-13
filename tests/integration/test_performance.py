import hashlib
import unittest
from unittest.mock import patch

from impl import meta, shrincs


class CountingSha256:
  """Count SHA-256 blocks after the one-time padded pk_seed setup."""

  def __init__(self, pk_seed: bytes) -> None:
    self.prefix = pk_seed + bytes(48)
    self.midstate = hashlib.sha256(self.prefix)
    self.compressions = 0

  def __call__(self, message: bytes) -> bytes:
    if message.startswith(self.prefix):
      state = self.midstate.copy()
      message = message[64:]
    else:
      # Message hashes do not start with the padded public seed.
      state = hashlib.sha256()
    # Include the padding marker and eight-byte length, then round up.
    self.compressions += (len(message) + 9 + 63) // 64
    state.update(message)
    return state.digest()


class PerformanceTest(unittest.TestCase):
  def test_keygen_compressions(self) -> None:
    seed = bytes(range(48))
    cases = (
      (shrincs.FXMSS_SHAPE_BALANCED, 5, meta.BXMSS_5_KEYGEN_COMPRESSIONS),
      (shrincs.FXMSS_SHAPE_UNBALANCED, 255, meta.UXMSS_255_KEYGEN_COMPRESSIONS),
    )
    for shape, depth, expected in cases:
      with self.subTest(shape=shape, depth=depth):
        counter = CountingSha256(seed[32:])
        with patch.object(shrincs, "sha256", counter):
          keys = shrincs.shrincs_keygen(seed, bytes([shape, depth]))
        self.assertNotIsInstance(keys, shrincs.Err)
        self.assertEqual(counter.compressions, expected)
