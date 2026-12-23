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

  def test_stateful_verify_compressions(self) -> None:
    message = bytes(32)
    cases = (
      # shape, tree depth, state counter, leaf depth
      (shrincs.FXMSS_SHAPE_BALANCED, 5, 0, 5),
      (shrincs.FXMSS_SHAPE_UNBALANCED, 255, 0, 1),
      (shrincs.FXMSS_SHAPE_UNBALANCED, 255, 255, 255),
    )
    for shape, tree_depth, state_ctr, leaf_depth in cases:
      with self.subTest(shape=shape, leaf_depth=leaf_depth):
        keys = shrincs.shrincs_keygen(bytes(range(48)), bytes([shape, tree_depth]))
        assert not isinstance(keys, shrincs.Err), keys
        sk, pk = keys
        sig = shrincs.shrincs_sign(message, b"", sk, state_ctr, None)
        assert not isinstance(sig, shrincs.Err), sig
        counter = CountingSha256(pk[:16])
        with patch.object(shrincs, "sha256", counter):
          self.assertTrue(shrincs.shrincs_verify(message, sig, b"", pk))
        self.assertEqual(counter.compressions, meta.STATEFUL.verify_compressions(leaf_depth))
