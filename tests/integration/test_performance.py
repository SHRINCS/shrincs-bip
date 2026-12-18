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
    seed = bytes(range(48))
    cases = (
      (shrincs.FXMSS_SHAPE_BALANCED, 5, (
        (0, bytes(32), b"", 0),
        (1, bytes(44), b"", 0),
        (2, bytes(45), b"", 1),
        (3, bytes(17), bytes(28), 1),
      )),
      (shrincs.FXMSS_SHAPE_UNBALANCED, 255, (
        (0, bytes(32), b"", 0),
        (63, bytes(32), b"", 0),
        (64, bytes(32), b"", 0),
        (255, bytes(32), b"", 0),
      )),
    )
    for shape, tree_depth, signatures in cases:
      keys = shrincs.shrincs_keygen(seed, bytes([shape, tree_depth]))
      assert not isinstance(keys, shrincs.Err), keys
      sk, pk = keys
      for state, message, ctx, extra_message_blocks in signatures:
        depth = tree_depth
        if shape == shrincs.FXMSS_SHAPE_UNBALANCED:
          depth = min(state + 1, tree_depth)
        with self.subTest(shape=shape, depth=depth, message=len(message), ctx=len(ctx)):
          sig = shrincs.shrincs_sign(message, ctx, sk, state, None)
          assert not isinstance(sig, shrincs.Err), sig
          self.assertEqual(sig[0], shrincs.FXMSS_HEIGHT - depth)
          counter = CountingSha256(pk[:16])
          with patch.object(shrincs, "sha256", counter):
            self.assertTrue(shrincs.shrincs_verify(message, sig, ctx, pk))
          # The model uses a 32-byte message and an empty context. With the
          # stateful preimage, 45 combined bytes add one SHA-256 block.
          expected = meta.STATEFUL.verify_compressions(depth) + extra_message_blocks
          self.assertEqual(counter.compressions, expected)
