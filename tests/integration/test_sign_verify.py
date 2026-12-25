# Integration tests for the highest-level SHRINCS APIs.

import unittest
from typing import Optional
from unittest.mock import patch

from impl import meta
from impl.shrincs import (
  BXMSS_MAX_DEPTH, Err, FXMSS_HEIGHT, FXMSS_SHAPE_BALANCED, FXMSS_SHAPE_UNBALANCED,
  InvalidFxmssStructure, Result,
  SHRINCS_SL_SIGNATURE_SIZE, WotsCGrindExhausted, shrincs_keygen,
  shrincs_pubkey_from_seckey, shrincs_sign, shrincs_sf_leaf_select, shrincs_verify,
  wots_c_grind_to_constant_sum, wots_c_map_digest,
)


MESSAGE = b"foobar!"
LONG_MESSAGE = 128 * bytes.fromhex(
  "75331f83f2af5d6f53d5e7b4961d17c0"
  "ffafebcecaa6330048ca66936af59eaa"
  "258b6234e3415278d3d5660f3b7de1b5"
  "9149f690ec0ca33e52b39c0734e198f9"
  "1d84fa84fd268e6f0e214df21070ff80"
  "5091d4497987d78ecd7865659e874dfe"
  "29a25b49110bf0b26f4a300f39073386"
  "bc4c7e8d608614d06e21c96ebede8c2e"
)

# Fixed 48-byte seeds. Arbitrary.
SEED1 = bytes.fromhex(
  "ef862b9fa7e16b7e3b8ec18c1a8ce841"
  "00c61a8671657bf28c6588d33122c62e"
  "fa26824bc71423763fd09a9efbc5ba1a"
)
SEED2 = bytes.fromhex(
  "71d12b94c630d48c0c9aba6e5d58e80e"
  "4ccd274030f3b6212548b737697e37eb"
  "c917bbaee87a36ccaa4ca1e096050b92"
)

# Tree structures beyond the shapes and the depth limits
# supported by the reference signer code.
REFUSED_STRUCTURES = [
  bytes([shape, 3]) for shape in range(2, 256)
] + [
  bytes([FXMSS_SHAPE_BALANCED, BXMSS_MAX_DEPTH + 1]),
  bytes([FXMSS_SHAPE_UNBALANCED, 0]),
  bytes([FXMSS_SHAPE_BALANCED, 0]),
]

def flip_bit(data: bytes, index: int) -> bytes:
  """
  Return a copy of `data` with the bit at index `index` flipped, counting bits
  from the most significant bit of the first byte.
  """
  mutated = bytearray(data)
  mutated[index // 8] ^= 0x80 >> (index % 8)
  return bytes(mutated)


def stateful_signature_size(sf_structure: bytes, state_ctr: int) -> int:
  leaf = shrincs_sf_leaf_select(sf_structure, state_ctr)
  assert leaf is not None
  leaf_depth = FXMSS_HEIGHT - leaf[1]
  return meta.STATEFUL.signature_size(leaf_depth)


def with_structure(seckey: bytes, sf_structure: bytes) -> bytes:
  """
  Return a copy of `seckey` with its embedded FXMSS tree structure replaced.
  """
  return seckey[:64] + sf_structure + seckey[66:]


class KeygenTest(unittest.TestCase):
  # Depth 1, where UXMSS and BXMSS shapes produce the same leaf positions, but
  # must still yield different keys thanks to domain separation.
  def test_distinct_structures_give_distinct_keys(self):
    structures = (
      bytes([FXMSS_SHAPE_UNBALANCED, 1]),
      bytes([FXMSS_SHAPE_UNBALANCED, 2]),
      bytes([FXMSS_SHAPE_UNBALANCED, 3]),
      bytes([FXMSS_SHAPE_UNBALANCED, 16]),
      bytes([FXMSS_SHAPE_UNBALANCED, 255]),
      bytes([FXMSS_SHAPE_BALANCED, 1]),
      bytes([FXMSS_SHAPE_BALANCED, 2]),
      bytes([FXMSS_SHAPE_BALANCED, 3]),
      bytes([FXMSS_SHAPE_BALANCED, 4]),
    )
    keys: list[tuple[bytes, bytes]] = []
    for structure in structures:
      keypair = shrincs_keygen(SEED1, structure)
      assert not isinstance(keypair, Err), keypair
      keys.append(keypair)

    # Compare each unordered pair of keys once.
    for i in range(len(keys)):
      sk_a, pk_a = keys[i]
      for j in range(i + 1, len(keys)):
        sk_b, pk_b = keys[j]
        with self.subTest(a=structures[i].hex(), b=structures[j].hex()):
          self.assertNotEqual(sk_a, sk_b)
          self.assertNotEqual(pk_a, pk_b)

  def test_distinct_seeds_give_distinct_keys(self):
    structure = bytes([FXMSS_SHAPE_UNBALANCED, 2])
    keypair_a = shrincs_keygen(SEED1, structure)
    assert not isinstance(keypair_a, Err), keypair_a
    sk_a, pk_a = keypair_a

    keypair_b = shrincs_keygen(SEED2, structure)
    assert not isinstance(keypair_b, Err), keypair_b
    sk_b, pk_b = keypair_b
    self.assertNotEqual(pk_a, pk_b)
    self.assertNotEqual(sk_a, sk_b)

  def test_keygen_lengths_and_pubkey_extraction(self):
    keypair = shrincs_keygen(SEED1, bytes([FXMSS_SHAPE_BALANCED, 2]))
    assert not isinstance(keypair, Err), keypair
    sk, pk = keypair
    self.assertEqual(len(sk), 82)
    self.assertEqual(len(pk), 48)
    self.assertEqual(shrincs_pubkey_from_seckey(sk), pk)

  # Key generation rejects unsupported structures.
  def test_keygen_refuses_unsupported_structure(self):
    for structure in REFUSED_STRUCTURES:
      with self.subTest(sf_structure=structure.hex()):
        self.assertEqual(
          shrincs_keygen(SEED1, structure),
          Err(InvalidFxmssStructure()),
        )


class ExclusiveOwnershipTest(unittest.TestCase):
  # Generate two keypairs with the same sk_seed but distinct stateful structures.
  # The stateful roots differ while the stateless roots match. A stateless
  # signature from either key must be bound to its own key's sf_root - no
  # cross-key replay attacks.
  def test_stateless_signatures_are_bound_to_their_own_pubkey(self):
    keypair_a = shrincs_keygen(SEED1, bytes([FXMSS_SHAPE_UNBALANCED, 3]))
    assert not isinstance(keypair_a, Err), keypair_a
    sk_a, pk_a = keypair_a

    keypair_b = shrincs_keygen(SEED1, bytes([FXMSS_SHAPE_BALANCED, 3]))
    assert not isinstance(keypair_b, Err), keypair_b
    sk_b, pk_b = keypair_b

    self.assertEqual(pk_a[16:32], pk_b[16:32])    # same stateless root
    self.assertNotEqual(pk_a[32:48], pk_b[32:48]) # different stateful root

    sl_sig_a = shrincs_sign(MESSAGE, b"", sk_a, None, None)
    assert not isinstance(sl_sig_a, Err), sl_sig_a

    sl_sig_b = shrincs_sign(MESSAGE, b"", sk_b, None, None)
    assert not isinstance(sl_sig_b, Err), sl_sig_b

    # Correct pubkeys
    self.assertTrue(shrincs_verify(MESSAGE, sl_sig_a, b"", pk_a))
    self.assertTrue(shrincs_verify(MESSAGE, sl_sig_b, b"", pk_b))

    # Swapped pubkeys
    self.assertFalse(shrincs_verify(MESSAGE, sl_sig_a, b"", pk_b))
    self.assertFalse(shrincs_verify(MESSAGE, sl_sig_b, b"", pk_a))

  # A single key's signatures must bind to both complementary roots: changing
  # sf_root rejects the stateless signature, and changing sl_root rejects the
  # stateful one.
  def test_signatures_are_bound_to_both_pubkey_roots(self):
    keypair = shrincs_keygen(SEED1, bytes([FXMSS_SHAPE_UNBALANCED, 3]))
    assert not isinstance(keypair, Err), keypair
    sk, pk = keypair

    sf_sig = shrincs_sign(MESSAGE, b"", sk, 0, None)
    assert not isinstance(sf_sig, Err), sf_sig

    sl_sig = shrincs_sign(MESSAGE, b"", sk, None, None)
    assert not isinstance(sl_sig, Err), sl_sig

    # Correct pubkey
    self.assertTrue(shrincs_verify(MESSAGE, sf_sig, b"", pk))
    self.assertTrue(shrincs_verify(MESSAGE, sl_sig, b"", pk))

    # Mutated sf_root
    self.assertFalse(shrincs_verify(MESSAGE, sl_sig, b"", flip_bit(pk, 8 * 40 + 3)))

    # Mutated sl_root
    self.assertFalse(shrincs_verify(MESSAGE, sf_sig, b"", flip_bit(pk, 8 * 24 + 2)))


class StatefulSigningTest(unittest.TestCase):
  # Exhaust the stateful signature budget of both tree shapes. Parameters:
  # 17 stateful signatures for an unbalanced tree of depth 16,
  # 16 for a balanced tree of depth 4.
  STRUCTURES = [
    (bytes([FXMSS_SHAPE_UNBALANCED, 16]), 17),
    (bytes([FXMSS_SHAPE_BALANCED, 4]), 16),
  ]

  # Exhaust each stateful budget, then check that the next counter produces a
  # verifiable stateless signature.
  def test_all_stateful_signatures_verify(self):
    for sf_structure, signature_count in self.STRUCTURES:
      with self.subTest(sf_structure=sf_structure.hex()):
        keypair = shrincs_keygen(SEED1, sf_structure)
        assert not isinstance(keypair, Err), keypair
        sk, pk = keypair

        for state_ctr in range(signature_count):
          with self.subTest(state_ctr=state_ctr):
            sig = shrincs_sign(MESSAGE, b"", sk, state_ctr, None)
            assert not isinstance(sig, Err), sig
            self.assertTrue(shrincs_verify(MESSAGE, sig, b"", pk))
            self.assertEqual(len(sig), stateful_signature_size(sf_structure, state_ctr))
            # The stateful path ignores opt_rand.
            self.assertEqual(shrincs_sign(MESSAGE, b"", sk, state_ctr, b"\x01" * 16), sig)

        # Exceeding the stateful budget automatically returns a stateless sig.
        with self.subTest(state_ctr=signature_count):
          sig = shrincs_sign(MESSAGE, b"", sk, signature_count, None)
          assert not isinstance(sig, Err), sig
          self.assertEqual(len(sig), SHRINCS_SL_SIGNATURE_SIZE)
          self.assertTrue(shrincs_verify(MESSAGE, sig, b"", pk))

  def test_grinding_exhaustion_reaches_signer(self):
    keys = shrincs_keygen(SEED1, bytes([FXMSS_SHAPE_UNBALANCED, 1]))
    assert not isinstance(keys, Err), keys
    sk, _ = keys

    with patch("impl.shrincs.wots_c_map_digest", lambda *_: None):
      result = shrincs_sign(MESSAGE, b"", sk, 0, None)
    self.assertEqual(result, Err(WotsCGrindExhausted()))

  # The verifier accepts any constant-sum counter. Signers must still use the lowest one.
  def test_alternative_grinding_counter_gives_valid_stateful_signature(self):
    keypair = shrincs_keygen(SEED1, bytes([FXMSS_SHAPE_UNBALANCED, 3]))
    assert not isinstance(keypair, Err), keypair
    sk, pk = keypair

    def grind_from_high_counter(
      pk_seed: bytes,
      digest: bytes,
      node_height: int,
      node_index: int,
    ) -> Result[tuple[int, list[int]], WotsCGrindExhausted]:
      lowest = wots_c_grind_to_constant_sum(pk_seed, digest, node_height, node_index)
      assert not isinstance(lowest, Err), lowest
      for counter in range(0xF000, 2**16):
        indexes = wots_c_map_digest(pk_seed, digest, node_height, node_index, counter)
        if indexes is not None:
          self.assertGreater(counter, lowest[0])
          return counter, indexes
      return Err(WotsCGrindExhausted())

    with patch("impl.shrincs.wots_c_grind_to_constant_sum", grind_from_high_counter):
      patched_sig = shrincs_sign(MESSAGE, b"", sk, 0, None)
      assert not isinstance(patched_sig, Err), patched_sig

    regular_sig = shrincs_sign(MESSAGE, b"", sk, 0, None)
    assert not isinstance(regular_sig, Err), regular_sig
    self.assertNotEqual(patched_sig, regular_sig)
    self.assertTrue(shrincs_verify(MESSAGE, patched_sig, b"", pk))
    self.assertTrue(shrincs_verify(MESSAGE, regular_sig, b"", pk))

  # Use a UXMSS-255 key to cover signatures at deep authentication paths.
  def test_uxmss_signing_at_deep_depths(self):
    sf_structure = bytes([FXMSS_SHAPE_UNBALANCED, 255])
    keypair = shrincs_keygen(SEED1, sf_structure)
    assert not isinstance(keypair, Err), keypair
    sk, pk = keypair
    for state_ctr in (31, 32, 63, 64, 127, 128, 144, 255):
      with self.subTest(state_ctr=state_ctr):
        sig = shrincs_sign(MESSAGE, b"", sk, state_ctr, None)
        assert not isinstance(sig, Err), sig
        self.assertEqual(len(sig), stateful_signature_size(sf_structure, state_ctr))
        self.assertTrue(shrincs_verify(MESSAGE, sig, b"", pk))

  # Reference signer must refuse unrecognized shapes and invalid depth bytes.
  def test_stateful_signing_refuses_unsupported_structure(self):
    keypair = shrincs_keygen(SEED1, bytes([FXMSS_SHAPE_UNBALANCED, 3]))
    assert not isinstance(keypair, Err), keypair
    sk, _ = keypair

    for structure in REFUSED_STRUCTURES:
      with self.subTest(sf_structure=structure.hex()):
        self.assertEqual(
          shrincs_sign(MESSAGE, b"", with_structure(sk, structure), 0, None),
          Err(InvalidFxmssStructure()),
        )


class StatelessSigningTest(unittest.TestCase):
  def test_stateless_signature_basic(self):
    keypair = shrincs_keygen(SEED1, bytes([FXMSS_SHAPE_UNBALANCED, 3]))
    assert not isinstance(keypair, Err), keypair
    sk, pk = keypair

    sig = shrincs_sign(MESSAGE, b"", sk, None, None)
    assert not isinstance(sig, Err), sig
    self.assertEqual(len(sig), SHRINCS_SL_SIGNATURE_SIZE)
    self.assertTrue(shrincs_verify(MESSAGE, sig, b"", pk))

    # Test the hedged variant of SPHINCS.
    opt_rand1 = bytes.fromhex("9d6b1c2ef08a4375b26d0f9c81e7a430")
    opt_rand2 = bytes.fromhex("ee4f33b5d72d63654113e2201144f24c")
    sig_randomized_1 = shrincs_sign(MESSAGE, b"", sk, None, opt_rand1)
    assert not isinstance(sig_randomized_1, Err), sig_randomized_1

    sig_randomized_2 = shrincs_sign(MESSAGE, b"", sk, None, opt_rand2)
    assert not isinstance(sig_randomized_2, Err), sig_randomized_2
    self.assertNotEqual(sig_randomized_1, sig)
    self.assertNotEqual(sig_randomized_2, sig)
    self.assertNotEqual(sig_randomized_1, sig_randomized_2)
    self.assertEqual(len(sig_randomized_1), SHRINCS_SL_SIGNATURE_SIZE)
    self.assertEqual(len(sig_randomized_2), SHRINCS_SL_SIGNATURE_SIZE)
    self.assertTrue(shrincs_verify(MESSAGE, sig_randomized_1, b"", pk))
    self.assertTrue(shrincs_verify(MESSAGE, sig_randomized_2, b"", pk))

  def test_deterministic_variant_is_reproducible(self):
    keypair = shrincs_keygen(SEED1, bytes([FXMSS_SHAPE_UNBALANCED, 3]))
    assert not isinstance(keypair, Err), keypair
    sk, pk = keypair

    sig_a = shrincs_sign(MESSAGE, b"", sk, None, None)
    assert not isinstance(sig_a, Err), sig_a

    sig_b = shrincs_sign(MESSAGE, b"", sk, None, None)
    assert not isinstance(sig_b, Err), sig_b
    self.assertEqual(sig_a, sig_b)

  # Unsupported structures are refused even when signing statelessly.
  def test_stateless_signing_refuses_unsupported_structure(self):
    keypair = shrincs_keygen(SEED1, bytes([FXMSS_SHAPE_UNBALANCED, 3]))
    assert not isinstance(keypair, Err), keypair
    sk, _ = keypair

    for structure in REFUSED_STRUCTURES:
      with self.subTest(sf_structure=structure.hex()):
        self.assertEqual(
          shrincs_sign(MESSAGE, b"", with_structure(sk, structure), None, None),
          Err(InvalidFxmssStructure()),
        )


class LongMessageTest(unittest.TestCase):
  def test_stateful_signature_verifies(self):
    keypair = shrincs_keygen(SEED1, bytes([FXMSS_SHAPE_UNBALANCED, 3]))
    assert not isinstance(keypair, Err), keypair
    sk, pk = keypair

    sig = shrincs_sign(LONG_MESSAGE, b"", sk, 0, None)
    assert not isinstance(sig, Err), sig
    self.assertLess(len(sig), SHRINCS_SL_SIGNATURE_SIZE)
    self.assertTrue(shrincs_verify(LONG_MESSAGE, sig, b"", pk))
    self.assertFalse(shrincs_verify(flip_bit(LONG_MESSAGE, 0), sig, b"", pk))
    self.assertFalse(
      shrincs_verify(flip_bit(LONG_MESSAGE, 8 * len(LONG_MESSAGE) - 1), sig, b"", pk)
    )

  def test_stateless_signature_verifies(self):
    keypair = shrincs_keygen(SEED1, bytes([FXMSS_SHAPE_UNBALANCED, 3]))
    assert not isinstance(keypair, Err), keypair
    sk, pk = keypair

    sig = shrincs_sign(LONG_MESSAGE, b"", sk, None, None)
    assert not isinstance(sig, Err), sig
    self.assertEqual(len(sig), SHRINCS_SL_SIGNATURE_SIZE)
    self.assertTrue(shrincs_verify(LONG_MESSAGE, sig, b"", pk))
    self.assertFalse(
      shrincs_verify(
        flip_bit(LONG_MESSAGE, 8 * len(LONG_MESSAGE) - 1), sig, b"", pk
      )
    )


# Sigs must verify only under the context used by the signer.
class ContextBindingTest(unittest.TestCase):
  def assert_context_binding(self, state_ctr: Optional[int]) -> None:
    keypair = shrincs_keygen(SEED1, bytes([FXMSS_SHAPE_UNBALANCED, 3]))
    assert not isinstance(keypair, Err), keypair
    sk, pk = keypair

    sig = shrincs_sign(MESSAGE, b"ctx-one", sk, state_ctr, None)
    assert not isinstance(sig, Err), sig
    self.assertTrue(shrincs_verify(MESSAGE, sig, b"ctx-one", pk))
    self.assertFalse(shrincs_verify(MESSAGE, sig, b"", pk))
    self.assertFalse(shrincs_verify(MESSAGE, sig, b"ctx-two", pk))

    # The longest valid context is accepted.
    max_ctx = bytes(255)
    sig = shrincs_sign(MESSAGE, max_ctx, sk, state_ctr, None)
    assert not isinstance(sig, Err), sig
    self.assertTrue(shrincs_verify(MESSAGE, sig, max_ctx, pk))

  def test_stateful_signature_is_bound_to_context(self):
    self.assert_context_binding(0)

  def test_stateless_signature_is_bound_to_context(self):
    self.assert_context_binding(None)


class TamperRejectionTest(unittest.TestCase):
  sk: bytes
  pk: bytes
  sf_sig: bytes
  sl_sig: bytes

  # A valid signature must not verify under any mutation of the
  # signature, public key, or message, on both signing paths.
  @classmethod
  def setUpClass(cls):
    keypair = shrincs_keygen(SEED1, bytes([FXMSS_SHAPE_UNBALANCED, 3]))
    assert not isinstance(keypair, Err), keypair
    cls.sk, cls.pk = keypair

    sf_sig = shrincs_sign(MESSAGE, b"", cls.sk, 0, None)
    assert not isinstance(sf_sig, Err), sf_sig

    sl_sig = shrincs_sign(MESSAGE, b"", cls.sk, None, None)
    assert not isinstance(sl_sig, Err), sl_sig
    cls.sf_sig = sf_sig
    cls.sl_sig = sl_sig

  def signatures(self):
    return ("stateful", self.sf_sig), ("stateless", self.sl_sig)

  def test_tampered_signature_rejected(self):
    for kind, sig in self.signatures():
      for index in (0, 1, 189, 8*len(sig) // 2, 8*len(sig) - 1):
        with self.subTest(kind=kind, sig_index=index):
          self.assertFalse(shrincs_verify(MESSAGE, flip_bit(sig, index), b"", self.pk))

  def test_tampered_pubkey_rejected(self):
    for kind, sig in self.signatures():
      for index in (0, 24, 47, 183, 299):
        with self.subTest(kind=kind, pk_index=index):
          self.assertFalse(
            shrincs_verify(MESSAGE, sig, b"", flip_bit(self.pk, index))
          )

  def test_tampered_message_rejected(self):
    for kind, sig in self.signatures():
      for index in (0, len(MESSAGE) - 1):
        with self.subTest(kind=kind, message_index=index):
          self.assertFalse(
            shrincs_verify(flip_bit(MESSAGE, index), sig, b"", self.pk)
          )


if __name__ == "__main__":
  unittest.main()
