# Compatibility of the SHRINCS stateless path with SLH-DSA (FIPS-205).
#
# Two references are used:
#
#   * The NIST ACVP test vectors for SLH-DSA, checked against the SHRINCS stateless
#     key generation, signing, and verification for the SHA2 category 1 parameter sets.
#   * The SPHINCS+ reference implementation, compiled as a static library and called
#     through ctypes, checked for byte-for-byte equality of keys, signatures, and
#     verification results over pseudo-random inputs.
#
# Both need network access on the first run, and both skip themselves if it, git, or a
# C compiler is unavailable. Everything they download or build is cached under
# `third_party`, which `make clean` removes.
#
# Two things are out of reach, for reasons that are properties of the SHRINCS API rather
# than of the test:
#
#   * The ACVP groups using the internal interface, and those using pre-hashing.
#     `slh_dsa_sign` and `slh_dsa_verify` always hash the context-prefixed message
#     `0x00 || len(ctx) || ctx || M`, which is FIPS-205 Algorithm 22 and 24. The internal
#     interface signs `M` unprefixed, and the pre-hash interface uses a domain separator
#     of one.
#   * SLH-DSA-SHA2-128f, for signing and verification. `H_msg_sl` produces one MGF1-SHA-256
#     block, so it agrees with FIPS-205 only while the digest fits in 32 bytes, and 128f's
#     digest is 34.

import unittest
from typing import ClassVar

from impl import shrincs
from impl.shrincs import Err
from tests.compat import nist_vectors, param_sets, sphincs_reference
from tests.fuzz.fuzz_case import fuzz, rand_bytes

# The stateful component is irrelevant here; depth 0 keeps `shrincs_keygen` cheap.
SF_STRUCTURE = bytes([shrincs.FXMSS_SHAPE_UNBALANCED, 0])

# The output length of `H_msg_sl`, and thus the largest FIPS-205 message digest it can
# produce. A parameter set needing more cannot be signed or verified compatibly.
H_MSG_SL_BLOCK_BYTES = 32

class NistVectorTest(unittest.TestCase):
  """The SHRINCS stateless path against the official NIST ACVP test vectors."""

  @classmethod
  def setUpClass(cls) -> None:
    try:
      nist_vectors.prefetch()
    except nist_vectors.VectorsUnavailable as exc:
      raise unittest.SkipTest(f"NIST vectors unavailable: {exc}")

  def test_official_nist_vectors(self) -> None:
    for params in (param_sets.SHA2_128S, param_sets.SHA2_128F):
      with self.subTest(parameterSet=params.name), param_sets.installed(params):
        self.check_keygen(params)

        # Key generation never reaches `H_msg_sl`, so it is checked for every parameter
        # set; signing and verification are not, once the digest outgrows one block.
        if params.digest_size <= H_MSG_SL_BLOCK_BYTES:
          self.check_signing(params)
          self.check_verification(params)

  def check_keygen(self, params: param_sets.ParameterSet) -> None:
    vectors = nist_vectors.keygen_vectors(params.name)
    self.assertGreater(len(vectors), 0)
    for vector in vectors:
      with self.subTest(tcId=vector.tc_id):
        keypair = shrincs.shrincs_keygen(vector.seed, SF_STRUCTURE)
        assert not isinstance(keypair, Err), keypair
        seckey, pubkey = keypair
        self.assertEqual(pubkey[:16], vector.pk[:16])
        self.assertEqual(seckey[48:64], vector.pk[16:32])

  def check_signing(self, params: param_sets.ParameterSet) -> None:
    self.assertEqual(nist_vectors.excluded("sigGen", params.name),
                     {("external", "preHash"), ("internal", "none")})
    vectors = nist_vectors.sign_vectors(params.name)
    self.assertGreater(len(vectors), 0)
    for vector in vectors:
      with self.subTest(tcId=vector.tc_id, deterministic=vector.deterministic):
        self.assertEqual(len(vector.signature), params.signature_size)
        self.assertEqual(
          shrincs.slh_dsa_sign(
            vector.message, vector.ctx, vector.keys.sk_seed, vector.keys.sk_prf,
            vector.keys.pk_seed, vector.keys.root, vector.randomness
          ),
          vector.signature,
        )

  def check_verification(self, params: param_sets.ParameterSet) -> None:
    self.assertEqual(nist_vectors.excluded("sigVer", params.name),
                     {("external", "preHash"), ("internal", "none")})
    vectors = nist_vectors.verify_vectors(params.name)
    self.assertGreater(len(vectors), 0)
    for vector in vectors:
      with self.subTest(tcId=vector.tc_id, expected=vector.passed):
        self.assertEqual(
          shrincs.slh_dsa_verify(
            vector.message, vector.signature, vector.ctx, vector.pk_seed, vector.root
          ),
          vector.passed,
        )

class SphincsReferenceTest(unittest.TestCase):
  """The SHRINCS stateless path against the upstream SPHINCS+ reference implementation."""

  references: ClassVar[dict[str, sphincs_reference.Reference]]

  @classmethod
  def setUpClass(cls) -> None:
    try:
      cls.references = {p.name: sphincs_reference.build(p.spx_params)
                        for p in param_sets.COMPARABLE}
    except sphincs_reference.ReferenceUnavailable as exc:
      raise unittest.SkipTest(f"SPHINCS+ reference unavailable: {exc}")

  # Every case draws its own seed, message, context, and randomness. `case` selects the
  # parameter set, so `SHRINCS_FUZZ_ITERS` scales the number of inputs per set.
  @fuzz(cases=len(param_sets.COMPARABLE) * 8)
  def test_matches_sphincsplus_reference(self, rng, case) -> None:
    params = param_sets.COMPARABLE[case % len(param_sets.COMPARABLE)]
    reference = self.references[params.name]

    seed = rand_bytes(rng, reference.seed_bytes)
    message = rand_bytes(rng, rng.randrange(0, 1024))
    ctx = rand_bytes(rng, rng.randrange(0, 256))
    hedged = rng.randrange(2) == 0
    randomness = rand_bytes(rng, 16) if hedged else None

    with param_sets.installed(params):
      keypair = shrincs.shrincs_keygen(seed, SF_STRUCTURE)
      assert not isinstance(keypair, Err), keypair
      seckey, pubkey = keypair
      c_pk, c_sk = reference.keygen(seed)

      self.assertEqual(pubkey[:32], c_pk)
      self.assertEqual(seckey[32:64], c_pk)
      self.assertEqual(seckey[:32], c_sk[:32])

      sl_root = pubkey[16:32]
      # SHRINCS binds the context by prefixing it to the message; SPHINCS+ has no
      # context, so it is handed the prefixed message directly.
      prefixed = b"\x00" + bytes([len(ctx)]) + ctx + message
      optrand = c_sk[32:48] if randomness is None else randomness

      signature = shrincs.slh_dsa_sign(
        message, ctx, seckey[0:16], seckey[16:32], seckey[32:48], sl_root, randomness
      )
      self.assertEqual(len(signature), params.signature_size)
      self.assertEqual(signature, reference.sign(c_sk, optrand, prefixed))

      self.assertTrue(shrincs.slh_dsa_verify(message, signature, ctx, pubkey[0:16], sl_root))
      self.assertTrue(reference.verify(signature, prefixed, c_pk))

      mutant = bytearray(signature)
      index = rng.randrange(len(mutant))
      mutant[index] ^= 1 << rng.randrange(8)
      self.assertFalse(shrincs.slh_dsa_verify(message, bytes(mutant), ctx, pubkey[0:16], sl_root))
      self.assertFalse(reference.verify(bytes(mutant), prefixed, c_pk))

if __name__ == "__main__":
  unittest.main()