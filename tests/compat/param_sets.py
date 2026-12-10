# FIPS-205 parameter sets, expressed as the SHRINCS module globals they replace.
#
# The reference implementation keeps its parameter set in module-level constants,
# so retargeting it means overwriting those constants (and the constants derived
# from them) for the duration of a test.

from contextlib import contextmanager
from collections.abc import Iterator
from dataclasses import dataclass

from impl import shrincs
from impl.shrincs import ceildiv

@dataclass(frozen=True)
class ParameterSet:
  """
  A FIPS-205 parameter set, named after the SLH-DSA parameter sets it corresponds to.
  `spx_params` is the matching parameter set name in the SPHINCS+ repository.
  """
  name: str
  spx_params: str
  layers: int
  height: int
  fors_height: int
  fors_count: int
  log_w: int = 4

  def values(self) -> dict[str, int]:
    """
    Every `impl.shrincs` global this parameter set determines. The Winternitz-TW message
    is the 16-byte FORS digest, so `log_w` chain indexes cover 128 bits.
    """
    count1 = ceildiv(128, self.log_w)
    checksum_max = count1 * (2**self.log_w - 1)
    count2 = ceildiv(checksum_max.bit_length(), self.log_w)
    count = count1 + count2
    chains_size = count * 16
    xmss_signature_size = chains_size + 16 * self.height
    tree_index_bits = self.height * (self.layers - 1)
    fors_digest_size = ceildiv(self.fors_count * self.fors_height, 8)
    return {
      "WOTS_TW_CHAIN_BITS": self.log_w,
      "SPHX_LAYER_COUNT": self.layers,
      "SPHX_XMSS_HEIGHT": self.height,
      "SPHX_FORS_HEIGHT": self.fors_height,
      "SPHX_FORS_COUNT": self.fors_count,
      "WOTS_TW_CHAIN_COUNT1": count1,
      "WOTS_TW_CHECKSUM_MAX": checksum_max,
      "WOTS_TW_CHAIN_COUNT2": count2,
      "WOTS_TW_CHAIN_COUNT": count,
      "WOTS_TW_CHAINS_SIZE": chains_size,
      "SPHX_XMSS_SIGNATURE_SIZE": xmss_signature_size,
      "HYPERTREE_SIGNATURE_SIZE": self.layers * xmss_signature_size,
      "FORS_DIGEST_SIZE": fors_digest_size,
      "FORS_SIGNATURE_SIZE": 16 * self.fors_count * (self.fors_height + 1),
      "SPHX_TREE_INDEX_BITS": tree_index_bits,
      "SPHX_DIGEST_TREE_INDEX_SIZE": ceildiv(tree_index_bits, 8),
      "SPHX_DIGEST_LEAF_INDEX_SIZE": ceildiv(self.height, 8),
      "SPHX_DIGEST_PREFIX_SIZE": fors_digest_size + ceildiv(tree_index_bits, 8) + ceildiv(self.height, 8),
      "SPHX_SIGNATURE_SIZE": (16 + 16 * self.fors_count * (self.fors_height + 1)
                              + self.layers * xmss_signature_size),
    }

  @property
  def digest_size(self) -> int:
    """The `H_msg` digest length, in bytes."""
    return self.values()["SPHX_DIGEST_PREFIX_SIZE"]

  @property
  def signature_size(self) -> int:
    """The signature length, in bytes."""
    return self.values()["SPHX_SIGNATURE_SIZE"]


SHA2_128S = ParameterSet("SLH-DSA-SHA2-128s", "sphincs-sha2-128s",
                         layers=7, height=9, fors_height=12, fors_count=14)
SHA2_128F = ParameterSet("SLH-DSA-SHA2-128f", "sphincs-sha2-128f",
                         layers=22, height=3, fors_height=6, fors_count=33)

# Parameter sets compared against the SPHINCS+ reference implementation. SLH-DSA-SHA2-128f
# is absent because its 34-byte message digest needs two MGF1-SHA-256 blocks, and
# `H_msg_sl` produces one block. See `H_MSG_SL_BLOCK_BYTES` in the test.
COMPARABLE = (SHA2_128S,)

@contextmanager
def installed(params: ParameterSet) -> Iterator[None]:
  """Retarget `impl.shrincs` at `params`, restoring the previous globals on exit."""
  values = params.values()
  saved = {name: getattr(shrincs, name) for name in values}
  try:
    for name, value in values.items():
      setattr(shrincs, name, value)
    yield
  finally:
    for name, value in saved.items():
      setattr(shrincs, name, value)