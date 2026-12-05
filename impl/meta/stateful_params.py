from math import log2
from dataclasses import dataclass

from ..shrincs import ceildiv, SHRINCS_SECURITY_BITS
from .common import num_messages_sum, sha256_compressions


@dataclass(frozen=True)
class StatefulParameterSet:
  log_w: int  # WOTS_C_CHAIN_BITS

  def __str__(self):
    return f"w={2**self.log_w} len={self.chain_count()}"

  def chain_count(self) -> int:
    """Number of WOTS+C chains (WOTS_C_CHAIN_COUNT)."""
    return ceildiv(SHRINCS_SECURITY_BITS, self.log_w)

  def trail_bits(self) -> int:
    """
    Return the number of message bits which are used to define
    (the high order bits of) the trailing WOTS index.
    The trailing index may be less than `log_w` bits if `log_w` does not divide 128.
    """
    return SHRINCS_SECURITY_BITS - (self.chain_count() - 1) * self.log_w

  def count_target_sum_messages(self, target: int) -> int:
    """
    Return the total number of possible messages whose indices sum to `target`.
    """
    w = 2 ** self.log_w

    # The number of padding (low order) bits in the trailing index.
    pad_bits = self.log_w - self.trail_bits()

    # For each possible trailing index `v` in `[0, 1 << pad_bits, 2 << pad_bits, ...]`,
    # count the number of combinations of the first `chains - 1` indices that sum to
    # `target - v`. This gives the total number of valid index sets whose sum is `target`.
    return sum(
      num_messages_sum(w, self.chain_count() - 1, target - (i << pad_bits))
      for i in range(2**self.trail_bits())
    )

  def target_sum_fail_probability_log2(self, target: int, tries: int) -> float:
    """
    Returns log2(Pr[sum(WOTS indices) != target]**tries).
    Computes the probability of WOTS+C grinding failure after `tries` grinding loops.
    Logic taken from https://gist.github.com/conduition/c19f00d9420eee009c9f33d9cd991bd6
    """
    # The number of invalid combinations (i.e. # of possible combos minus # of valid combos)
    n_total = 2 ** SHRINCS_SECURITY_BITS
    n_valid = self.count_target_sum_messages(target)
    n_invalid = n_total - n_valid

    # The failure probability for a single random combination (invalid_combinations / total_combinations).
    r = n_invalid / n_total

    # The probability of making `tries` consecutive rolls of n dice which do not sum to p is r ** tries.
    # We avoid the need for extremely high precision floats by computing with logarithms.
    #
    #   log2(r ** tries) = log2(r) * tries
    return log2(r) * tries

  def trailing_index_max(self) -> int:
    """
    Maximum of the last WOTS+C index digit. May be less than `w-1` for
    `log_w` parameters which do not divide `SHRINCS_SECURITY_BITS`.
    """
    pad_bits = self.log_w - self.trail_bits()
    return 2**self.log_w - 2**pad_bits

  def constant_sum(self) -> int:
    """The WOTS+C checksum target offset (WOTS_C_CONSTANT_SUM)."""
    return ceildiv((self.chain_count() - 1) * (2**self.log_w - 1) + self.trailing_index_max(), 2)

  def chains_size(self) -> int:
    return self.chain_count() * 16

  def combine_cost(self) -> int:
    """SHA256 compressions to combine WOTS+C chain tips into the merkle root."""
    return sha256_compressions(22 + self.chains_size())

  def wots_keygen_cost(self) -> int:
    """SHA256 compressions to build one WOTS+C key (every chain to the top, plus combine_cost)."""
    return self.chain_count() * 2**self.log_w + self.combine_cost()

  def grind_fail_probability_log2(self, tries: int) -> float:
    """The probability that WOTS+C grinding fails after a certain number of grinding attempts."""
    return self.target_sum_fail_probability_log2(self.constant_sum(), tries)

  def expected_grinding_attempts(self) -> float:
    """Expected number of WOTS+C grinding attempts per accepted message."""
    return 1 / (1 - 2**self.grind_fail_probability_log2(1))

  def signature_size(self, depth: int) -> int:
    """
    Byte size of a stateful signature over a WOTS+C tree of `depth`.
    Setting `depth = 1` yields `SHRINCS_SF_SIGNATURE_SIZE_MIN`.
    """
    return 1 + 16 + ceildiv(min(depth, 64), 8) + (2 + self.chains_size() + 16 * depth)

  def verify_compressions(self, depth: int) -> int:
    """
    SHA256 compressions to verify a stateful signature at `depth`:
    H_msg_sf + H_grind + recomputing WOTS+C chain tips + combining tips + `depth` merkle nodes.
    """
    wots_verify = self.chain_count() * (2**self.log_w - 1) - self.constant_sum()
    return 4 + 1 + wots_verify + self.combine_cost() + depth

  def verify_compressions_min(self) -> int:
    """Minimum SHA256 compressions to verify a stateful signature occurs at the highest leaf."""
    return self.verify_compressions(1)

  def verify_compressions_max(self) -> int:
    """Maximum SHA256 compressions to verify a stateful signature occurs at the deepest leaf."""
    return self.verify_compressions(255)

  def verify_compressions_per_byte(self, depth: int) -> float:
    """Verification SHA256 compressions per byte of a depth-`depth` stateful signature."""
    return round(self.verify_compressions(depth) / self.signature_size(depth), 3)

  def uxmss_sign_compressions(self, depth: int) -> int:
    """
    Average SHA256 compressions to sign with UXMSS (unbalanced stateful tree) at `depth`,
    assuming a 32-byte message.
    """
    # 2 bytes context string, 16 byte complementary root, 32 byte actual message.
    ctx_msg_size = 2 + 16 + 32

    return round(
      + sha256_compressions(16 + 16 + 16 + 9 + ctx_msg_size)  # H_msg_sf inner
      + sha256_compressions(16 + 16 + 32 + 9)      # H_msg_sf outer
      + sha256_compressions(16 + 9 + ctx_msg_size) # PRF_msg_sf HMAC inner
      + sha256_compressions(32)                    # PRF_msg_sf HMAC outer
      + self.expected_grinding_attempts()          # grinding
      + self.constant_sum()                        # WOTS+C checksum chains
      + self.chain_count()                         # WOTS+C message chains
      + depth * self.wots_keygen_cost()            # regenerating other leaves
      + depth * (depth - 1) / (2 * (depth + 1))    # merkle nodes (averaged over all leaves)
    )

  def bxmss_sign_compressions(self, depth: int) -> int:
    """
    Average SHA256 compressions to sign with BXMSS (balanced stateful tree) at `depth`,
    assuming a 32-byte message.
    """
    # 2 bytes context string, 16 byte complementary root, 32 byte actual message.
    ctx_msg_size = 2 + 16 + 32

    return round(
      + sha256_compressions(16 + 16 + 16 + 9 + ctx_msg_size)  # H_msg_sf inner
      + sha256_compressions(16 + 16 + 32 + 9)      # H_msg_sf outer
      + sha256_compressions(16 + 9 + ctx_msg_size) # PRF_msg_sf HMAC inner
      + sha256_compressions(32)                    # PRF_msg_sf HMAC outer
      + self.expected_grinding_attempts()          # grinding
      + self.constant_sum()                        # WOTS+C checksum chains
      + self.chain_count()                         # WOTS+C message chains
      + (2**depth - 1) * self.wots_keygen_cost()   # regenerating other leaves
      + 2**depth - 1 - depth                       # merkle nodes
    )

  def uxmss_keygen_compressions(self, depth: int) -> int:
    """SHA256 compressions to generate a stateful key with UXMSS at `depth`."""
    return (depth + 1) * self.wots_keygen_cost() + depth

  def bxmss_keygen_compressions(self, depth: int) -> int:
    """SHA256 compressions to generate a stateful key with BXMSS at `depth`."""
    return 2**depth * self.wots_keygen_cost() + (2**depth - 1)

  def leaf_sign_compressions(self) -> int:
    """
    Average SHA256 compressions to sign with one WOTS+C leaf, excluding all tree
    work: the naive signing cost of a tree with no other leaves to regenerate and
    no merkle nodes to combine.
    """
    return self.bxmss_sign_compressions(0)

  def uxmss_cache_size(self, depth: int) -> int:
    """
    Byte size of the UXMSS cache at `depth`: one 16-byte WOTS+C public key per
    leaf, `depth + 1` leaves in total.
    """
    return (depth + 1) * 16

  def uxmss_sign_cached_compressions_min(self) -> int:
    """
    Average SHA256 compressions to sign with the UXMSS cache at one of the two
    deepest leaves, the cheapest position: their authentication paths are read
    from the cache as they are.
    """
    return self.leaf_sign_compressions()

  def uxmss_sign_cached_compressions_max(self, depth: int) -> int:
    """
    Average SHA256 compressions to sign with the UXMSS cache at the highest leaf
    of a tree of `depth`, the most expensive position. Recombining the spine
    sibling from cached leaves costs `depth - k` calls to H for the leaf at depth `k`.
    """
    return self.leaf_sign_compressions() + depth - 1

  def uxmss_sign_cached_compressions_avg(self, depth: int) -> int:
    """
    Average SHA256 compressions to sign with the UXMSS cache at `depth`:
    `uxmss_sign_compressions` without regenerating the other leaves.
    """
    return self.uxmss_sign_compressions(depth) - depth * self.wots_keygen_cost()

  def bds_state_size(self, depth: int, bds_k: int) -> int:
    """
    Byte size of the BDS traversal state for BXMSS at `depth`: the authentication
    path, keep (at most `depth // 2` nodes), retain (`2**bds_k - bds_k - 1` nodes),
    and one completed node plus a stack of partial results across the
    `depth - bds_k` treehash instances. For `bds_k < depth` this sum equals the
    closed form `3*depth + depth//2 - 3*bds_k - 2 + 2**bds_k`.
    """
    nodes = (depth + depth // 2 + (2**bds_k - bds_k - 1)
             + max(0, depth - bds_k) + max(0, depth - bds_k - 1))
    return nodes * 16

  def bds_sign_compressions(self, depth: int, bds_k: int) -> int:
    """
    Average SHA256 compressions to sign with BXMSS at `depth` using BDS traversal:
    signing with one WOTS+C leaf, plus one state update, averaged over the
    `2**depth` signatures of the key.

    A single update computes at most `(depth - bds_k)/2 + 1` leaves and
    `3*(depth - bds_k - 1)/2 + 1` calls to H, and the average update fewer.
    """
    # After every even counter the signing leaf is regenerated as a path node,
    # and after every odd counter but the last, a left node is combined with H.
    leaves = 2**(depth - 1)
    hashes = 2**(depth - 1) - 1

    # The treehash instance of layer j builds every right node of that layer
    # from index 5 onward, each from 2**j leaves with 2**j - 1 calls to H.
    for j in range(depth - bds_k):
      right_nodes = 2**(depth - j - 1) - 2
      leaves += right_nodes * 2**j
      hashes += right_nodes * (2**j - 1)

    return round(
      + self.leaf_sign_compressions()
      + (leaves * self.wots_keygen_cost() + hashes) / 2**depth
    )

  def wots_checksum_chains_hypothetical(self) -> int:
    """
    Number of chains a naive WOTS-TW-style checksum would need for this WOTS+C
    message (STATEFUL_WOTS_CHECKSUM_CHAINS_HYPOTHETICAL), used to estimate the
    size a WOTS+C checksum costs over a WOTS-TW checksum.
    """
    checksum_max = self.chain_count() * (2**self.log_w - 1)
    return ceildiv(checksum_max.bit_length(), self.log_w)
