# Tests for the signer-side cache constructions in `impl/caches.py`.
#
# Every cache-based algorithm stands in for a naive one in `impl/shrincs.py`,
# so each test checks them against each other: a signature assembled from a
# cache must validate with the normal verification functions, and must be
# byte-identical to the naive signature wherever that one is cheap enough to
# compute.

import unittest
from copy import deepcopy
from random import Random

from impl.caches import (
  bds_auth_path, bds_state_init, bds_state_sync, bds_state_update,
  fxmss_sign_from_auth_path, uxmss_auth_path, uxmss_cache_gen,
  xmss_leaf_cache_gen, xmss_node_from_cache, xmss_sign_from_cache,
)
from impl.shrincs import (
  Err, FXMSS_HEIGHT, FXMSS_SHAPE_BALANCED, FXMSS_SHAPE_UNBALANCED,
  SPHX_LAYER_COUNT, SPHX_XMSS_HEIGHT,
  fxmss_node, fxmss_pubkey_from_sig, fxmss_sign, shrincs_sf_leaf_select,
  xmss_node, xmss_sign,
)

# The position of the top-layer XMSS tree in the hypertree.
TOP_LAYER = SPHX_LAYER_COUNT - 1
TOP_TREE_ADDRESS = 0


def seeded_rng(test: unittest.TestCase) -> Random:
  """Returns a generator seeded from the test's id, so every run draws the same inputs."""
  return Random(test.id())

def leaf_position(sf_structure: bytes, state_ctr: int) -> tuple[int, int]:
  """Returns the leaf selected by a state counter within the stateful signing budget."""
  leaf = shrincs_sf_leaf_select(sf_structure, state_ctr)
  assert leaf is not None
  return leaf

def sign_from_auth_path(
    digest: bytes,
    sk_seed: bytes,
    leaf_index: int,
    leaf_height: int,
    pk_seed: bytes,
    tree_balanced: bool,
    tree_depth: int,
    auth_path: list[bytes],
) -> bytes:
  """Signs with `fxmss_sign_from_auth_path`, which must not fail."""
  sig = fxmss_sign_from_auth_path(
    digest, sk_seed, leaf_index, leaf_height, pk_seed, tree_balanced, tree_depth, auth_path
  )
  assert not isinstance(sig, Err), sig
  return sig

def naive_sign(
    digest: bytes,
    sk_seed: bytes,
    leaf_index: int,
    leaf_height: int,
    pk_seed: bytes,
    tree_balanced: bool,
    tree_depth: int,
) -> bytes:
  """Signs with `fxmss_sign`, which must not fail."""
  sig = fxmss_sign(digest, sk_seed, leaf_index, leaf_height, pk_seed, tree_balanced, tree_depth)
  assert not isinstance(sig, Err), sig
  return sig

def bds_node_count(bds_state: dict) -> int:
  """Counts the 16-byte nodes held by a BDS state."""
  treehash_nodes = sum((th['node'] is not None) + len(th['stack']) for th in bds_state['treehash'])
  return len(bds_state['auth']) + len(bds_state['keep']) + len(bds_state['retain']) + treehash_nodes


class StatelessCacheTest(unittest.TestCase):
  def test_leaf_cache_matches_naive_xmss(self):
    rng = seeded_rng(self)
    seed = rng.randbytes(48)
    sk_seed, pk_seed = seed[0:16], seed[32:48]

    leaf_cache = xmss_leaf_cache_gen(sk_seed, pk_seed, TOP_LAYER, TOP_TREE_ADDRESS)

    # Cached leaves must match the naively computed leaves.
    for leaf_index in (0, 1, 2**SPHX_XMSS_HEIGHT - 1):
      self.assertEqual(
        leaf_cache[leaf_index],
        xmss_node(sk_seed, leaf_index, 0, pk_seed, TOP_LAYER, TOP_TREE_ADDRESS),
      )

    # The root computed from the cache must match the naively computed root.
    root_naive = xmss_node(sk_seed, 0, SPHX_XMSS_HEIGHT, pk_seed, TOP_LAYER, TOP_TREE_ADDRESS)
    root_cached = xmss_node_from_cache(
      leaf_cache, 0, SPHX_XMSS_HEIGHT, pk_seed, TOP_LAYER, TOP_TREE_ADDRESS
    )
    self.assertEqual(root_cached, root_naive)

    # Cached signing must produce byte-identical XMSS signatures.
    for keypair_index in (0, 137):
      msg = rng.randbytes(16)
      sig_naive = xmss_sign(msg, sk_seed, keypair_index, pk_seed, TOP_LAYER, TOP_TREE_ADDRESS)
      sig_cached = xmss_sign_from_cache(
        msg, sk_seed, leaf_cache, keypair_index, pk_seed, TOP_LAYER, TOP_TREE_ADDRESS
      )
      self.assertEqual(sig_cached, sig_naive)


class UxmssCacheTest(unittest.TestCase):
  def test_cached_signing_matches_naive_fxmss(self):
    rng = seeded_rng(self)
    for tree_depth in (1, 2, 16, 255):
      with self.subTest(tree_depth=tree_depth):
        sf_structure = bytes([FXMSS_SHAPE_UNBALANCED, tree_depth])
        seed = rng.randbytes(48)
        sk_seed, pk_seed = seed[0:16], seed[32:48]

        cache = uxmss_cache_gen(sk_seed, pk_seed, tree_depth)
        self.assertEqual(len(cache), tree_depth + 1)

        sf_root = fxmss_node(sk_seed, 0, FXMSS_HEIGHT, pk_seed, False, tree_depth)

        # Every signature is validated with the normal verifier against the root.
        for state_ctr in range(tree_depth + 1):
          leaf_index, leaf_height = leaf_position(sf_structure, state_ctr)
          digest = rng.randbytes(32)
          auth_path = uxmss_auth_path(cache, leaf_index, leaf_height, pk_seed, tree_depth)
          sig_cached = sign_from_auth_path(
            digest, sk_seed, leaf_index, leaf_height, pk_seed, False, tree_depth, auth_path
          )
          self.assertEqual(
            fxmss_pubkey_from_sig(leaf_index, leaf_height, sig_cached, digest, pk_seed), sf_root
          )
          if tree_depth <= 16:
            self.assertEqual(
              sig_cached,
              naive_sign(digest, sk_seed, leaf_index, leaf_height, pk_seed, False, tree_depth),
            )
        self.assertIsNone(shrincs_sf_leaf_select(sf_structure, tree_depth + 1))


class BdsTest(unittest.TestCase):
  def test_traversal_matches_naive_fxmss(self):
    rng = seeded_rng(self)
    for (tree_depth, bds_k) in ((2, 2), (4, 2), (4, 4), (6, 2), (8, 2), (8, 4)):
      with self.subTest(tree_depth=tree_depth, bds_k=bds_k):
        sf_structure = bytes([FXMSS_SHAPE_BALANCED, tree_depth])
        seed = rng.randbytes(48)
        sk_seed, pk_seed = seed[0:16], seed[32:48]

        bds_state = bds_state_init(sk_seed, pk_seed, tree_depth, bds_k)
        self.assertEqual(len(bds_state['retain']), 2**bds_k - bds_k - 1)
        sf_root = fxmss_node(sk_seed, 0, FXMSS_HEIGHT, pk_seed, True, tree_depth)

        # Walk the entire signing budget. Every signature is validated with the normal verifier against the root.
        max_nodes = bds_node_count(bds_state)
        for state_ctr in range(2**tree_depth):
          leaf_index, leaf_height = leaf_position(sf_structure, state_ctr)
          digest = rng.randbytes(32)
          auth_path = bds_auth_path(bds_state, leaf_index)
          sig_bds = sign_from_auth_path(
            digest, sk_seed, leaf_index, leaf_height, pk_seed, True, tree_depth, auth_path
          )
          self.assertEqual(
            fxmss_pubkey_from_sig(leaf_index, leaf_height, sig_bds, digest, pk_seed), sf_root
          )
          if tree_depth <= 6:
            self.assertEqual(
              sig_bds,
              naive_sign(digest, sk_seed, leaf_index, leaf_height, pk_seed, True, tree_depth),
            )
          bds_state_update(bds_state, sk_seed, pk_seed, tree_depth)
          max_nodes = max(max_nodes, bds_node_count(bds_state))

        # The BDS storage bound must hold throughout the walk: auth + keep + retain + one completed node and stack per treehash instance.
        bound = tree_depth + tree_depth//2 + (2**bds_k - bds_k - 1) + \
                max(0, tree_depth - bds_k) + max(0, tree_depth - bds_k - 1)
        self.assertLessEqual(max_nodes, bound)

  def test_state_recovery(self):
    rng = seeded_rng(self)
    tree_depth, bds_k = 4, 2
    sf_structure = bytes([FXMSS_SHAPE_BALANCED, tree_depth])
    seed = rng.randbytes(48)
    sk_seed, pk_seed = seed[0:16], seed[32:48]
    sf_root = fxmss_node(sk_seed, 0, FXMSS_HEIGHT, pk_seed, True, tree_depth)

    # Back up the BDS state, then issue five stateful signatures.
    bds_state = bds_state_init(sk_seed, pk_seed, tree_depth, bds_k)
    backup = deepcopy(bds_state)
    state_ctr = 5
    for _ in range(state_ctr):
      bds_state_update(bds_state, sk_seed, pk_seed, tree_depth)
    leaf_index, leaf_height = leaf_position(sf_structure, state_ctr)
    digest = rng.randbytes(32)

    # The restored backup is behind the state counter, so it is refused until it is brought forward, one update per missing position.
    with self.assertRaises(AssertionError):
      bds_auth_path(backup, leaf_index)
    self.assertTrue(bds_state_sync(backup, leaf_index, sk_seed, pk_seed, tree_depth))
    self.assertEqual(backup, bds_state)
    auth_path = bds_auth_path(backup, leaf_index)
    sig = sign_from_auth_path(
      digest, sk_seed, leaf_index, leaf_height, pk_seed, True, tree_depth, auth_path
    )
    self.assertEqual(fxmss_pubkey_from_sig(leaf_index, leaf_height, sig, digest, pk_seed), sf_root)

    # A state ahead of the state counter means the counter went backwards: it is refused as well, and left untouched.
    previous_leaf_index, _ = leaf_position(sf_structure, state_ctr - 1)
    with self.assertRaises(AssertionError):
      bds_auth_path(bds_state, previous_leaf_index)
    self.assertFalse(bds_state_sync(bds_state, previous_leaf_index, sk_seed, pk_seed, tree_depth))
    self.assertEqual(bds_state, backup)

    # A corrupted state yields an invalid signature, which self-verification catches.
    corrupted = deepcopy(bds_state)
    corrupted['auth'][1] = rng.randbytes(16)
    auth_path = bds_auth_path(corrupted, leaf_index)
    sig_corrupted = sign_from_auth_path(
      digest, sk_seed, leaf_index, leaf_height, pk_seed, True, tree_depth, auth_path
    )
    self.assertNotEqual(
      fxmss_pubkey_from_sig(leaf_index, leaf_height, sig_corrupted, digest, pk_seed), sf_root
    )
    sig_naive = naive_sign(digest, sk_seed, leaf_index, leaf_height, pk_seed, True, tree_depth)
    self.assertEqual(sig_naive, sig)
    self.assertEqual(sig_corrupted[:-16 * tree_depth], sig_naive[:-16 * tree_depth])

  def test_power_loss_recovery(self):
    rng = seeded_rng(self)
    for (tree_depth, bds_k) in ((6, 2), (8, 4)):
      with self.subTest(tree_depth=tree_depth, bds_k=bds_k):
        sf_structure = bytes([FXMSS_SHAPE_BALANCED, tree_depth])
        seed = rng.randbytes(48)
        sk_seed, pk_seed = seed[0:16], seed[32:48]
        sf_root = fxmss_node(sk_seed, 0, FXMSS_HEIGHT, pk_seed, True, tree_depth)

        # The state kept in persistent storage, and the state of a signer that never loses power.
        stored_state = bds_state_init(sk_seed, pk_seed, tree_depth, bds_k)
        uninterrupted_state = deepcopy(stored_state)

        # Power is lost after about half of the signatures, and after twelve signatures in a row in the middle
        # of the budget, each time after the incremented state counter is persisted but before the updated state is.
        burst = range(2**tree_depth // 2, 2**tree_depth // 2 + 12)
        for state_ctr in range(2**tree_depth):
          leaf_index, leaf_height = leaf_position(sf_structure, state_ctr)
          bds_state = deepcopy(stored_state)
          self.assertTrue(bds_state_sync(bds_state, leaf_index, sk_seed, pk_seed, tree_depth))
          self.assertEqual(bds_state, uninterrupted_state)

          digest = rng.randbytes(32)
          auth_path = bds_auth_path(bds_state, leaf_index)
          sig = sign_from_auth_path(
            digest, sk_seed, leaf_index, leaf_height, pk_seed, True, tree_depth, auth_path
          )
          self.assertEqual(
            fxmss_pubkey_from_sig(leaf_index, leaf_height, sig, digest, pk_seed), sf_root
          )

          bds_state_update(bds_state, sk_seed, pk_seed, tree_depth)
          bds_state_update(uninterrupted_state, sk_seed, pk_seed, tree_depth)
          if state_ctr not in burst and rng.getrandbits(1):
            stored_state = bds_state


if __name__ == "__main__":
  unittest.main()
