# Tests which walk whole BXMSS trees with the BDS traversal in `impl/caches.py`.
#
# `test_caches.py` checks BDS with real WOTS+C leaves, which limits it to a few
# small trees. Here the leaves are stand-ins (see `stand_in.py`), so every pair
# of tree depth and `bds_k` which `bds_state_init` accepts is walked from the
# first leaf to the last, up to `MAX_TREE_DEPTH`.

import unittest

from impl.caches import bds_auth_path, bds_state_init, bds_state_update
from tests.caches.stand_in import StandInTree, stand_in_leaves

# Arbitrary seeds: the traversal does not depend on their values.
SK_SEED = bytes(range(16))
PK_SEED = bytes(range(16, 32))

# The deepest tree to walk. Up to this depth there are 36 pairs of tree depth
# and `bds_k`, with up to ten treehash instances sharing up to five treehash
# updates per leaf. Walking all of them takes about a second.
MAX_TREE_DEPTH = 12


def bds_parameters(max_tree_depth: int) -> list[tuple[int, int]]:
  """Returns every pair `(tree_depth, bds_k)` which `bds_state_init` accepts, up to a depth."""
  return [
    (tree_depth, bds_k)
    for tree_depth in range(2, max_tree_depth + 1)
    for bds_k in range(2, tree_depth + 1)
    if (tree_depth - bds_k) % 2 == 0
  ]


class BdsWholeTreeTest(unittest.TestCase):
  def setUp(self):
    # Every test in this class works on trees with stand-in leaves.
    self.enterContext(stand_in_leaves())

  # A BDS state must hold the authentication path of the leaf it is positioned
  # at, for every leaf in turn and whatever the tree depth and `bds_k`.
  def test_auth_path_of_every_leaf(self):
    for (tree_depth, bds_k) in bds_parameters(MAX_TREE_DEPTH):
      with self.subTest(tree_depth=tree_depth, bds_k=bds_k):
        tree = StandInTree(SK_SEED, PK_SEED, tree_depth)
        bds_state = bds_state_init(SK_SEED, PK_SEED, tree_depth, bds_k)

        for leaf_index in range(2**tree_depth):
          self.assertEqual(
            bds_auth_path(bds_state, leaf_index), tree.auth_path(leaf_index), f"leaf {leaf_index}"
          )
          bds_state_update(bds_state, SK_SEED, PK_SEED, tree_depth)

        # The walk ends past the last leaf.
        self.assertEqual(bds_state['leaf_index'], 2**tree_depth)


if __name__ == "__main__":
  unittest.main()
