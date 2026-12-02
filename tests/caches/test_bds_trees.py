# Tests which walk whole BXMSS trees with the BDS traversal in `impl/caches.py`.
#
# `test_caches.py` checks BDS with real WOTS+C leaves, which limits it to a few
# small trees. Here the leaves are stand-ins (see `stand_in.py`), so every pair
# of tree depth and `bds_k` which `bds_state_init` accepts is walked from the
# first leaf to the last, up to `MAX_TREE_DEPTH`.

import unittest
from typing import Optional

from impl.caches import (
  bds_auth_path, bds_state_init, bds_state_layout, bds_state_nodes,
  bds_state_update, bds_treehash_progress,
)
from tests.caches.stand_in import StandInTree, stand_in_leaves
from tests.caches.test_caches import bds_node_count

# Arbitrary seeds: the traversal does not depend on their values.
SK_SEED = bytes(range(16))
PK_SEED = bytes(range(16, 32))

# The deepest tree to walk. Up to this depth there are 36 pairs of tree depth
# and `bds_k`, with up to ten treehash instances sharing up to five treehash
# updates per leaf. Walking all of them takes about a second, and comparing a
# whole state at every leaf a few seconds.
MAX_TREE_DEPTH = 12

# The deepest tree for the test of `bds_state_nodes`. Collecting the nodes of a
# state works the same in a tree of any size, and looking at every node of
# every state takes long in a tree which retains thousands of nodes.
SMALL_TREE_DEPTH = 9


def bds_parameters(max_tree_depth: int) -> list[tuple[int, int]]:
  """Returns every pair `(tree_depth, bds_k)` which `bds_state_init` accepts, up to a depth."""
  return [
    (tree_depth, bds_k)
    for tree_depth in range(2, max_tree_depth + 1)
    for bds_k in range(2, tree_depth + 1)
    if (tree_depth - bds_k) % 2 == 0
  ]

def treehash_progress(bds_state: dict) -> list[Optional[int]]:
  """
  Reads from a BDS state how many leaves each treehash instance has consumed for the node it
  currently builds: `2**j` for a completed node of instance `j`, and `None` without a node.
  """
  progress: list[Optional[int]] = []
  for (j, th) in enumerate(bds_state['treehash']):
    if th['node'] is not None:
      progress.append(2**j)
    elif th['next_leaf'] is not None:
      # Every stacked node stands for the leaves below it.
      progress.append(sum(2**layer for (layer, _) in th['stack']))
    else:
      progress.append(None)
  return progress

def fill_layout(layout: dict, tree: StandInTree) -> dict:
  """Puts the node of a tree at every position of a BDS state layout, which gives a BDS state."""
  return {
    'leaf_index': layout['leaf_index'],
    'bds_k': layout['bds_k'],
    'auth': [tree.node(*position) for position in layout['auth']],
    'keep': {j: tree.node(*position) for (j, position) in layout['keep'].items()},
    'retain': {key: tree.node(*position) for (key, position) in layout['retain'].items()},
    'treehash': [
      {
        'node': None if th['node'] is None else tree.node(*th['node']),
        'next_leaf': th['next_leaf'],
        'stack': [(layer, tree.node(*position)) for (layer, position) in th['stack']],
      }
      for th in layout['treehash']
    ],
  }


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

  # The treehash progress computed from the position alone must be the progress
  # which the state updates arrive at, at every leaf.
  def test_treehash_progress_at_every_leaf(self):
    for (tree_depth, bds_k) in bds_parameters(MAX_TREE_DEPTH):
      with self.subTest(tree_depth=tree_depth, bds_k=bds_k):
        bds_state = bds_state_init(SK_SEED, PK_SEED, tree_depth, bds_k)

        for leaf_index in range(2**tree_depth):
          self.assertEqual(
            bds_treehash_progress(leaf_index, tree_depth, bds_k),
            treehash_progress(bds_state),
            f"leaf {leaf_index}",
          )
          bds_state_update(bds_state, SK_SEED, PK_SEED, tree_depth)

  # A BDS state must hold, at every leaf, the nodes which its layout names and nothing
  # else: the layout filled from the tree must be the state.
  def test_state_layout_at_every_leaf(self):
    for (tree_depth, bds_k) in bds_parameters(MAX_TREE_DEPTH):
      with self.subTest(tree_depth=tree_depth, bds_k=bds_k):
        tree = StandInTree(SK_SEED, PK_SEED, tree_depth)
        bds_state = bds_state_init(SK_SEED, PK_SEED, tree_depth, bds_k)

        for leaf_index in range(2**tree_depth):
          filled = fill_layout(bds_state_layout(leaf_index, tree_depth, bds_k), tree)
          # Name the fields which differ. The diff of two whole states, which assertEqual
          # would print, takes long to produce and to read.
          if filled != bds_state:
            fields = [field for field in bds_state if filled[field] != bds_state[field]]
            self.fail(f"leaf {leaf_index}: the filled layout differs from the state in {fields}")
          bds_state_update(bds_state, SK_SEED, PK_SEED, tree_depth)

        # A state positioned past the last leaf has no layout.
        with self.assertRaises(AssertionError):
          bds_state_layout(2**tree_depth, tree_depth, bds_k)

  # The nodes collected from a BDS state must be all the nodes it holds, each under
  # the position it has in the tree.
  def test_state_nodes_at_every_leaf(self):
    for (tree_depth, bds_k) in bds_parameters(SMALL_TREE_DEPTH):
      with self.subTest(tree_depth=tree_depth, bds_k=bds_k):
        tree = StandInTree(SK_SEED, PK_SEED, tree_depth)
        bds_state = bds_state_init(SK_SEED, PK_SEED, tree_depth, bds_k)

        for leaf_index in range(2**tree_depth):
          nodes = bds_state_nodes(bds_state, tree_depth)
          self.assertEqual(len(nodes), bds_node_count(bds_state), f"leaf {leaf_index}")
          for (position, node) in nodes.items():
            self.assertEqual(node, tree.node(*position), f"leaf {leaf_index}, position {position}")
          bds_state_update(bds_state, SK_SEED, PK_SEED, tree_depth)


if __name__ == "__main__":
  unittest.main()
