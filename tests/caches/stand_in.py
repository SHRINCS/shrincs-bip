# Shared module for the cache tests which walk whole trees.
#
# A WOTS+C public key costs several hundred hash calls, so tests with real
# leaves can only afford a handful of small trees. The tree traversal never
# looks inside a leaf: it only moves tree nodes around and combines them.
# `stand_in_leaves` therefore replaces `wots_c_pubkey_gen` by a single hash for
# the duration of a test. Everything above the leaves is still computed by the
# reference implementation, so a tree with stand-in leaves keeps the real
# structure and the real node addresses.
#
# `StandInTree` holds every node of such a tree, as the oracle to compare
# against.

from collections.abc import Iterator
from contextlib import contextmanager
from unittest.mock import patch

from impl import shrincs
from impl.shrincs import FXMSS_HEIGHT, FxmssTree, H, fxmss_node, sha256


def stand_in_leaf(
    sk_seed: bytes,
    pk_seed: bytes,
    node_height: int,
    node_index: int,
    tree_balanced: bool,
    tree_depth: int,
) -> bytes:
  """Stands in for `wots_c_pubkey_gen`: one hash over the same arguments."""
  position = node_height.to_bytes(1) + node_index.to_bytes(8)
  structure = bytes([tree_balanced, tree_depth])
  return sha256(b"stand-in leaf" + sk_seed + pk_seed + position + structure)[:16]

@contextmanager
def stand_in_leaves() -> Iterator[None]:
  """Replaces every WOTS+C public key computed inside the block by a stand-in leaf."""
  with patch.object(shrincs, "wots_c_pubkey_gen", stand_in_leaf):
    yield


class StandInTree:
  """
  Every node of a BXMSS tree with stand-in leaves. Layers are counted
  from the leaves: layer 0 holds the leaves and layer `tree_depth` the root.
  """
  def __init__(self, sk_seed: bytes, pk_seed: bytes, tree_depth: int):
    self.tree_depth = tree_depth
    leaf_layer = FXMSS_HEIGHT - tree_depth

    self.layers = [[
      stand_in_leaf(sk_seed, pk_seed, leaf_layer, leaf_index, True, tree_depth)
      for leaf_index in range(2**tree_depth)
    ]]
    for layer in range(1, tree_depth + 1):
      below = self.layers[-1]
      self.layers.append([
        H(
          pk_seed,
          FxmssTree(leaf_layer + layer, node_index),
          below[2 * node_index] + below[2 * node_index + 1],
        )
        for node_index in range(2**(tree_depth - layer))
      ])

    # The reference implementation must arrive at the same root, and so at the same tree.
    with stand_in_leaves():
      root = fxmss_node(sk_seed, 0, FXMSS_HEIGHT, pk_seed, True, tree_depth)
    assert self.layers[tree_depth][0] == root

  def node(self, node_index: int, layer: int) -> bytes:
    """The node at `node_index` (from the left) of `layer`."""
    return self.layers[layer][node_index]

  def auth_path(self, leaf_index: int) -> list[bytes]:
    """The authentication path of a leaf, from the leaf's sibling upwards."""
    return [self.node((leaf_index >> layer) ^ 1, layer) for layer in range(self.tree_depth)]
