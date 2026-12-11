import unittest

from impl.shrincs import (
  BXMSS_MAX_DEPTH, FXMSS_HEIGHT, FXMSS_INDEX_BITS, FXMSS_SHAPE_BALANCED,
  FXMSS_SHAPE_UNBALANCED, shrincs_sf_leaf_select
)


class UxmssLeafSelectionTest(unittest.TestCase):
  def test_each_usable_counter_selects_a_distinct_leaf(self):
    # For a positive-depth UXMSS tree, counters 0 through depth are usable.
    # The last two leaves have the same height and must have distinct indexes.
    for depth in range(1, 256):
      with self.subTest(depth=depth):
        structure = bytes([FXMSS_SHAPE_UNBALANCED, depth])
        leaves = [shrincs_sf_leaf_select(structure, counter)
                  for counter in range(depth + 1)]
        self.assertNotIn(None, leaves)
        self.assertEqual(len(set(leaves)), depth + 1)
        self.assertIsNone(shrincs_sf_leaf_select(structure, depth + 1))

  # A missing counter selects no stateful leaf.
  def test_missing_counter_selects_no_leaf(self):
    self.assertIsNone(shrincs_sf_leaf_select(bytes([FXMSS_SHAPE_UNBALANCED, 255]), None))


class BxmssLeafSelectionTest(unittest.TestCase):
  # A balanced tree of depth d has 2**d leaves. Every counter below 2**d
  # selects the leaf at its own index, and every other counter is refused.
  def test_counters_below_the_leaf_count_select_a_leaf(self):
    for depth in range(1, BXMSS_MAX_DEPTH + 1):
      with self.subTest(depth=depth):
        structure = bytes([FXMSS_SHAPE_BALANCED, depth])
        height = FXMSS_HEIGHT - depth
        self.assertEqual(shrincs_sf_leaf_select(structure, 0), (0, height))
        self.assertEqual(
          shrincs_sf_leaf_select(structure, 2**depth - 1), (2**depth - 1, height)
        )
        self.assertIsNone(shrincs_sf_leaf_select(structure, 2**depth))

  def test_max_depth_boundary(self):
    depth = BXMSS_MAX_DEPTH
    structure = bytes([FXMSS_SHAPE_BALANCED, depth])
    self.assertEqual(
      shrincs_sf_leaf_select(structure, 2**depth - 1),
      (2**depth - 1, FXMSS_HEIGHT - depth),
    )
    self.assertIsNone(shrincs_sf_leaf_select(structure, 2**depth))
    self.assertIsNone(shrincs_sf_leaf_select(structure, 2**64 - 1))

  # Selected leaf indexes must be distinct, sampling counters from both ends
  # of the range.
  def test_sampled_leaves_are_distinct(self):
    for depth in range(1, 18):
      structure = bytes([FXMSS_SHAPE_BALANCED, depth])
      counters = list(range(2**depth))
      leaves = [shrincs_sf_leaf_select(structure, counter) for counter in counters]
      self.assertNotIn(None, leaves)
      self.assertEqual(len(set(leaves)), len(counters))
