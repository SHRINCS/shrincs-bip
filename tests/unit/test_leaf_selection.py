import unittest

from impl.shrincs import FXMSS_SHAPE_UNBALANCED, shrincs_sf_leaf_select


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

  def test_missing_counter_and_depth_zero_select_stateless_path(self):
    self.assertIsNone(shrincs_sf_leaf_select(bytes([FXMSS_SHAPE_UNBALANCED, 255]), None))
    self.assertIsNone(shrincs_sf_leaf_select(bytes([FXMSS_SHAPE_UNBALANCED, 0]), 0))
