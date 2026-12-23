# Unit tests for the ADRS address classes and their serialization.

import unittest
from typing import Union

from impl.shrincs import (
  WotsTwHash, WotsTwPrf, WotsTwPk, XmssTree,
  ForsTree, ForsRoots, ForsPrf,
  WotsCHash, WotsCPrf, WotsCPk, WotsCGrind, FxmssTree,
  FXMSS_SHAPE_UNBALANCED, FXMSS_SHAPE_BALANCED,
  SL_WOTS_TW_HASH, SL_WOTS_TW_PRF, SL_WOTS_TW_PK, SL_XMSS_TREE,
  SL_FORS_TREE, SL_FORS_ROOTS, SL_FORS_PRF,
  SF_WOTS_C_HASH, SF_WOTS_C_PRF, SF_WOTS_C_PK,
  SF_WOTS_C_GRIND, SF_FXMSS_TREE,
)


# The base `Address` declares no `serialize`, so the serializing subclasses are
# named here for the type checker.
ConcreteAddress = Union[
  WotsTwHash, WotsTwPrf, WotsTwPk, XmssTree,
  ForsTree, ForsRoots, ForsPrf,
  WotsCHash, WotsCPrf, WotsCPk, WotsCGrind, FxmssTree,
]


class AddressSerializationTest(unittest.TestCase):
  def assert_serializes_to(self, address: ConcreteAddress, address_type: int, payload: bytes) -> None:
    self.assertEqual(len(payload), 12)
    expected = (
      address.height.to_bytes(1, "big")
      + address.index.to_bytes(8, "big")
      + address_type.to_bytes(1, "big")
      + payload
    )
    self.assertEqual(address.serialize(), expected)
    self.assertEqual(len(address.serialize()), 22)

  # Every one of the twelve `Address` subclasses must serialize
  # to exactly 22 bytes: the 9-byte common prefix (`height`, `index`), a
  # one-byte address type flag, and a 12-byte payload of three 32-bit words.
  def test_address_serialization(self):
    height = 7
    index = 0x0102030405060708
    keypair_index = 0x11121314
    chain_index = 0x21222324
    tree_height = 0x32333434
    hash_index = 0x41424344
    tree_index = 0x51525354
    zero_word = bytes(4)

    cases: list[tuple[str, ConcreteAddress, int, bytes]] = [
      (
        "WotsTwHash",
        WotsTwHash(
          height=height,
          index=index,
          keypair_index=keypair_index,
          chain_index=chain_index,
          hash_index=hash_index,
        ),
        SL_WOTS_TW_HASH,
        keypair_index.to_bytes(4, "big") + chain_index.to_bytes(4, "big") + hash_index.to_bytes(4, "big"),
      ),
      (
        "WotsTwPrf",
        WotsTwPrf(
          height=height,
          index=index,
          keypair_index=keypair_index,
          chain_index=chain_index,
        ),
        SL_WOTS_TW_PRF,
        keypair_index.to_bytes(4, "big") + chain_index.to_bytes(4, "big") + zero_word,
      ),
      (
        "WotsTwPk",
        WotsTwPk(height=height, index=index, keypair_index=keypair_index),
        SL_WOTS_TW_PK,
        keypair_index.to_bytes(4, "big") + zero_word + zero_word,
      ),
      (
        "XmssTree",
        XmssTree(height=height, index=index, tree_height=tree_height, tree_index=tree_index),
        SL_XMSS_TREE,
        zero_word + tree_height.to_bytes(4, "big") + tree_index.to_bytes(4, "big"),
      ),
      (
        "ForsTree",
        ForsTree(
          height=height,
          index=index,
          keypair_index=keypair_index,
          tree_height=tree_height,
          tree_index=tree_index,
        ),
        SL_FORS_TREE,
        keypair_index.to_bytes(4, "big") + tree_height.to_bytes(4, "big") + tree_index.to_bytes(4, "big"),
      ),
      (
        "ForsRoots",
        ForsRoots(height=height, index=index, keypair_index=keypair_index),
        SL_FORS_ROOTS,
        keypair_index.to_bytes(4, "big") + zero_word + zero_word,
      ),
      (
        "ForsPrf",
        ForsPrf(height=height, index=index, keypair_index=keypair_index, tree_index=tree_index),
        SL_FORS_PRF,
        keypair_index.to_bytes(4, "big") + zero_word + tree_index.to_bytes(4, "big"),
      ),
      (
        "WotsCHash",
        WotsCHash(height=height, index=index, chain_index=chain_index, hash_index=hash_index),
        SF_WOTS_C_HASH,
        zero_word + chain_index.to_bytes(4, "big") + hash_index.to_bytes(4, "big"),
      ),
      (
        "WotsCPrf (balanced)",
        WotsCPrf(
          height=height,
          index=index,
          tree_shape=FXMSS_SHAPE_BALANCED,
          tree_depth=0x92,
          chain_index=chain_index,
        ),
        SF_WOTS_C_PRF,
        bytes([FXMSS_SHAPE_BALANCED, 0x92]) + bytes(2) + chain_index.to_bytes(4, "big") + zero_word,
      ),
      (
        "WotsCPrf (unbalanced)",
        WotsCPrf(
          height=height,
          index=index,
          tree_shape=FXMSS_SHAPE_UNBALANCED,
          tree_depth=0x93,
          chain_index=chain_index,
        ),
        SF_WOTS_C_PRF,
        bytes([FXMSS_SHAPE_UNBALANCED, 0x93]) + bytes(2) + chain_index.to_bytes(4, "big") + zero_word,
      ),
      (
        "WotsCPrf (custom shape)",
        WotsCPrf(
          height=height,
          index=index,
          tree_shape=0xC2,
          tree_depth=0x94,
          chain_index=chain_index,
        ),
        SF_WOTS_C_PRF,
        bytes([0xC2, 0x94]) + bytes(2) + chain_index.to_bytes(4, "big") + zero_word,
      ),
      (
        "WotsCPk",
        WotsCPk(height=height, index=index),
        SF_WOTS_C_PK,
        zero_word + zero_word + zero_word,
      ),
      (
        "WotsCGrind",
        WotsCGrind(height=height, index=index),
        SF_WOTS_C_GRIND,
        zero_word + zero_word + zero_word,
      ),
      (
        "FxmssTree",
        FxmssTree(height=height, index=index),
        SF_FXMSS_TREE,
        zero_word + zero_word + zero_word,
      ),
    ]

    for name, address, address_type, payload in cases:
      with self.subTest(address=name):
        self.assert_serializes_to(address, address_type, payload)

  # Two addresses of different classes with identical field values must not
  # collide, i.e. the type flag is part of the serialization.
  def test_address_types_are_distinguished(self):
    common = dict(height=0, index=0)
    self.assertNotEqual(WotsCPk(**common).serialize(), WotsCGrind(**common).serialize())
    self.assertNotEqual(WotsCGrind(**common).serialize(), FxmssTree(**common).serialize())
    self.assertNotEqual(WotsCPk(**common).serialize(), FxmssTree(**common).serialize())

  # Every distinct FXMSS tree structure must yield a distinct WOTS+C PRF address.
  def test_wots_c_prf_distinguishes_every_tree_structure(self):
    addresses = {
      WotsCPrf(height=7, index=1, tree_shape=shape, tree_depth=depth, chain_index=3).serialize()
      for shape in range(256)
      for depth in range(256)
    }
    self.assertEqual(len(addresses), 256 * 256)


if __name__ == "__main__":
  unittest.main()
