import unittest

from impl.shrincs import SPHX_FORS_COUNT, SPHX_FORS_HEIGHT, base_2b, slh_dsa_digest_message


class SlhDsaDigestTest(unittest.TestCase):
  def test_digest_field_extraction(self):
    randomizer = bytes(range(16))
    pk_seed = bytes(range(16, 32))
    sl_root = bytes(range(32, 48))

    # The first 24 bytes of H_msg_sl, grouped by field, computed with hashlib:
    # 37a2f87d72f988be33a67ab0fb0752f6cb | bc9a951805 | 6588
    fors_digest, tree_index, leaf_index = slh_dsa_digest_message(
      randomizer, pk_seed, sl_root, b"shrincs"
    )

    # FORS reads the first 130 bits of its 17-byte field.
    self.assertEqual(fors_digest, bytes.fromhex("37a2f87d72f988be33a67ab0fb0752f6cb"))
    self.assertEqual(
      base_2b(fors_digest, SPHX_FORS_HEIGHT, SPHX_FORS_COUNT),
      [1780, 3041, 7865, 3992, 4476, 3305, 5077, 4347, 234, 3035],
    )
    # The tree and leaf indexes use the low 36 and 9 bits, respectively.
    self.assertEqual(tree_index, 0xc9a951805)
    self.assertEqual(leaf_index, 0x188)


if __name__ == "__main__":
  unittest.main()
