def flip_bit(data: bytes, index: int) -> bytes:
  """
  Return a copy of `data` with the bit at index `index` flipped, counting bits
  from the most significant bit of the first byte.
  """
  if index < 0 or index >= 8 * len(data):
    raise ValueError(f'bit index {index} out of range for {len(data)}-byte input')
  mutated = bytearray(data)
  mutated[index // 8] ^= 0x80 >> (index % 8)
  return bytes(mutated)
