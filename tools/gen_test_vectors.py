from typing import NamedTuple, Optional
from unittest.mock import patch
from impl import shrincs
from impl.shrincs import (
  Bytes, Result, FXMSS_SIGNATURE_SIZE_MIN, FXMSS_SIGNATURE_SIZE_MAX, to_bytes,
  ceildiv
)
from binascii import hexlify, unhexlify
import csv
import os
from os import path


def write_file_fingerprint(fpath: str):
  """
  Write the SHA256 hash of a file to `fpath + '.fp'`.
  Warning: reads the entire file into memory.
  """
  with open(fpath, 'rb') as fh:
    fingerprint = shrincs.sha256(fh.read())
  with open(fpath + '.fp', 'wb') as fh:
    fh.write(hexlify(fingerprint) + b'\n')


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


class KeygenVectorInput:
  """The inputs to deterministically generate a keygen test vector."""
  def __init__(self, seed: bytes, balanced: bool, depth: int):
    self.seed = seed
    self.balanced = balanced
    self.depth = depth


KEYGEN_TEST_VEC_INPUTS = [
  KeygenVectorInput(seed=b"bxmss-5", balanced=True, depth=5),
  KeygenVectorInput(seed=b"bxmss-8", balanced=True, depth=8),
  KeygenVectorInput(seed=b"uxmss-5", balanced=False, depth=5),
  KeygenVectorInput(seed=b"uxmss-6", balanced=False, depth=6),
  KeygenVectorInput(seed=b"uxmss-8", balanced=False, depth=8),
  KeygenVectorInput(seed=b"uxmss-255", balanced=False, depth=255),
]


def generate_keygen_vectors() -> None:
  rows = []
  for inp in KEYGEN_TEST_VEC_INPUTS:
    structure = bytes([shrincs.FXMSS_SHAPE_BALANCED, inp.depth]) if inp.balanced else \
                bytes([shrincs.FXMSS_SHAPE_UNBALANCED, inp.depth])
    derived = shrincs.sha256(inp.seed + b"1") + shrincs.sha256(inp.seed + b"2")
    keypair = shrincs.shrincs_keygen(derived[:48], structure)
    if isinstance(keypair, shrincs.Err):
      raise ValueError(f'key generation rejected tree structure {structure.hex()}: {keypair.error!r}')
    seckey, pubkey = keypair
    row = [derived[:48], structure, seckey, pubkey]
    rows.append([hexlify(x).decode() for x in row])

  vec_path = path.join('vectors', 'keygen.csv')
  with open(vec_path, 'w', encoding='utf-8', newline='') as fh:
    w = csv.writer(fh)
    w.writerow(['seed', 'structure', 'seckey', 'pubkey'])
    w.writerows(rows)
  write_file_fingerprint(vec_path)

class SignVectorInput:
  """The inputs to deterministically generate a valid signature test vector."""
  def __init__(
    self,
    message: bytes,
    ctx: bytes,
    seckey: bytes,
    state_ctr: Optional[int],
    opt_rand: Optional[bytes],
  ):
    self.message = message
    self.ctx = ctx
    self.seckey = seckey
    self.state_ctr = state_ctr
    self.opt_rand = opt_rand

SIGNATURES_VALID_TEST_VEC_INPUTS = [
  # UXMSS depth 6, first leaf
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"9808b8a20a3985fe718939c9346d8965" +
      b"d46620508f040f53774de8070795a061" +
      b"759a6b5e090187b5ec68cd47e03b7339" +
      b"b001fdf281e15e0cdf8f43c54ebc8a96" +
      b"0006" +
      b"08aaad9493ab2c607c3c3addfa746b6b"
    ),
    state_ctr=0,
    opt_rand=None
  ),

  # UXMSS depth 6, third leaf
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"9808b8a20a3985fe718939c9346d8965" +
      b"d46620508f040f53774de8070795a061" +
      b"759a6b5e090187b5ec68cd47e03b7339" +
      b"b001fdf281e15e0cdf8f43c54ebc8a96" +
      b"0006" +
      b"08aaad9493ab2c607c3c3addfa746b6b"
    ),
    state_ctr=2,
    opt_rand=None
  ),

  # BXMSS depth 5, 23rd leaf
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"659f1db58b8e2d879fc3915ba778c93b" +
      b"62262cbc144bf4707d0705780ba2e2e8" +
      b"fd88bc133af444b91aa77bcd01bd27dd" +
      b"a8750154f486a3e00a563d51d96729ad" +
      b"0105" +
      b"d5dab9e1d2e67006791e40f0a8e5f1a9"
    ),
    state_ctr=22,
    opt_rand=None
  ),

  # Stateless
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"9808b8a20a3985fe718939c9346d8965" +
      b"d46620508f040f53774de8070795a061" +
      b"759a6b5e090187b5ec68cd47e03b7339" +
      b"b001fdf281e15e0cdf8f43c54ebc8a96" +
      b"0006" +
      b"08aaad9493ab2c607c3c3addfa746b6b"
    ),
    state_ctr=None,
    opt_rand=None
  ),

  # UXMSS depth 16, 16th leaf: index 1 at depth 16 (2-byte leaf index)
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"a5168735b5fce7b379ea2c37b9add196" +
      b"8593dccb29d4b8ed7ef5a7c3d0fc8936" +
      b"956a036306eb40b0bcbdea1c231f06dd" +
      b"12678dc5ca6068279d30a9869c93a3cf" +
      b"0010" +
      b"1d75d4056e1b539f452b79dbd2933095"
    ),
    state_ctr=15,
    opt_rand=None
  ),

  # UXMSS depth 24, 24th leaf: index 1 at depth 24 (3-byte leaf index)
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"4ec9d3975d5d958f0e8af96fd9568648" +
      b"6c07da7b749bc1e84c139a747ced089f" +
      b"3dd54d1e7c70724be6be1d642de7045e" +
      b"3a2ca876d31a1c16d34efbc6028620ff" +
      b"0018" +
      b"1a19eddb9336bebeaf641782787d5028"
    ),
    state_ctr=23,
    opt_rand=None
  ),

  # UXMSS depth 32, 31st leaf: index 1 at depth 31
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"849f3f161d4492431accc55c6995c4a7" +
      b"8ea6f0af01653da4121c330c7ec89543" +
      b"50cc83a3f94c1e06d1922f7c1996bf51" +
      b"14dabe85ae3da81d17155287a1c2fcbe" +
      b"0020" +
      b"6d93d9b1632dd13f8c7192bb8a18d596"
    ),
    state_ctr=30,
    opt_rand=None
  ),

  # UXMSS depth 40, 39th leaf: index 1 at depth 39
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"27c470e262300e8f3f88e4b33bf3b82f" +
      b"f92984497cdb286c85c3107ab688f7db" +
      b"88292ea25cfb71cf06d546aec3856742" +
      b"1c2f2a1da29afeab06f9d2c80f5dbe96" +
      b"0028" +
      b"9ce7352723337a445135a110db1f6447"
    ),
    state_ctr=38,
    opt_rand=None
  ),

  # UXMSS depth 64, 63rd leaf: index 1 at depth 63
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"0b01ada39bf4d6d322fb8159223a54c1" +
      b"969732cf7b0fe111e163401dfd3a8273" +
      b"bd3f0d7282ea1c003115b57b430cdfe9" +
      b"c917df70edaa0dfe211fce230f48236f" +
      b"0040" +
      b"066d76ceae7231b4bc3417776170d265"
    ),
    state_ctr=62,
    opt_rand=None
  ),

  # UXMSS depth 255, 65th leaf: index 1 at depth 65, exceeding FXMSS_INDEX_BITS.
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"da5224d25101b32ec768fe5d206ec439" +
      b"c1fd6eedad5b4f07ead77a8a36b1158b" +
      b"18c9d2e2458f0582e6c6b00c8730d32e" +
      b"4f1e1570c8dba6513f40863fb1182bd0" +
      b"00ff" +
      b"3f9abe47a311611b9c19528571e21f23"
    ),
    state_ctr=64,
    opt_rand=None
  ),

  # UXMSS depth 255, 255th leaf: index 1 at depth 255
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"da5224d25101b32ec768fe5d206ec439" +
      b"c1fd6eedad5b4f07ead77a8a36b1158b" +
      b"18c9d2e2458f0582e6c6b00c8730d32e" +
      b"4f1e1570c8dba6513f40863fb1182bd0" +
      b"00ff" +
      b"3f9abe47a311611b9c19528571e21f23"
    ),
    state_ctr=254,
    opt_rand=None
  ),

  # UXMSS depth 8, first leaf, non-empty context
  SignVectorInput(
    message=b"hello",
    ctx=b"bitcoin",
    seckey=unhexlify(
      b"3edbbe89d5b82d9d2f89bdcdf480aab8" +
      b"a8de3d78576b7c58e652e26211ab0fbd" +
      b"2080979af8391a86a5ddcd3b9701474b" +
      b"0f1c1fdeba71a47d117eb9d6331af294" +
      b"0008" +
      b"98115f44cc415dd6729a5c628b9ba208"
    ),
    state_ctr=0,
    opt_rand=None
  ),

  # Stateless, non-deterministic signing with caller-provided randomness
  SignVectorInput(
    message=b"hello",
    ctx=b"",
    seckey=unhexlify(
      b"e4daa18d4d3d8f7cfe6104fe5aabb269" +
      b"3ac6fb705fa74d891ea82c91363aa8a6" +
      b"84c511b51848a5d57d3114a2aa8c84b6" +
      b"ef6fb9bb2f0fdbb52d01a406deed9c2a" +
      b"0008" +
      b"760f261e1f8153883e04df63f7e5e0b8"
    ),
    state_ctr=None,
    opt_rand=unhexlify(b"dbb99b54a5145b965c91d4ef4f9dd411")
  ),

  # Stateless, non-deterministic signing with caller-provided randomness and
  # a long message.
  SignVectorInput(
    message=b"hello this is a very long message and i hope it does not interfere"
            b"with the way message hashing works in SHRINCS or anything",
    ctx=b"",
    seckey=unhexlify(
      b"e4daa18d4d3d8f7cfe6104fe5aabb269" +
      b"3ac6fb705fa74d891ea82c91363aa8a6" +
      b"84c511b51848a5d57d3114a2aa8c84b6" +
      b"ef6fb9bb2f0fdbb52d01a406deed9c2a" +
      b"0008" +
      b"760f261e1f8153883e04df63f7e5e0b8"
    ),
    state_ctr=None,
    opt_rand=unhexlify(b"dbb99b54a5145b965c91d4ef4f9dd411")
  ),

  # Maximum-length context on the stateful path
  SignVectorInput(
    message=b"hello",
    ctx=b"x" * 255,
    seckey=unhexlify(
      b"e4daa18d4d3d8f7cfe6104fe5aabb269" +
      b"3ac6fb705fa74d891ea82c91363aa8a6" +
      b"84c511b51848a5d57d3114a2aa8c84b6" +
      b"ef6fb9bb2f0fdbb52d01a406deed9c2a" +
      b"0008" +
      b"760f261e1f8153883e04df63f7e5e0b8"
    ),
    state_ctr=0,
    opt_rand=None
  ),

  # Maximum-length context on the stateless path
  SignVectorInput(
    message=b"hello",
    ctx=b"x" * 255,
    seckey=unhexlify(
      b"e4daa18d4d3d8f7cfe6104fe5aabb269" +
      b"3ac6fb705fa74d891ea82c91363aa8a6" +
      b"84c511b51848a5d57d3114a2aa8c84b6" +
      b"ef6fb9bb2f0fdbb52d01a406deed9c2a" +
      b"0008" +
      b"760f261e1f8153883e04df63f7e5e0b8"
    ),
    state_ctr=None,
    opt_rand=None
  ),

  # Stateless, empty message
  SignVectorInput(
    message=b"",
    ctx=b"",
    seckey=unhexlify(
      b"e4daa18d4d3d8f7cfe6104fe5aabb269" +
      b"3ac6fb705fa74d891ea82c91363aa8a6" +
      b"84c511b51848a5d57d3114a2aa8c84b6" +
      b"ef6fb9bb2f0fdbb52d01a406deed9c2a" +
      b"0008" +
      b"760f261e1f8153883e04df63f7e5e0b8"
    ),
    state_ctr=None,
    opt_rand=None
  ),
]


def generate_signatures_valid_test_vectors() -> None:
  rows = []
  for fixture_number, inp in enumerate(SIGNATURES_VALID_TEST_VEC_INPUTS, start=1):
    signature = shrincs.shrincs_sign(
      inp.message,
      inp.ctx,
      inp.seckey,
      inp.state_ctr,
      inp.opt_rand
    )
    if isinstance(signature, shrincs.Err):
      raise ValueError(f'signing failed for signature vector {fixture_number}: {signature.error!r}')
    elif (signature[0] == shrincs.FXMSS_HEIGHT) != (inp.state_ctr is None):
      raise ValueError(f'signature vector {fixture_number} used unexpected signing component')

    pubkey = shrincs.shrincs_pubkey_from_seckey(inp.seckey)
    if not shrincs.shrincs_verify(inp.message, signature, inp.ctx, pubkey):
      raise ValueError(f'verification failed for signature vector {fixture_number}')

    rows.append([
      hexlify(inp.seckey).decode(),
      hexlify(pubkey).decode(),
      hexlify(inp.message).decode(),
      hexlify(inp.ctx).decode(),
      '' if inp.opt_rand is None else hexlify(inp.opt_rand).decode(),
      '' if inp.state_ctr is None else inp.state_ctr,
      hexlify(signature).decode(),
    ])

  vec_path = path.join('vectors', 'signatures_valid.csv')
  with open(vec_path, 'w', encoding='utf-8', newline='') as fh:
    w = csv.writer(fh)
    w.writerow(['seckey', 'pubkey', 'message', 'ctx', 'opt_rand', 'state_ctr', 'signature'])
    w.writerows(rows)
  write_file_fingerprint(vec_path)

class InvalidSignatureVector(NamedTuple):
  """A single negative test vector."""
  comment: str
  pubkey: bytes
  message: bytes
  ctx: bytes
  opt_rand: Optional[bytes]
  state_ctr: Optional[int]
  signature: bytes


class Fixture:
  """A valid base signature and its inputs, carried through the case builders."""
  def __init__(self, inp: SignVectorInput):
    self.inp = inp
    sig = shrincs.shrincs_sign(
      self.inp.message,
      self.inp.ctx,
      self.inp.seckey,
      self.inp.state_ctr,
      self.inp.opt_rand,
    )
    if isinstance(sig, shrincs.Err):
      raise ValueError(f'signing failed for base fixture (state_ctr={self.inp.state_ctr!r}): {sig.error!r}')
    self.pubkey = shrincs.shrincs_pubkey_from_seckey(self.inp.seckey)
    if not shrincs.shrincs_verify(self.inp.message, sig, self.inp.ctx, self.pubkey):
      raise ValueError(f'verification failed for base fixture (state_ctr={self.inp.state_ctr!r})')
    self.sig = sig
    self.path = 'stateful' if self.inp.state_ctr is not None else 'stateless'
    assert (sig[0] == shrincs.FXMSS_HEIGHT) == (self.path == 'stateless')

  def mutation(self, comment: str, **changes) -> InvalidSignatureVector:
    return InvalidSignatureVector(
      comment=comment,
      pubkey=changes.get('pubkey', self.pubkey),
      message=changes.get('message', self.inp.message),
      ctx=changes.get('ctx', self.inp.ctx),
      opt_rand=changes.get('opt_rand', self.inp.opt_rand),
      state_ctr=changes.get('state_ctr', self.inp.state_ctr),
      signature=changes.get('signature', self.sig),
    )


def message_flip(fx: Fixture) -> InvalidSignatureVector:
  if not fx.inp.message:
    return fx.mutation(
      comment=f'Empty message changed to a nonempty message ({fx.path})',
      message=b"\x00",
    )
  index = 8 * len(fx.inp.message) // 2
  return fx.mutation(
    comment=f'Bit flipped in the message ({fx.path})',
    message=flip_bit(fx.inp.message, index),
  )


def sl_root_flip(fx: Fixture) -> InvalidSignatureVector:
  """Flip a bit inside the sl_root portion of the public key."""
  index = 8 * 16 + 3
  return fx.mutation(
    comment=f'Bit flipped in the sl_root portion of the pubkey ({fx.path})',
    pubkey=flip_bit(fx.pubkey, index),
  )


def sf_root_flip(fx: Fixture) -> InvalidSignatureVector:
  """Flip a bit inside the sf_root portion of the public key."""
  index = 8 * 32 + 3
  return fx.mutation(
    comment=f'Bit flipped in the sf_root portion of the pubkey ({fx.path})',
    pubkey=flip_bit(fx.pubkey, index),
  )


def empty_pubkey(fx: Fixture) -> InvalidSignatureVector:
  return fx.mutation(
    comment=f'Empty pubkey ({fx.path})',
    pubkey=b'',
  )


def pubkey_trailing_byte(fx: Fixture) -> InvalidSignatureVector:
  return fx.mutation(
    comment=f'Pubkey longer than 48 bytes ({fx.path})',
    pubkey=fx.pubkey + b'\x00',
  )


def pk_seed_flip(fx: Fixture) -> InvalidSignatureVector:
  """Flip a bit inside the pk_seed portion of the public key."""
  return fx.mutation(
    comment=f'Bit flipped in the pk_seed portion of the pubkey ({fx.path})',
    pubkey=flip_bit(fx.pubkey, 3),
  )


def wrong_pubkey(fx: Fixture) -> InvalidSignatureVector:
  """Generate a valid public key from an independent fixed seed."""
  seed = bytes(range(48))
  sf_structure = bytes([shrincs.FXMSS_SHAPE_UNBALANCED, 1])
  keypair = shrincs.shrincs_keygen(seed, sf_structure)
  if isinstance(keypair, shrincs.Err):
    raise ValueError(f'failed to generate alternative pubkey: {keypair.error!r}')
  _, pubkey = keypair
  assert pubkey != fx.pubkey
  return fx.mutation(
    comment=f'Valid signature verified under a different pubkey ({fx.path})',
    pubkey=pubkey,
  )


def randomizer_flip(fx: Fixture) -> InvalidSignatureVector:
  """
  Flip a bit in the R field (the first 16 bytes of the signature, right
  after the indicator byte). This holds on both the stateful and the
  stateless path.
  """
  mutated = bytearray(fx.sig)
  mutated[1] ^= 0x80
  return fx.mutation(
    comment=f'Bit flipped in the randomizer ({fx.path})',
    signature=bytes(mutated),
  )


def signature_body_flip(fx: Fixture) -> InvalidSignatureVector:
  """Flip the most significant bit of the last byte of the signature body."""
  mutated = bytearray(fx.sig)
  mutated[-1] ^= 0x80
  return fx.mutation(
    comment=f'Bit flipped in the signature body ({fx.path})',
    signature=bytes(mutated),
  )


def fors_preimage_flip(fx: Fixture) -> InvalidSignatureVector:
  """Flip a bit in the first FORS preimage, after the indicator and R fields."""
  assert fx.path == 'stateless'
  return fx.mutation(
    comment='Bit flipped in the first FORS preimage (stateless)',
    signature=flip_bit(fx.sig, 8 * (1 + 16)),
  )


def intermediate_xmss_auth_flip(fx: Fixture) -> InvalidSignatureVector:
  """Flip a bit in the first authentication node in the second XMSS layer."""
  assert fx.path == 'stateless'
  offset = (
    1 + 16 + shrincs.FORS_SIGNATURE_SIZE
    + shrincs.SPHX_XMSS_SIGNATURE_SIZE + shrincs.WOTS_TW_CHAINS_SIZE
  )
  return fx.mutation(
    comment='Bit flipped in an intermediate XMSS authentication node (stateless)',
    signature=flip_bit(fx.sig, 8 * offset),
  )


def trailing_zero_byte(fx: Fixture) -> InvalidSignatureVector:
  return fx.mutation(
    comment=f'Zero byte appended to the signature ({fx.path})',
    signature=fx.sig + b'\x00',
  )


def trailing_random_bytes(fx: Fixture) -> InvalidSignatureVector:
  """
  Append 16 deterministic stand-in "random" bytes, derived from the
  fixture.
  """
  garbage = shrincs.sha256(fx.inp.message + b'trailing-random-bytes')[:16]
  return fx.mutation(
    comment=f'16 random bytes appended to the signature ({fx.path})',
    signature=fx.sig + garbage,
  )


def empty_signature(fx: Fixture) -> InvalidSignatureVector:
  return fx.mutation(
    comment=f'Empty signature ({fx.path})',
    signature=b'',
  )


def missing_context(fx: Fixture) -> InvalidSignatureVector:
  """
  Demonstrate context binding. Re-sign under an empty context and present the
  signature under a non-empty context, so the context-binding check fails.
  """
  sig = shrincs.shrincs_sign(
    fx.inp.message, b'', fx.inp.seckey, fx.inp.state_ctr, fx.inp.opt_rand
  )
  if isinstance(sig, shrincs.Err):
    raise ValueError(f'signing failed for missing-context vector: {sig.error!r}')
  return fx.mutation(
    comment=f'Context string mismatch: signature made under an empty context ({fx.path})',
    signature=sig,
    ctx=b'other-context',
  )


def extra_context(fx: Fixture) -> InvalidSignatureVector:
  """
  Demonstrate context binding. Re-sign under a non-empty context and present the
  signature under an empty context, so the context-binding check fails.
  """
  sig = shrincs.shrincs_sign(
    fx.inp.message, b'other-context', fx.inp.seckey, fx.inp.state_ctr, fx.inp.opt_rand
  )
  if isinstance(sig, shrincs.Err):
    raise ValueError(f'signing failed for extra-context vector: {sig.error!r}')
  return fx.mutation(
    comment=f'Context string mismatch: signature made under a non-empty context ({fx.path})',
    signature=sig,
    ctx=b'',
  )


def incorrect_indicator(fx: Fixture) -> InvalidSignatureVector:
  mutated = bytearray(fx.sig)
  mutated[0] ^= 0x02
  return fx.mutation(
    comment=f'Incorrect indicator byte ({fx.path})',
    signature=bytes(mutated),
  )


def incorrect_wots_c_counter(fx: Fixture) -> InvalidSignatureVector:
  assert fx.path == 'stateful'
  leaf_depth = shrincs.FXMSS_HEIGHT - fx.sig[0]
  leaf_index_size = ceildiv(min(leaf_depth, shrincs.FXMSS_INDEX_BITS), 8)
  counter_offset = 1 + 16 + leaf_index_size
  counter = (int.from_bytes(fx.sig[counter_offset:counter_offset + 2]) + 1) & 0xFFFF
  mutated = bytearray(fx.sig)
  mutated[counter_offset:counter_offset + 2] = counter.to_bytes(2)
  return fx.mutation(
    comment='Incorrect WOTS+C counter: no longer maps to the index set of the signed chains (stateful)',
    signature=bytes(mutated),
  )


def invalid_wots_c_signature(fx: Fixture) -> InvalidSignatureVector:
  assert fx.path == 'stateful'

  # Sign with a WOTS+C chain iterator that over-increments every chain by one
  # step, leaving the grinding counter untouched. Only the WOTS+C signature is
  # affected: `wots_c_pubkey_gen` calls this function with
  # stop = 2**WOTS_C_CHAIN_BITS - 1, which is clamped, so the authentication
  # path stays faithful to the tree.
  original_chain_iter = shrincs.wots_c_chain_iter

  def over_incremented_chain_iter(
    node: bytes,
    start: int,
    stop: int,
    pk_seed: bytes,
    node_height: int,
    node_index: int,
    chain_index: int,
  ) -> bytes:
    over = min(stop + 1, 2 ** shrincs.WOTS_C_CHAIN_BITS - 1)
    return original_chain_iter(
      node, start, over, pk_seed, node_height, node_index, chain_index
    )

  with patch("impl.shrincs.wots_c_chain_iter", over_incremented_chain_iter):
    sig = shrincs.shrincs_sign(
      fx.inp.message, fx.inp.ctx, fx.inp.seckey, fx.inp.state_ctr, fx.inp.opt_rand
    )

  if isinstance(sig, shrincs.Err):
    raise ValueError(f'signing failed for invalid WOTS+C signature: {sig.error!r}')

  return fx.mutation(
    comment='Invalid WOTS+C signature: correct target sum, chains not incremented correctly (stateful)',
    signature=sig,
  )


def invalid_wots_c_constant_sum(fx: Fixture) -> InvalidSignatureVector:
  """
  Sign with a grinding function that accepts the first counter whose index set
  does NOT sum to WOTS_C_CONSTANT_SUM, rather than the first one that does. The
  WOTS+C chains are then correct for some invalid-sum index set, so a correct
  constant-sum check would be the only reason verification fails for this vector.
  """
  assert fx.path == 'stateful'

  def grind_to_first_non_constant_sum(
      pk_seed: bytes,
      message_digest: bytes,
      node_height: int,
      node_index: int,
  ) -> shrincs.Result[tuple[int, list[int]], shrincs.WotsCGrindExhausted]:
    for counter in range(2 ** 16):
      hashed = shrincs.H_grind(
        pk_seed, shrincs.WotsCGrind(node_height, node_index), message_digest, counter
      )
      indexes = shrincs.base_2b(hashed, shrincs.WOTS_C_CHAIN_BITS, shrincs.WOTS_C_CHAIN_COUNT)
      if sum(indexes) != shrincs.WOTS_C_CONSTANT_SUM:
        return (counter, indexes)
    return shrincs.Err(shrincs.WotsCGrindExhausted())

  with patch("impl.shrincs.wots_c_grind_to_constant_sum", grind_to_first_non_constant_sum):
    sig = shrincs.shrincs_sign(
      fx.inp.message, fx.inp.ctx, fx.inp.seckey, fx.inp.state_ctr, fx.inp.opt_rand
    )

  if isinstance(sig, shrincs.Err):
    raise ValueError(f'signing failed for non-constant-sum WOTS+C vector: {sig.error!r}')

  return fx.mutation(
    comment="Invalid WOTS+C constant sum: chains match the index set of the carried counter,"
            " which does not sum to the target (stateful)",
    signature=sig,
  )


def invalid_fxmss_node_index(fx: Fixture) -> InvalidSignatureVector:
  """
  Overwrite the encoded FXMSS node index so it no longer points at the leaf the
  signature was made with. Where possible we use the smallest out-of-range value,
  2**leaf_depth. This should hit the verifier's check which asserts an index below
  2**leaf_depth. Otherwise the next in-range index is used.
  """
  assert fx.path == 'stateful'
  leaf_depth = shrincs.FXMSS_HEIGHT - fx.sig[0]
  leaf_index_size = ceildiv(min(leaf_depth, shrincs.FXMSS_INDEX_BITS), 8)
  index_offset = 17

  if leaf_depth < shrincs.FXMSS_INDEX_BITS and leaf_depth % 8 != 0:
    mutated_index = 2 ** leaf_depth
  else:
    leaf_index = int.from_bytes(fx.sig[index_offset:index_offset + leaf_index_size])
    mutated_index = leaf_index + 1
    assert mutated_index < 256 ** leaf_index_size

  mutated = bytearray(fx.sig)
  mutated[index_offset:index_offset + leaf_index_size] = mutated_index.to_bytes(leaf_index_size)
  return fx.mutation(
    comment='Invalid FXMSS node index (stateful)',
    signature=bytes(mutated),
  )


def wots_node_flip(fx: Fixture) -> InvalidSignatureVector:
  if fx.path == 'stateful':
    leaf_depth = shrincs.FXMSS_HEIGHT - fx.sig[0]
    leaf_index_size = ceildiv(min(leaf_depth, shrincs.FXMSS_INDEX_BITS), 8)
    node_offset = 1 + 16 + leaf_index_size + 2
  else:
    node_offset = 1 + 16 + shrincs.FORS_SIGNATURE_SIZE

  return fx.mutation(
    comment=f'Bit flipped in the first WOTS node ({fx.path})',
    signature=flip_bit(fx.sig, 8 * node_offset),
  )


def fxmss_sign_unsafe(
    message_digest: Bytes[32],
    sk_seed: Bytes[16],
    leaf_index: shrincs.UInt32,
    leaf_height: shrincs.UInt8,
    pk_seed: Bytes[16],
    tree_shape: shrincs.UInt8,
    tree_depth: shrincs.UInt8,
) -> Result[Bytes[FXMSS_SIGNATURE_SIZE_MIN:FXMSS_SIGNATURE_SIZE_MAX], shrincs.WotsCGrindExhausted]:
  """
  Sign a WOTS+C leaf at an arbitrary leaf index and append deterministic
  stand-in authentication nodes. The authentication nodes are not derived
  from a real FXMSS tree; `fxmss_pubkey_from_sig` folds them into a root
  for the given leaf index.
  """
  leaf_depth = shrincs.FXMSS_HEIGHT - leaf_height
  sig = shrincs.wots_c_sign(
    message_digest, sk_seed, pk_seed, leaf_height, leaf_index, tree_shape, tree_depth
  )
  if isinstance(sig, shrincs.Err):
    return sig # practically impossible

  # Auth path can be stubbed, does not affect the verifier.
  return sig + shrincs.zeros(16 * leaf_depth)


## Standalone invalid test vectors ##

def invalid_fxmss_node_index_vector(depth: int) -> InvalidSignatureVector:
  if depth >= shrincs.FXMSS_INDEX_BITS or depth % 8 == 0:
    raise ValueError(f'no out-of-range leaf index fits the encoding width at depth {depth}')
  leaf_height = shrincs.FXMSS_HEIGHT - depth
  leaf_index = 2 ** depth
  tree_shape = shrincs.FXMSS_SHAPE_BALANCED
  sk_seed = unhexlify(b'000102030405060708090a0b0c0d0e0f')
  pk_seed = unhexlify(b'101112131415161718191a1b1c1d1e1f')
  sl_root = unhexlify(b'202122232425262728292a2b2c2d2e2f')
  randomizer = unhexlify(b'303132333435363738393a3b3c3d3e3f')
  dummy_digest = unhexlify(
    b'404142434445464748494a4b4c4d4e4f' + b'505152535455565758595a5b5c5d5e5f'
  )
  message = b'hello'
  ctx = b''

  # Recover sf_root from a dummy signature first.
  # The recovered WOTS+C public key is independent of the digest,
  # and the auth path is all zeros, so this root is stable across
  # the two signing passes.
  dummy_signature = fxmss_sign_unsafe(
    dummy_digest, sk_seed, leaf_index, leaf_height, pk_seed, tree_shape, depth
  )
  if isinstance(dummy_signature, shrincs.Err):
    raise ValueError(f'signing failed for invalid FXMSS node index at depth {depth}: {dummy_signature.error!r}')
  sf_root = shrincs.fxmss_pubkey_from_sig(leaf_index, leaf_height, dummy_signature, dummy_digest, pk_seed)
  if sf_root is None:
    raise ValueError(f'could not recover root for invalid FXMSS node index at depth {depth}')
  bound_message = to_bytes(0, 1) + to_bytes(len(ctx), 1) + ctx + sl_root + message
  message_digest = shrincs.H_msg_sf(randomizer, pk_seed, sf_root, leaf_height, leaf_index, bound_message)

  # Re-sign for the digest bound to the recovered sf_root.
  fxmss_signature = fxmss_sign_unsafe(
    message_digest, sk_seed, leaf_index, leaf_height, pk_seed, tree_shape, depth
  )
  if isinstance(fxmss_signature, shrincs.Err):
    raise ValueError(f'signing failed for invalid FXMSS node index at depth {depth}: {fxmss_signature.error!r}')
  if shrincs.fxmss_pubkey_from_sig(leaf_index, leaf_height, fxmss_signature, message_digest, pk_seed) != sf_root:
    raise ValueError(f'recovered root mismatch for invalid FXMSS node index at depth {depth}')

  leaf_index_size = ceildiv(min(depth, shrincs.FXMSS_INDEX_BITS), 8)
  signature = (
    to_bytes(leaf_height, 1) + randomizer
    + to_bytes(leaf_index, leaf_index_size) + fxmss_signature
  )
  return InvalidSignatureVector(
    comment=f'Invalid FXMSS leaf index {leaf_index} at depth {depth} (stateful)',
    pubkey=pk_seed + sl_root + sf_root,
    message=message,
    ctx=ctx,
    opt_rand=None,
    state_ctr=None,
    signature=signature,
  )


def generate_signatures_invalid_test_vectors() -> None:
  vectors = []
  for inp in SIGNATURES_VALID_TEST_VEC_INPUTS:
    fx = Fixture(inp)

    # Generic mutations
    vectors += [
      message_flip(fx),
      sl_root_flip(fx),
      sf_root_flip(fx),
      empty_pubkey(fx),
      pubkey_trailing_byte(fx),
      pk_seed_flip(fx),
      randomizer_flip(fx),
      signature_body_flip(fx),
      wots_node_flip(fx),
      trailing_zero_byte(fx),
      trailing_random_bytes(fx),
      empty_signature(fx),
      incorrect_indicator(fx),
      missing_context(fx),
      extra_context(fx),
    ]

    # Stateful-only mutations
    if fx.path == 'stateful':
      vectors += [
        incorrect_wots_c_counter(fx),
        invalid_wots_c_signature(fx),
        invalid_wots_c_constant_sum(fx),
        invalid_fxmss_node_index(fx),
      ]

    # Stateless-only mutations
    else:
      vectors += [
        fors_preimage_flip(fx),
        intermediate_xmss_auth_flip(fx),
      ]

    vectors.append(wrong_pubkey(fx))

  vectors += [
    invalid_fxmss_node_index_vector(depth) for depth in [1, 7, 9, 15, 17, 31]
  ]

  for vec in vectors:
    if shrincs.shrincs_verify(vec.message, vec.signature, vec.ctx, vec.pubkey):
      raise ValueError(f'negative vector unexpectedly verifies: {vec.comment!r}')

  rows = []
  for vec in vectors:
    rows.append([
      vec.comment,
      hexlify(vec.pubkey).decode(),
      hexlify(vec.message).decode(),
      hexlify(vec.ctx).decode(),
      '' if vec.opt_rand is None else hexlify(vec.opt_rand).decode(),
      '' if vec.state_ctr is None else vec.state_ctr,
      hexlify(vec.signature).decode(),
    ])

  vec_path = path.join('vectors', 'signatures_invalid.csv')
  with open(vec_path, 'w', encoding='utf-8', newline='') as fh:
    w = csv.writer(fh)
    w.writerow(['comment', 'pubkey', 'message', 'ctx', 'opt_rand', 'state_ctr', 'signature'])
    w.writerows(rows)
  write_file_fingerprint(vec_path)


def generate_test_vectors() -> None:
  os.makedirs('vectors', exist_ok=True)
  generate_keygen_vectors()
  generate_signatures_valid_test_vectors()
  generate_signatures_invalid_test_vectors()

if __name__ == "__main__":
  generate_test_vectors()
