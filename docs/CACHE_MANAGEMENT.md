# Cache Management for SHRINCS Signers

This document specifies three optional cache constructions for components of the SHRINCS signature. Caching is only a signer-side technique to speed up signature generation; it doesn't affect the verification functions.

| Signature Type | Cache | Cache Size | Average Signing Cost in SHA256 Compressions |
|-|-|-|-|
| Stateless | [Stateless Cache](#the-stateless-cache) | <!-- CONST START SL_LEAF_CACHE_SIZE -->8192<!-- CONST END SL_LEAF_CACHE_SIZE --> bytes | <!-- CONST START STATELESS_SIGN_CACHED_COMPRESSIONS_AVG -->1415959<!-- CONST END STATELESS_SIGN_CACHED_COMPRESSIONS_AVG --> |
| Stateful (UXMSS; depth 255) | [UXMSS Cache](#the-uxmss-cache) | <!-- CONST START UXMSS_255_CACHE_SIZE -->4096<!-- CONST END UXMSS_255_CACHE_SIZE --> bytes | <!-- CONST START UXMSS_255_SIGN_CACHED_COMPRESSIONS_AVG -->471<!-- CONST END UXMSS_255_SIGN_CACHED_COMPRESSIONS_AVG --> |
| Stateful (BXMSS; depth 10) | [BXMSS Cache](#the-bxmss-cache); `bds_k = 2` | <!-- CONST START BXMSS_10_BDS_STATE_SIZE -->496<!-- CONST END BXMSS_10_BDS_STATE_SIZE --> bytes | <!-- CONST START BXMSS_10_BDS_SIGN_COMPRESSIONS_AVG -->2433<!-- CONST END BXMSS_10_BDS_SIGN_COMPRESSIONS_AVG --> |
| Stateful (BXMSS; depth 20) | [BXMSS Cache](#the-bxmss-cache); `bds_k = 2` | <!-- CONST START BXMSS_20_BDS_STATE_SIZE -->1056<!-- CONST END BXMSS_20_BDS_STATE_SIZE --> bytes | <!-- CONST START BXMSS_20_BDS_SIGN_COMPRESSIONS_AVG -->5042<!-- CONST END BXMSS_20_BDS_SIGN_COMPRESSIONS_AVG --> |

The pseudocode below is generated from the reference implementation by [`pydoc_insert.py`](../pydoc_insert.py), like the specification itself, so code and documentation cannot drift apart.

## The Stateless Cache

Every stateless signature contains a top-layer tree signature. A cold signer regenerates this tree for each stateless signature: `2**SPHX_XMSS_HEIGHT` WOTS-TW leaves.

The stateless cache stores the WOTS-TW public keys of the top-layer tree: `2**SPHX_XMSS_HEIGHT` hashes of 16 bytes each, or <!-- CONST START SL_LEAF_CACHE_SIZE -->8192<!-- CONST END SL_LEAF_CACHE_SIZE --> bytes in total. The cache is filled once by `xmss_leaf_cache_gen`, with `layer = SPHX_LAYER_COUNT - 1` and `tree_address = 0`.

To use the cache, the signer substitutes `xmss_sign_from_cache` for `xmss_sign` at the top layer of `hypertree_sign` (that is, when `j == SPHX_LAYER_COUNT - 1`). The internal Merkle nodes above the cached leaves are recomputed on demand by `xmss_node_from_cache`. This reduces the cost of signing the top layer from <!-- CONST START STATELESS_XMSS_SIGN_COMPRESSIONS_AVG -->292065<!-- CONST END STATELESS_XMSS_SIGN_COMPRESSIONS_AVG --> to <!-- CONST START STATELESS_XMSS_SIGN_CACHED_COMPRESSIONS_AVG -->795<!-- CONST END STATELESS_XMSS_SIGN_CACHED_COMPRESSIONS_AVG --> compressions on average, and the total cost of a stateless signature from <!-- CONST START STATELESS_SIGN_COMPRESSIONS_AVG -->1707229<!-- CONST END STATELESS_SIGN_COMPRESSIONS_AVG --> to <!-- CONST START STATELESS_SIGN_CACHED_COMPRESSIONS_AVG -->1415959<!-- CONST END STATELESS_SIGN_CACHED_COMPRESSIONS_AVG --> compressions - a speedup of <!-- CONST START STATELESS_SIGN_CACHED_SPEED_RATIO -->1.21<!-- CONST END STATELESS_SIGN_CACHED_SPEED_RATIO -->x.

### `xmss_leaf_cache_gen(...)`

<!-- DOC START xmss_leaf_cache_gen -->
The XMSS cache generation function. Computes the WOTS-TW public keys of every leaf in the XMSS tree
at `layer` and `tree_address`, for reuse across signatures as a leaf cache.

- Inputs:
  - `sk_seed`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
  - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
- Output:
  - a list of `2**SPHX_XMSS_HEIGHT` 16-byte WOTS-TW public key hashes, ordered by leaf index.

This function is only used in the stateless path, and only by the signer.

```py
def xmss_leaf_cache_gen(
    sk_seed: Bytes[16], pk_seed: Bytes[16], layer: UInt8, tree_address: UInt64
) -> Array[Bytes[16], 2**SPHX_XMSS_HEIGHT]:
  leaf_cache = [b''] * 2**SPHX_XMSS_HEIGHT
  for leaf_index in range(2**SPHX_XMSS_HEIGHT):
    leaf_cache[leaf_index] = wots_tw_pubkey_gen(sk_seed, pk_seed, layer, tree_address, leaf_index)
  return leaf_cache
```
<!-- DOC END xmss_leaf_cache_gen -->

### `xmss_node_from_cache(...)`

<!-- DOC START xmss_node_from_cache -->
The cached XMSS node calculation function. Similar to `xmss_node`, but reads WOTS-TW public
keys from `leaf_cache` instead of regenerating them, and requires no secret key.

- Inputs:
  - `leaf_cache`: the WOTS-TW public keys of the tree, from `xmss_leaf_cache_gen`.
  - `node_index`: a 32-bit unsigned integer, the index (from the left) of the node in the XMSS layer.
  - `node_height`: a 32-bit unsigned integer, the height (from the bottom) of the node in the XMSS layer.
  - `pk_seed`: a 16-byte public seed.
  - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
  - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
- Output:
  - a 16-byte XMSS node hash.

This function is only used in the stateless path, and only by the signer.

```py
def xmss_node_from_cache(
    leaf_cache: Array[Bytes[16], 2**SPHX_XMSS_HEIGHT],
    node_index: UInt32,
    node_height: UInt32,
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
) -> Bytes[16]:
  if node_height == 0: # Bottom layer: read the WOTS-TW pubkey hash from the cache.
    return leaf_cache[node_index]

  # Recursively derive the left/right child nodes.
  lchild_index = node_index << 1
  child_height = node_height - 1
  lchild = xmss_node_from_cache(
    leaf_cache, lchild_index, child_height, pk_seed, layer, tree_address
  )
  rchild = xmss_node_from_cache(
    leaf_cache, lchild_index + 1, child_height, pk_seed, layer, tree_address
  )

  # Compute and return the parent node.
  parent = XmssTree(layer, tree_address, node_height, node_index)
  return H(pk_seed, parent, lchild + rchild)
```
<!-- DOC END xmss_node_from_cache -->

### `xmss_sign_from_cache(...)`

<!-- DOC START xmss_sign_from_cache -->
XMSS signing from cache. Equivalent to `xmss_sign`, but computes the Merkle
authentication path from `leaf_cache` instead of regenerating every WOTS-TW leaf.

- Inputs:
  - `message`: a 16-byte message to sign.
  - `sk_seed`: a 16-byte secret.
  - `leaf_cache`: the WOTS-TW public keys of the tree, from `xmss_leaf_cache_gen`.
  - `keypair_index`: a 32-bit unsigned integer, the index of the WOTS-TW keypair to sign with.
  - `pk_seed`: a 16-byte public seed.
  - `layer`: an 8-bit unsigned integer, the hypertree layer of the XMSS tree.
  - `tree_address`: a 64-bit unsigned integer, the index of the XMSS tree in its layer.
- Output:
  - a `SPHX_XMSS_SIGNATURE_SIZE`-byte signature.

This function is only used in the stateless path, and only by the signer.

```py
def xmss_sign_from_cache(
    message: Bytes[16],
    sk_seed: Bytes[16],
    leaf_cache: Array[Bytes[16], 2**SPHX_XMSS_HEIGHT],
    keypair_index: UInt32,
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
) -> Bytes[SPHX_XMSS_SIGNATURE_SIZE]:
  # Sign the message with WOTS-TW.
  sig = wots_tw_sign(message, sk_seed, pk_seed, layer, tree_address, keypair_index)

  # Append the Merkle authentication path.
  for j in range(SPHX_XMSS_HEIGHT):
    sibling_index = (keypair_index >> j) ^ 1
    sig += xmss_node_from_cache(leaf_cache, sibling_index, j, pk_seed, layer, tree_address)

  return sig
```
<!-- DOC END xmss_sign_from_cache -->

## The UXMSS Cache

A UXMSS tree of depth `d` requires calculating `2*d + 1` nodes in total: one WOTS+C leaf per layer (an exception is the deepest layer), joined by the internal spine nodes. Every authentication path is included in this set: for the signing leaf at depth `k`, it is the leaf's sibling on the spine followed by the leaf public keys at depths `k - 1` through `1`.

The UXMSS cache stores the `d + 1` leaf public keys: <!-- CONST START UXMSS_255_CACHE_SIZE -->4096<!-- CONST END UXMSS_255_CACHE_SIZE --> bytes at the recommended maximum depth `d = FXMSS_HEIGHT`, or <!-- CONST START UXMSS_31_CACHE_SIZE -->512<!-- CONST END UXMSS_31_CACHE_SIZE --> bytes at depth 31. The cache is filled once by `uxmss_cache_gen`.

To sign, `uxmss_auth_path` computes the authentication path from the cache and `fxmss_sign_from_auth_path` assembles the signature. At depth 255 a signature costs about <!-- CONST START UXMSS_SIGN_CACHED_COMPRESSIONS_MIN -->345<!-- CONST END UXMSS_SIGN_CACHED_COMPRESSIONS_MIN --> SHA256 compressions at the two deepest leaves and about <!-- CONST START UXMSS_255_SIGN_CACHED_COMPRESSIONS_MAX -->599<!-- CONST END UXMSS_255_SIGN_CACHED_COMPRESSIONS_MAX --> at the first leaf (<!-- CONST START UXMSS_255_SIGN_CACHED_COMPRESSIONS_AVG -->471<!-- CONST END UXMSS_255_SIGN_CACHED_COMPRESSIONS_AVG --> on average over all leaves), instead of <!-- CONST START UXMSS_255_SIGN_COMPRESSIONS_AVG -->133326<!-- CONST END UXMSS_255_SIGN_COMPRESSIONS_AVG --> - roughly <!-- CONST START UXMSS_255_SIGN_CACHED_SPEED_RATIO -->283<!-- CONST END UXMSS_255_SIGN_CACHED_SPEED_RATIO -->x faster.

### `uxmss_cache_gen(...)`

<!-- DOC START uxmss_cache_gen -->
The UXMSS cache generation function. Computes the WOTS+C public keys of every leaf in a UXMSS tree.

- Inputs:
  - `sk_seed`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `tree_depth`: an 8-bit unsigned integer, the depth of the UXMSS tree.
- Output:
  - a dictionary mapping `(node_index, node_height)` positions to 16-byte WOTS+C public key hashes: `tree_depth + 1` leaves in total.

This function is only used in the stateful path, and only by the signer.

```py
def uxmss_cache_gen(
    sk_seed: Bytes[16], pk_seed: Bytes[16], tree_depth: UInt8
) -> dict[tuple[UInt64, UInt8], Bytes[16]]:
  assert tree_depth >= 1

  cache = {}

  # The deepest layer holds two WOTS+C leaves; every layer above holds one, as the right sibling of the spine.
  # A UXMSS tree is unbalanced, hence `tree_balanced` is false.
  deepest_height = FXMSS_HEIGHT - tree_depth
  cache[(0, deepest_height)] = fxmss_node(sk_seed, 0, deepest_height, pk_seed, False, tree_depth)
  for node_height in range(deepest_height, FXMSS_HEIGHT):
    cache[(1, node_height)] = fxmss_node(sk_seed, 1, node_height, pk_seed, False, tree_depth)

  return cache
```
<!-- DOC END uxmss_cache_gen -->

### `uxmss_auth_path(...)`

<!-- DOC START uxmss_auth_path -->
Computes the Merkle authentication path from a cache. Every path node is read from there,
except the leaf's sibling on the spine, which is recombined from the cached leaves below it.

- Inputs:
  - `uxmss_cache`: a leaf cache from `uxmss_cache_gen`.
  - `leaf_index`: a 64-bit unsigned integer, the index of the signing leaf in the FXMSS layer.
  - `leaf_height`: an 8-bit unsigned integer, the height of the signing leaf in the FXMSS tree.
  - `pk_seed`: a 16-byte public seed.
  - `tree_depth`: an 8-bit unsigned integer, the depth of the UXMSS tree.
- Output:
  - a list of `FXMSS_HEIGHT - leaf_height` 16-byte authentication path nodes, ordered from the leaf's sibling upwards.

This function is only used in the stateful path, and only by the signer.

```py
def uxmss_auth_path(
    uxmss_cache: dict[tuple[UInt64, UInt8], Bytes[16]],
    leaf_index: UInt64,
    leaf_height: UInt8,
    pk_seed: Bytes[16],
    tree_depth: UInt8,
) -> list[Bytes[16]]:
  deepest_height = FXMSS_HEIGHT - tree_depth
  leaf_depth = FXMSS_HEIGHT - leaf_height

  # The leaf's sibling: a cached leaf on the deepest layer, or a spine node recombined from the cached leaves below it.
  if leaf_height == deepest_height:
    sibling = uxmss_cache[(leaf_index ^ 1, leaf_height)]
  else:
    sibling = uxmss_cache[(0, deepest_height)]
    for node_height in range(deepest_height + 1, leaf_height + 1):
      parent = FxmssTree(node_height, 0)
      sibling = H(pk_seed, parent, sibling + uxmss_cache[(1, node_height - 1)])

  # Every node above the sibling is a cached leaf.
  auth_path = [sibling]
  for j in range(1, leaf_depth):
    auth_path.append(uxmss_cache[(1, leaf_height + j)])
  return auth_path
```
<!-- DOC END uxmss_auth_path -->

### `fxmss_sign_from_auth_path(...)`

<!-- DOC START fxmss_sign_from_auth_path -->
FXMSS signing from a precomputed authentication path. Equivalent to `fxmss_sign`, but
appends the given `auth_path` instead of regenerating its nodes with `fxmss_node`.

- Inputs:
  - `message_digest`: a 32-byte message digest.
  - `sk_seed`: a 16-byte secret.
  - `leaf_index`: a 64-bit unsigned integer, the index of the signing leaf in the FXMSS layer.
  - `leaf_height`: an 8-bit unsigned integer, the height of the signing leaf in the FXMSS tree.
  - `pk_seed`: a 16-byte public seed.
  - `tree_balanced`: a boolean, true for a balanced (BXMSS) tree and false for an
    unbalanced (UXMSS) tree.
  - `tree_depth`: an 8-bit unsigned integer, the depth of the FXMSS tree.
  - `auth_path`: a list of `FXMSS_HEIGHT - leaf_height` 16-byte authentication path nodes, ordered from the leaf's sibling upwards.
- Output:
  - a `2 + 16 * (WOTS_C_CHAIN_COUNT + FXMSS_HEIGHT - leaf_height)`-byte signature, or `Err(WotsCGrindExhausted())`.

This function is only used in the stateful path, and only by the signer.

```py
def fxmss_sign_from_auth_path(
    message_digest: Bytes[32],
    sk_seed: Bytes[16],
    leaf_index: UInt64,
    leaf_height: UInt8,
    pk_seed: Bytes[16],
    tree_balanced: bool,
    tree_depth: UInt8,
    auth_path: list[Bytes[16]],
) -> Result[Bytes[FXMSS_SIGNATURE_SIZE_MIN:FXMSS_SIGNATURE_SIZE_MAX], WotsCGrindExhausted]:
  leaf_depth = FXMSS_HEIGHT - leaf_height
  assert len(auth_path) == leaf_depth

  # Validate the leaf is positioned correctly for the specified tree structure.
  if tree_balanced:
    assert leaf_depth == tree_depth
  else:
    assert leaf_index == 1 or leaf_depth == tree_depth

  sig = wots_c_sign(
    message_digest, sk_seed, pk_seed, leaf_height, leaf_index, tree_balanced, tree_depth
  )
  if isinstance(sig, Err):
    return sig # practically impossible

  # Append the precomputed Merkle authentication path.
  return sig + concat(auth_path)
```
<!-- DOC END fxmss_sign_from_auth_path -->

## The BXMSS Cache

A BXMSS tree of depth `d` has `2**d` WOTS+C leaves, so caching it in the full form costs `16 * 2**d` bytes - 16 MiB at depth 20 (while the naive signer instead regenerates most of the tree for every signature). Because BXMSS consumes leaves strictly left to right, computing successive authentication paths cheaply is the classic Merkle tree traversal problem, and we adopt its standard solution: the BDS algorithm[^bds], also used by XMSS implementations[^xmss].

BDS rests on three observations.
1. Authentication paths overlap: moving to the next leaf, only the nodes up to the path's first left-turn change.
2. Every left node entering a path is the parent of two nodes the signer held shortly before: the BDS state remembers the required right child in `keep`, so each left node costs a single call to `H`.
3. Every right node entering a path can be built gradually in advance: a treehash instance per layer assembles the next right node of that layer a few leaves at a time, while the right nodes of the top `bds_k - 1` layers are computed once at key generation and held in `retain` forever.

Per signature, the signer then computes at most `(d - bds_k)/2 + 1` WOTS+C leaves and about `3 * (d - bds_k)/2` compression calls, while storing at most `3*d + d/2 - 3*bds_k - 2 + 2**bds_k` nodes of 16 bytes each. The parameter `bds_k` trades memory for time: it must satisfy `2 <= bds_k <= d` with `d - bds_k` even, and each increment of 2 removes one leaf computation per signature while roughly quadrupling the retained nodes.

| Stateful Structure | `bds_k` | BDS State Size | Signing Cost with BDS (avg) | Naive Signing Cost (avg) |
|-|-|-|-|-|
| BXMSS; depth 5 | 3 | <!-- CONST START BXMSS_5_BDS_STATE_SIZE -->224<!-- CONST END BXMSS_5_BDS_STATE_SIZE --> bytes | <!-- CONST START BXMSS_5_BDS_SIGN_COMPRESSIONS_AVG -->1029<!-- CONST END BXMSS_5_BDS_SIGN_COMPRESSIONS_AVG --> | <!-- CONST START BXMSS_5_SIGN_COMPRESSIONS_AVG -->16522<!-- CONST END BXMSS_5_SIGN_COMPRESSIONS_AVG --> |
| BXMSS; depth 8 | 2 | <!-- CONST START BXMSS_8_BDS_STATE_SIZE -->384<!-- CONST END BXMSS_8_BDS_STATE_SIZE --> bytes | <!-- CONST START BXMSS_8_BDS_SIGN_COMPRESSIONS_AVG -->1914<!-- CONST END BXMSS_8_BDS_SIGN_COMPRESSIONS_AVG --> | <!-- CONST START BXMSS_8_SIGN_COMPRESSIONS_AVG -->133447<!-- CONST END BXMSS_8_SIGN_COMPRESSIONS_AVG --> |
| BXMSS; depth 10 | 2 | <!-- CONST START BXMSS_10_BDS_STATE_SIZE -->496<!-- CONST END BXMSS_10_BDS_STATE_SIZE --> bytes | <!-- CONST START BXMSS_10_BDS_SIGN_COMPRESSIONS_AVG -->2433<!-- CONST END BXMSS_10_BDS_SIGN_COMPRESSIONS_AVG --> | <!-- CONST START BXMSS_10_SIGN_COMPRESSIONS_AVG -->534341<!-- CONST END BXMSS_10_SIGN_COMPRESSIONS_AVG --> |
| BXMSS; depth 12 | 2 | <!-- CONST START BXMSS_12_BDS_STATE_SIZE -->608<!-- CONST END BXMSS_12_BDS_STATE_SIZE --> bytes | <!-- CONST START BXMSS_12_BDS_SIGN_COMPRESSIONS_AVG -->2954<!-- CONST END BXMSS_12_BDS_SIGN_COMPRESSIONS_AVG --> | <!-- CONST START BXMSS_12_SIGN_COMPRESSIONS_AVG -->2137923<!-- CONST END BXMSS_12_SIGN_COMPRESSIONS_AVG --> |
| BXMSS; depth 16 | 2 | <!-- CONST START BXMSS_16_BDS_STATE_SIZE -->832<!-- CONST END BXMSS_16_BDS_STATE_SIZE --> bytes | <!-- CONST START BXMSS_16_BDS_SIGN_COMPRESSIONS_AVG -->3998<!-- CONST END BXMSS_16_BDS_SIGN_COMPRESSIONS_AVG --> | <!-- CONST START BXMSS_16_SIGN_COMPRESSIONS_AVG -->34209599<!-- CONST END BXMSS_16_SIGN_COMPRESSIONS_AVG --> |
| BXMSS; depth 20 | 2 | <!-- CONST START BXMSS_20_BDS_STATE_SIZE -->1056<!-- CONST END BXMSS_20_BDS_STATE_SIZE --> bytes | <!-- CONST START BXMSS_20_BDS_SIGN_COMPRESSIONS_AVG -->5042<!-- CONST END BXMSS_20_BDS_SIGN_COMPRESSIONS_AVG --> | <!-- CONST START BXMSS_20_SIGN_COMPRESSIONS_AVG -->547356475<!-- CONST END BXMSS_20_SIGN_COMPRESSIONS_AVG --> |

At depth 20, one kilobyte of BDS state makes stateful signing roughly <!-- CONST START BXMSS_20_BDS_SIGN_SPEED_RATIO -->108559<!-- CONST END BXMSS_20_BDS_SIGN_SPEED_RATIO -->x faster.

The signer builds the initial state with `bds_state_init`, and then produces each stateful signature as follows:
1. Select the signing leaf from the state counter with [`shrincs_sf_leaf_select`](../SHRINCS.md#shrincs_sf_leaf_select).
2. Bring the state to that leaf with `bds_state_sync`. If the state is ahead of the leaf, refuse stateful signing.
3. Persist the incremented state counter, or the record of exhaustion at the last usable counter, as in [Store-then-Sign](state.md#store-then-sign).
4. Read the leaf's authentication path with `bds_auth_path`, and generate the signature with `fxmss_sign_from_auth_path`.
5. Advance the state with `bds_state_update`, and persist it.

Unlike the other caches, a BDS state depends on the position of the next leaf, which it records in its `leaf_index` field. This field is a consistency check against the leaf selected from the state counter: `bds_auth_path` refuses a state positioned at any other leaf, and `bds_state_sync` refuses a state ahead of it. A state ahead of the counter indicates that the counter went backwards, and the signer must refuse stateful signing, as discussed in [On Managing Caches](../SHRINCS.md#on-managing-caches). The check only works in one direction: a state at or behind the counter does not show that the counter is correct, which remains the job of the counter's own storage.

A state behind the counter is expected after a power loss, or when the state is restored from a backup. A power loss between steps 3 and 5, such as a _tearing_ event when a contactless smart card leaves the reader's field[^tearing], leaves the persisted state one position behind the counter, and `j` consecutive interruptions leave it `j` positions behind. As the counter is persisted first, an interruption never leaves the state ahead of it. `bds_state_sync` then replays one update per missing position, each costing as much as the update after a signature. The update does not depend on the signed messages, so the replay reproduces exactly the state of a signer that was never interrupted. The BDSFix algorithm from the same work recovers from `j` consecutive interruptions up to 8 times faster than `j` sequential updates, and signers which expect many of them may use it instead.

Persisting the state in step 5 should be atomic, so that an interrupted write leaves either the previous or the updated state, for instance by alternating between two copies. A torn write which mixes the two is not repaired by `bds_state_sync`: signing with it fails or yields invalid signatures, which the self-verification recommended in [On Managing Caches](../SHRINCS.md#on-managing-caches) catches, and the signer then rebuilds the state with `bds_state_init` and `bds_state_sync`.

### `bds_state_init(...)`

<!-- DOC START bds_state_init -->
The BDS state initialization function. Computes the starting traversal state for a BXMSS
tree: the authentication path of leaf zero, one treehash instance per lower layer
holding the next right node of that layer, and the retained right nodes of the top
`bds_k - 1` layers below the root.

- Inputs:
  - `sk_seed`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `tree_depth`: an 8-bit unsigned integer, the depth of the BXMSS tree.
  - `bds_k`: an 8-bit unsigned integer, the memory/time trade-off parameter: `2 <= bds_k <= tree_depth`,
    with `tree_depth - bds_k` even.
- Output:
  - a BDS state: a dictionary with the fields
    - `leaf_index`: the index of the next WOTS+C leaf, whose authentication path `auth` holds.
    - `bds_k`: the parameter `bds_k`.
    - `auth`: the current authentication path, one node per layer, from the leaf's sibling upwards.
    - `keep`: nodes remembered to compute upcoming left authentication nodes, keyed by layer.
    - `retain`: precomputed right nodes of the top layers, keyed by `(node_index, layer)`.
    - `treehash`: one instance per layer `j < tree_depth - bds_k`: a completed `node`, the
      `next_leaf` it will consume, and a `stack` of partial subtree roots paired with their layers.

This function is only used in the stateful path, and only by the signer.

Layers are counted relative to the BXMSS tree: layer `j` sits at FXMSS height
`FXMSS_HEIGHT - tree_depth + j`, so layer 0 holds the WOTS+C leaves and layer `tree_depth` the root.
The initial state consists of nodes computed during key generation anyway, so
implementations may fill it as a byproduct of `shrincs_keygen`.

```py
def bds_state_init(
    sk_seed: Bytes[16], pk_seed: Bytes[16], tree_depth: UInt8, bds_k: UInt8
) -> dict:
  assert 2 <= bds_k <= tree_depth
  assert (tree_depth - bds_k) % 2 == 0

  leaf_layer = FXMSS_HEIGHT - tree_depth

  # The authentication path of leaf zero. A BXMSS tree is balanced, hence `tree_balanced` is true.
  auth = [b''] * tree_depth
  for j in range(tree_depth):
    auth[j] = fxmss_node(sk_seed, 1, leaf_layer + j, pk_seed, True, tree_depth)

  # One treehash instance per layer below the retained layers.
  treehash: list[Optional[dict]] = [None] * (tree_depth - bds_k)
  for j in range(tree_depth - bds_k):
    treehash[j] = {
      'node': fxmss_node(sk_seed, 3, leaf_layer + j, pk_seed, True, tree_depth),
      'next_leaf': None,
      'stack': [],
    }

  # Retain every future right node of the top bds_k - 1 layers below the root.
  retain = {}
  for j in range(tree_depth - bds_k, tree_depth - 1):
    for node_index in range(3, 2**(tree_depth - j), 2):
      retain[(node_index, j)] = fxmss_node(sk_seed, node_index, leaf_layer + j, pk_seed, True, tree_depth)

  return {'leaf_index': 0, 'bds_k': bds_k, 'auth': auth, 'keep': {}, 'retain': retain, 'treehash': treehash}
```
<!-- DOC END bds_state_init -->

### `bds_auth_path(...)`

<!-- DOC START bds_auth_path -->
The BDS authentication path read function. Returns the Merkle authentication path of the
WOTS+C leaf at `leaf_index`, for use with `fxmss_sign_from_auth_path`. The caller selects
the leaf from the state counter with `shrincs_sf_leaf_select`, and a BDS state positioned
at any other leaf is refused.

- Inputs:
  - `bds_state`: a BDS state from `bds_state_init`.
  - `leaf_index`: a 64-bit unsigned integer, the index of the signing leaf in the FXMSS layer.
- Output:
  - a list of `tree_depth` 16-byte authentication path nodes, from the leaf's sibling upwards.

This function is only used in the stateful path, and only by the signer.

```py
def bds_auth_path(bds_state: dict, leaf_index: UInt64) -> list[Bytes[16]]:
  # The state may only confirm the leaf selected from the state counter.
  assert bds_state['leaf_index'] == leaf_index
  return list(bds_state['auth'])
```
<!-- DOC END bds_auth_path -->

### `bds_treehash_update(...)`

<!-- DOC START bds_treehash_update -->
The BDS treehash scheduling function. Performs a single treehash update: picks the active
instance whose lowest stacked node sits on the lowest layer, consumes that instance's next
leaf, and merges it up the stack. An instance completes once the merged node reaches its target layer.

- Inputs:
  - `bds_state`: a BDS state from `bds_state_init`.
  - `sk_seed`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `tree_depth`: an 8-bit unsigned integer, the depth of the BXMSS tree.
- Output:
  - none.

This function is only used in the stateful path, and only by the signer.

```py
def bds_treehash_update(
    bds_state: dict, sk_seed: Bytes[16], pk_seed: Bytes[16], tree_depth: UInt8
) -> None:
  leaf_layer = FXMSS_HEIGHT - tree_depth

  # Pick the instance to receive this update.
  best, best_low = None, 0
  for j in range(len(bds_state['treehash'])):
    th = bds_state['treehash'][j]
    if th['next_leaf'] is None:
      continue # instance is completed, or was never started
    low = min((layer for (layer, _) in th['stack']), default=j)
    if best is None or low < best_low:
      best, best_low = j, low
  if best is None:
    return # no active instances remain

  # Consume the instance's next leaf and merge it up the stack.
  th = bds_state['treehash'][best]
  leaf_index = th['next_leaf']
  node = fxmss_node(sk_seed, leaf_index, leaf_layer, pk_seed, True, tree_depth)
  node_layer = 0
  while th['stack'] and th['stack'][-1][0] == node_layer:
    (_, lchild) = th['stack'].pop()
    node_layer += 1
    parent = FxmssTree(leaf_layer + node_layer, leaf_index >> node_layer)
    node = H(pk_seed, parent, lchild + node)

  if node_layer == best:
    th['node'] = node
    th['next_leaf'] = None # instance completed
  else:
    th['stack'].append((node_layer, node))
    th['next_leaf'] = leaf_index + 1
```
<!-- DOC END bds_treehash_update -->

### `bds_state_update(...)`

<!-- DOC START bds_state_update -->
The BDS state update function. Advances the state by one leaf: computes the authentication
path of the next leaf from the stored nodes, refreshes `keep` and restarts the consumed
treehash instances.

- Inputs:
  - `bds_state`: a BDS state from `bds_state_init`.
  - `sk_seed`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `tree_depth`: an 8-bit unsigned integer, the depth of the BXMSS tree.
- Output:
  - none.

This function is only used in the stateful path, and only by the signer.

```py
def bds_state_update(
    bds_state: dict, sk_seed: Bytes[16], pk_seed: Bytes[16], tree_depth: UInt8
) -> None:
  leaf_layer = FXMSS_HEIGHT - tree_depth
  bds_k = bds_state['bds_k']
  s = bds_state['leaf_index']

  bds_state['leaf_index'] = s + 1
  if s + 1 >= 2**tree_depth:
    return # the stateful signing budget is exhausted; there is no next leaf

  # The layer of the first left-turn on the path from leaf s to the root: the
  # lowest layer whose authentication path node is about to change to a left
  # node. Equals the number of trailing one bits of s.
  tau = 0
  while (s >> tau) % 2 == 1:
    tau += 1

  # If the authentication node on layer tau sits below a left node, remember
  # it: it is the right child from which that left node will later be computed.
  if tau < tree_depth - 1 and (s >> (tau + 1)) % 2 == 0:
    bds_state['keep'][tau] = bds_state['auth'][tau]

  if tau == 0:
    # Leaf s is a left child: it becomes the bottom authentication node.
    bds_state['auth'][0] = fxmss_node(sk_seed, s, leaf_layer, pk_seed, True, tree_depth)
  else:
    # The left node entering the path on layer tau is the parent of the old
    # authentication node below it and the node remembered in keep.
    lchild = bds_state['auth'][tau - 1]
    rchild = bds_state['keep'].pop(tau - 1)
    parent = FxmssTree(leaf_layer + tau, s >> tau)
    bds_state['auth'][tau] = H(pk_seed, parent, lchild + rchild)

    # Below tau, fresh right nodes enter the path: from the treehash instances
    # on the lower layers, and from retain on the top layers.
    for j in range(tau):
      if j < tree_depth - bds_k:
        th = bds_state['treehash'][j]
        assert th['next_leaf'] is None and th['node'] is not None
        bds_state['auth'][j] = th['node']
        th['node'] = None
      else:
        needed_index = ((s + 1) >> j) ^ 1
        bds_state['auth'][j] = bds_state['retain'].pop((needed_index, j))

    # Restart the consumed treehash instances on the next right node of their
    # layer, unless that node lies beyond the edge of the tree.
    for j in range(min(tau, tree_depth - bds_k)):
      if s + 1 + 3 * 2**j < 2**tree_depth:
        bds_state['treehash'][j]['next_leaf'] = s + 1 + 3 * 2**j

  # Distribute the round's budget of treehash updates.
  for _ in range((tree_depth - bds_k) // 2):
    bds_treehash_update(bds_state, sk_seed, pk_seed, tree_depth)
```
<!-- DOC END bds_state_update -->

### `bds_state_sync(...)`

<!-- DOC START bds_state_sync -->
The BDS state synchronization function. Brings a BDS state which is behind the signing leaf
forward to it, by replaying `bds_state_update` once per missing position. The update does not
depend on the signed messages, so this reproduces exactly the state of a signer that was never
interrupted. A state falls behind when a power loss interrupts signing after the incremented
state counter is persisted, or when the state is restored from a backup.

- Inputs:
  - `bds_state`: a BDS state from `bds_state_init`.
  - `leaf_index`: a 64-bit unsigned integer, the index of the signing leaf in the FXMSS layer.
  - `sk_seed`: a 16-byte secret.
  - `pk_seed`: a 16-byte public seed.
  - `tree_depth`: an 8-bit unsigned integer, the depth of the BXMSS tree.
- Output:
  - a boolean indicating if the state is now positioned at `leaf_index`. False means the state
    is ahead of the leaf: the state counter went backwards, and the signer must refuse stateful signing.

This function is only used in the stateful path, and only by the signer.

```py
def bds_state_sync(
    bds_state: dict, leaf_index: UInt64, sk_seed: Bytes[16], pk_seed: Bytes[16], tree_depth: UInt8
) -> bool:
  if bds_state['leaf_index'] > leaf_index:
    return False # the state counter went backwards

  while bds_state['leaf_index'] < leaf_index:
    bds_state_update(bds_state, sk_seed, pk_seed, tree_depth)
  return True
```
<!-- DOC END bds_state_sync -->

## References

[^bds]: https://doi.org/10.1007/978-3-540-88403-3_5 - "Merkle Tree Traversal Revisited" by Buchmann, Dahmen, and Schneider.
[^xmss]: https://www.rfc-editor.org/rfc/rfc8391.html
[^tearing]: https://doi.org/10.1007/978-3-031-97260-7_21 - "Tearing Solutions for Tree Traversal in Stateful Hash-Based Cryptography" by El Hirch, Custers, and van Vredendaal.
