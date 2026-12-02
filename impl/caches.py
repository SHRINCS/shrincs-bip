# SHRINCS signer cache implementation
#
# Optional, signer-side cache constructions for SHRINCS signers, specified in
# docs/CACHE_MANAGEMENT.md. Caching is not consensus-relevant: it changes
# neither the signatures a keypair produces, nor their encoding, nor the
# verifier. Every function here is validated by the tests in tests/caches,
# directly or indirectly against the naive algorithms in shrincs.py.

from .shrincs import *


def xmss_leaf_cache_gen(
    sk_seed: Bytes[16], pk_seed: Bytes[16], layer: UInt8, tree_address: UInt64
) -> Array[Bytes[16], 2**SPHX_XMSS_HEIGHT]:
  """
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
  """
  leaf_cache = [b''] * 2**SPHX_XMSS_HEIGHT
  for leaf_index in range(2**SPHX_XMSS_HEIGHT):
    leaf_cache[leaf_index] = wots_tw_pubkey_gen(sk_seed, pk_seed, layer, tree_address, leaf_index)
  return leaf_cache

def xmss_node_from_cache(
    leaf_cache: Array[Bytes[16], 2**SPHX_XMSS_HEIGHT],
    node_index: UInt32,
    node_height: UInt32,
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
) -> Bytes[16]:
  """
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
  """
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

def xmss_sign_from_cache(
    message: Bytes[16],
    sk_seed: Bytes[16],
    leaf_cache: Array[Bytes[16], 2**SPHX_XMSS_HEIGHT],
    keypair_index: UInt32,
    pk_seed: Bytes[16],
    layer: UInt8,
    tree_address: UInt64,
) -> Bytes[SPHX_XMSS_SIGNATURE_SIZE]:
  """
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
  """
  # Sign the message with WOTS-TW.
  sig = wots_tw_sign(message, sk_seed, pk_seed, layer, tree_address, keypair_index)

  # Append the Merkle authentication path.
  for j in range(SPHX_XMSS_HEIGHT):
    sibling_index = (keypair_index >> j) ^ 1
    sig += xmss_node_from_cache(leaf_cache, sibling_index, j, pk_seed, layer, tree_address)

  return sig

def uxmss_cache_gen(
    sk_seed: Bytes[16], pk_seed: Bytes[16], tree_depth: UInt8
) -> dict[tuple[UInt64, UInt8], Bytes[16]]:
  """
  The UXMSS cache generation function. Computes the WOTS+C public keys of every leaf in a UXMSS tree.

  - Inputs:
    - `sk_seed`: a 16-byte secret.
    - `pk_seed`: a 16-byte public seed.
    - `tree_depth`: an 8-bit unsigned integer, the depth of the UXMSS tree.
  - Output:
    - a dictionary mapping `(node_index, node_height)` positions to 16-byte WOTS+C public key hashes: `tree_depth + 1` leaves in total.

  This function is only used in the stateful path, and only by the signer.
  """
  assert tree_depth >= 1

  cache = {}

  # The deepest layer holds two WOTS+C leaves; every layer above holds one, as the right sibling of the spine.
  # A UXMSS tree is unbalanced, hence `tree_balanced` is false.
  deepest_height = FXMSS_HEIGHT - tree_depth
  cache[(0, deepest_height)] = fxmss_node(sk_seed, 0, deepest_height, pk_seed, False, tree_depth)
  for node_height in range(deepest_height, FXMSS_HEIGHT):
    cache[(1, node_height)] = fxmss_node(sk_seed, 1, node_height, pk_seed, False, tree_depth)

  return cache

def uxmss_auth_path(
    uxmss_cache: dict[tuple[UInt64, UInt8], Bytes[16]],
    leaf_index: UInt64,
    leaf_height: UInt8,
    pk_seed: Bytes[16],
    tree_depth: UInt8,
) -> list[Bytes[16]]:
  """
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
  """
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
  """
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
  """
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

def bds_state_init(
    sk_seed: Bytes[16], pk_seed: Bytes[16], tree_depth: UInt8, bds_k: UInt8
) -> dict:
  """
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
  """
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

def bds_auth_path(bds_state: dict, leaf_index: UInt64) -> list[Bytes[16]]:
  """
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
  """
  # The state may only confirm the leaf selected from the state counter.
  assert bds_state['leaf_index'] == leaf_index
  return list(bds_state['auth'])

def bds_treehash_update(
    bds_state: dict, sk_seed: Bytes[16], pk_seed: Bytes[16], tree_depth: UInt8
) -> None:
  """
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
  """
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

def bds_state_update(
    bds_state: dict, sk_seed: Bytes[16], pk_seed: Bytes[16], tree_depth: UInt8
) -> None:
  """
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
  """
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

def bds_state_sync(
    bds_state: dict, leaf_index: UInt64, sk_seed: Bytes[16], pk_seed: Bytes[16], tree_depth: UInt8
) -> bool:
  """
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
  """
  if bds_state['leaf_index'] > leaf_index:
    return False # the state counter went backwards

  while bds_state['leaf_index'] < leaf_index:
    bds_state_update(bds_state, sk_seed, pk_seed, tree_depth)
  return True

def bds_treehash_progress(
    leaf_index: UInt64, tree_depth: UInt8, bds_k: UInt8
) -> list[Optional[UInt64]]:
  """
  The BDS treehash progress function. Computes how many leaves each treehash instance of a
  BDS state has consumed for the node it currently builds, from the position of the state
  alone. The result describes the state which `bds_state_init` and `leaf_index` state updates
  lead to, without performing them.

  - Inputs:
    - `leaf_index`: a 64-bit unsigned integer, the index of the WOTS+C leaf the BDS state is positioned at.
    - `tree_depth`: an 8-bit unsigned integer, the depth of the BXMSS tree.
    - `bds_k`: an 8-bit unsigned integer, the parameter `bds_k` of the BDS state.
  - Output:
    - a list with one entry per treehash instance `j`: the number of leaves consumed for its
      current node, which is `2**j` if the node is completed, or `None` if the instance has
      no node left to build.

  This function is only used in the stateful path, and only by the signer.

  Instance `j` is restarted by every `2**(j + 1)`-th state update, the `m`-th time on node
  `2 * m + 3` of layer `j` if the layer has that node, and every state update distributes
  `(tree_depth - bds_k) // 2` treehash updates of one leaf each. `bds_treehash_update` always
  serves the lowest active instance: while instance `k` is active, every active instance above
  it has consumed a multiple of `2**k` leaves, and so holds no stacked node below layer `k`.
  Each instance has therefore received the treehash updates which the instances below it left
  over since its restart, up to the `2**j` leaves of its node.
  """
  instance_count = tree_depth - bds_k
  budget = instance_count // 2

  progress: list[UInt64] = []
  for j in range(instance_count):
    # The state updates so far restarted instance j this many times, last on node 2 * restarts + 3.
    restarts = leaf_index >> (j + 1)
    if 2 * restarts + 3 >= 2**(tree_depth - j):
      break # that node lies beyond the edge of the tree, and so do those of the instances above
    if restarts == 0:
      progress.append(2**j) # the node computed by bds_state_init
      continue

    # The state updates since the one which restarted instance j, and the treehash updates
    # they distributed, that one included.
    since = leaf_index % 2**(j + 1)
    updates = budget * (since + 1)

    # The instances below were served first. In that time, instance k completed one node of
    # 2**k leaves per restart, and came as far with its current node as computed above.
    for k in range(j):
      updates -= (since >> (k + 1)) * 2**k + progress[k]

    progress.append(min(2**j, updates))

  # The remaining instances have no node left to build.
  return progress + [None] * (instance_count - len(progress))

def bds_state_layout(leaf_index: UInt64, tree_depth: UInt8, bds_k: UInt8) -> dict:
  """
  The BDS state layout function. Computes which nodes of the BXMSS tree a BDS state holds,
  from the position of the state alone. A node is named by its own position in the tree,
  the pair `(node_index, layer)`, as in the keys of `retain`.

  - Inputs:
    - `leaf_index`: a 64-bit unsigned integer, the index of the WOTS+C leaf the BDS state is positioned at.
    - `tree_depth`: an 8-bit unsigned integer, the depth of the BXMSS tree.
    - `bds_k`: an 8-bit unsigned integer, the parameter `bds_k` of the BDS state.
  - Output:
    - a BDS state layout: a dictionary with the fields of a BDS state, which holds the position
      of a node wherever the state holds a node. The integers of the state are part of the
      layout: `leaf_index`, `bds_k`, every `next_leaf` and the layers in every `stack`.

  This function is only used in the stateful path, and only by the signer.

  Putting the node at each position in place of that position gives the state which
  `bds_state_init` and `leaf_index` state updates lead to. Layers are counted as in `bds_state_init`.
  """
  # A state positioned past the last leaf has no layout.
  assert leaf_index < 2**tree_depth

  # The authentication path holds the sibling of the leaf's ancestor on every layer.
  auth = []
  for j in range(tree_depth):
    auth.append(((leaf_index >> j) ^ 1, j))

  # keep holds the leaf's ancestor on layer j while that ancestor is a right node below a
  # left node: that left node is computed from it when it enters the path.
  keep = {}
  for j in range(tree_depth - 1):
    if (leaf_index >> j) % 4 == 1:
      keep[j] = (leaf_index >> j, j)

  # The right node which enters the path next, on every layer below the top one.
  next_right = []
  for j in range(tree_depth - 1):
    next_right.append(2 * (leaf_index >> (j + 1)) + 3)

  # On the top layers, retain holds that node and every right node after it.
  retain = {}
  for j in range(tree_depth - bds_k, tree_depth - 1):
    for node_index in range(next_right[j], 2**(tree_depth - j), 2):
      retain[(node_index, j)] = (node_index, j)

  # On the layers below them, a treehash instance builds that node.
  progress = bds_treehash_progress(leaf_index, tree_depth, bds_k)
  treehash: list[dict] = []
  for j in range(tree_depth - bds_k):
    consumed = progress[j]
    if consumed is None:
      treehash.append({'node': None, 'next_leaf': None, 'stack': []})
    elif consumed == 2**j:
      treehash.append({'node': (next_right[j], j), 'next_leaf': None, 'stack': []})
    else:
      # The instance has consumed the leftmost leaves below its node. They split into one
      # complete subtree per one bit of their count, the largest first, and the stack holds
      # the roots of these subtrees.
      next_leaf = next_right[j] * 2**j
      stack = []
      for i in range(j):
        layer = j - 1 - i
        if (consumed >> layer) % 2 == 1:
          stack.append((layer, (next_leaf >> layer, layer)))
          next_leaf += 2**layer
      treehash.append({'node': None, 'next_leaf': next_leaf, 'stack': stack})

  return {'leaf_index': leaf_index, 'bds_k': bds_k, 'auth': auth, 'keep': keep, 'retain': retain, 'treehash': treehash}

def bds_state_nodes(bds_state: dict, tree_depth: UInt8) -> dict:
  """
  The BDS state node collection function. Collects the nodes which a BDS state holds, each
  under its position in the BXMSS tree, so that a node can be looked up by the position
  it is needed at.

  - Inputs:
    - `bds_state`: a BDS state from `bds_state_init`.
    - `tree_depth`: an 8-bit unsigned integer, the depth of the BXMSS tree.
  - Output:
    - a dictionary which maps the position `(node_index, layer)` of every node held by the
      state to that 16-byte node.

  This function is only used in the stateful path, and only by the signer.

  The positions are those of `bds_state_layout` for the leaf the state is positioned at.
  The nodes themselves are taken on trust: a state which holds other nodes than
  `bds_state_init` and the state updates gave it is not recognized as such.
  """
  bds_k = bds_state['bds_k']
  layout = bds_state_layout(bds_state['leaf_index'], tree_depth, bds_k)

  # Pair every node of the state with the position which the layout holds in its place.
  nodes = {}
  for j in range(tree_depth):
    nodes[layout['auth'][j]] = bds_state['auth'][j]
  for j in layout['keep']:
    nodes[layout['keep'][j]] = bds_state['keep'][j]
  for key in layout['retain']:
    nodes[layout['retain'][key]] = bds_state['retain'][key]
  for j in range(tree_depth - bds_k):
    th_layout = layout['treehash'][j]
    th = bds_state['treehash'][j]
    if th_layout['node'] is not None:
      nodes[th_layout['node']] = th['node']
    for i in range(len(th_layout['stack'])):
      (_, position) = th_layout['stack'][i]
      (_, node) = th['stack'][i]
      nodes[position] = node

  return nodes
