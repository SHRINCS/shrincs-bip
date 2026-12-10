#include <stddef.h>
#include <stdint.h>
#include <string.h>

#include "params.h"
#include "api.h"
#include "context.h"
#include "address.h"
#include "fors.h"
#include "hash.h"
#include "merkle.h"

size_t compat_pk_bytes(void)
{
    return SPX_PK_BYTES;
}

size_t compat_sk_bytes(void)
{
    return SPX_SK_BYTES;
}

size_t compat_sig_bytes(void)
{
    return SPX_BYTES;
}

size_t compat_seed_bytes(void)
{
    return CRYPTO_SEEDBYTES;
}

/* crypto_sign_signature, with the message randomizer supplied by the caller so that
   signing is reproducible. Format sk: [SK_SEED || SK_PRF || PUB_SEED || root]. */
void compat_sign(uint8_t *sig, const uint8_t *sk, const uint8_t *optrand,
                 const uint8_t *m, size_t mlen)
{
    spx_ctx ctx;
    const unsigned char *sk_prf = sk + SPX_N;
    const unsigned char *pk = sk + 2 * SPX_N;
    unsigned char mhash[SPX_FORS_MSG_BYTES];
    unsigned char root[SPX_N];
    uint32_t i;
    uint64_t tree;
    uint32_t idx_leaf;
    uint32_t wots_addr[8] = {0};
    uint32_t tree_addr[8] = {0};

    memcpy(ctx.sk_seed, sk, SPX_N);
    memcpy(ctx.pub_seed, pk, SPX_N);
    initialize_hash_function(&ctx);

    set_type(wots_addr, SPX_ADDR_TYPE_WOTS);
    set_type(tree_addr, SPX_ADDR_TYPE_HASHTREE);

    gen_message_random(sig, sk_prf, optrand, m, mlen, &ctx);
    hash_message(mhash, &tree, &idx_leaf, sig, pk, m, mlen, &ctx);
    sig += SPX_N;

    set_tree_addr(wots_addr, tree);
    set_keypair_addr(wots_addr, idx_leaf);

    fors_sign(sig, root, mhash, &ctx, wots_addr);
    sig += SPX_FORS_BYTES;

    for (i = 0; i < SPX_D; i++) {
        set_layer_addr(tree_addr, i);
        set_tree_addr(tree_addr, tree);
        copy_subtree_addr(wots_addr, tree_addr);
        set_keypair_addr(wots_addr, idx_leaf);
        merkle_sign(sig, root, &ctx, wots_addr, tree_addr, idx_leaf);
        sig += SPX_WOTS_BYTES + SPX_TREE_HEIGHT * SPX_N;

        idx_leaf = (uint32_t)(tree & ((1ull << SPX_TREE_HEIGHT) - 1));
        tree = tree >> SPX_TREE_HEIGHT;
    }
}