#ifndef AMALGAMATED_BUILD
// Ruby: RPCs of the HSM of DistributedCryptography on Ruby (docs/ruby-hsm-mode.md section 8, hsm.h).
//
// Normal mode (after the PIN):
// Every call takes an optional 'purpose' (86 = BIP86 wallets, the default; 84 = BIP84 wallets, since 2026-12-09): the
// account m/<purpose>'/<coin>'/0' whose HSM keys and generations are meant. The reply names it ('purpose').
//   hsm_generations {branch}                       -> {current, decrypt_only}
//   hsm_rotate {branch}                            screen: rotate -> {current, decrypt_only}
//   hsm_finish {branch, generation}                screen: finish -> {current, decrypt_only}
//   hsm_set_generation {branch, current, decrypt_only}  after a restore, only while never rotated; screen
//   hsm_get_pubkey {network, index, generation}    7000' public key (no screen) -> {pubkey, generation}
//   hsm_enter {network, time} -> Ruby's ephemeral pubkey; hsm_enter_data {api_key: BIE1 to it}
//                                                  screen: start the HSM on Ruby -> true; Ruby is in HSM mode
// HSM mode:
//   hsm_request {op, timestamp, nonce, signature, index, generation?, message_hash?, public_key?, payload?}
#include "../hsm.h"
#include "../jade_assert.h"
#include "../jade_wally_verify.h"
#include "../keychain.h"
#include "../process.h"
#include "../seed_split.h"
#include "../sensitive.h"
#include "../ui.h"
#include "../utils/cbor_rpc.h"
#include "../utils/network.h"
#include "../utils/util.h"

#include "process_utils.h"

#include <secp256k1.h>
#include <string.h>
#include <wally_bip32.h>
#include <wally_crypto.h>

#define HSM_HELP_URL "distributedcryptography.com/ruby/hsm"
#define HSM_MAX_PAYLOAD_LEN 12288

typedef struct {
    uint32_t purpose; // always in the reply (0 = not set: the HSM mode requests)
    bool has_generations;
    hsm_generations_t generations;
    bool has_pubkey;
    uint8_t pubkey[EC_PUBLIC_KEY_LEN];
    uint32_t generation;
    size_t signature_len;
    uint8_t signature[EC_SIGNATURE_LEN];
    size_t num_points;
    uint32_t point_generations[1 + HSM_MAX_DECRYPT_ONLY];
    uint8_t points[1 + HSM_MAX_DECRYPT_ONLY][EC_PUBLIC_KEY_LEN];
} hsm_reply_t;

void reply_hsm(const void* ctx, CborEncoder* container)
{
    const hsm_reply_t* const r = (const hsm_reply_t*)ctx;
    JADE_ASSERT(r);
    const size_t fields = (r->purpose ? 1 : 0) + (r->has_generations ? 2 : 0) + (r->has_pubkey ? 1 : 0)
        + (r->generation ? 1 : 0) + (r->signature_len ? 1 : 0) + (r->num_points ? 1 : 0);
    CborEncoder map;
    CborError cberr = cbor_encoder_create_map(container, &map, fields ? fields : 1);
    JADE_ASSERT(cberr == CborNoError);
    if (!fields) {
        add_boolean_to_map(&map, "ok", true);
    }
    if (r->purpose) {
        add_uint_to_map(&map, "purpose", r->purpose);
    }
    if (r->has_generations) {
        add_uint_to_map(&map, "current", r->generations.current);
        add_uint_array_to_map(&map, "decrypt_only", r->generations.decrypt_only, r->generations.num_decrypt_only);
    }
    if (r->has_pubkey) {
        add_bytes_to_map(&map, "pubkey", r->pubkey, sizeof(r->pubkey));
    }
    if (r->generation) {
        add_uint_to_map(&map, "generation", r->generation);
    }
    if (r->signature_len) {
        add_bytes_to_map(&map, "signature", r->signature, r->signature_len);
    }
    if (r->num_points) {
        cberr = cbor_encode_text_stringz(&map, "points");
        JADE_ASSERT(cberr == CborNoError);
        CborEncoder array;
        cberr = cbor_encoder_create_array(&map, &array, r->num_points);
        JADE_ASSERT(cberr == CborNoError);
        for (size_t i = 0; i < r->num_points; ++i) {
            CborEncoder item;
            cberr = cbor_encoder_create_map(&array, &item, 2);
            JADE_ASSERT(cberr == CborNoError);
            add_uint_to_map(&item, "generation", r->point_generations[i]);
            add_bytes_to_map(&item, "point", r->points[i], EC_PUBLIC_KEY_LEN);
            cberr = cbor_encoder_close_container(&array, &item);
            JADE_ASSERT(cberr == CborNoError);
        }
        cberr = cbor_encoder_close_container(&map, &array);
        JADE_ASSERT(cberr == CborNoError);
    }
    cberr = cbor_encoder_close_container(container, &map);
    JADE_ASSERT(cberr == CborNoError);
}

static void reply(jade_process_t* process, const hsm_reply_t* r)
{
    uint8_t buf[1536];
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), r, reply_hsm);
}

static bool get_branch(jade_process_t* process, const CborValue* params, uint32_t* branch)
{
    if (!rpc_get_uint32("branch", params, branch) || !hsm_branch_valid(*branch)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "The branch is 6000 or 7000");
        return false;
    }
    return true;
}

// The optional 'purpose' (default 86)
static bool get_purpose(jade_process_t* process, const CborValue* params, uint32_t* purpose)
{
    *purpose = rpc_get_uint32_or("purpose", params, HSM_DEFAULT_PURPOSE);
    if (!hsm_purpose_valid(*purpose)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "The purpose is 84 or 86");
        return false;
    }
    return true;
}

static const char* branch_name(const uint32_t branch) { return branch == HSM_BRANCH_RUBY ? "HSM on Ruby" : "HSM"; }

// ---------------------------------------------------------------- generations

void hsm_generations_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "hsm_generations");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);
    uint32_t branch = 0, purpose = 0;
    if (!get_branch(process, &params, &branch) || !get_purpose(process, &params, &purpose)) {
        goto cleanup;
    }
    hsm_reply_t r = { .purpose = purpose, .has_generations = true };
    hsm_load_generations(purpose, branch, &r.generations);
    reply(process, &r);
cleanup:
    return;
}

void hsm_rotate_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "hsm_rotate");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);
    uint32_t branch = 0, purpose = 0;
    if (!get_branch(process, &params, &branch) || !get_purpose(process, &params, &purpose)) {
        goto cleanup;
    }
    hsm_reply_t r = { .purpose = purpose, .has_generations = true };
    hsm_load_generations(purpose, branch, &r.generations);
    hsm_generations_t* const g = &r.generations;
    if (g->num_decrypt_only >= HSM_MAX_DECRYPT_ONLY || g->current >= HSM_MAX_GENERATION) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Finish an older rotation first");
        goto cleanup;
    }

    char line1[32], line2[32];
    int ret = snprintf(line1, sizeof(line1), "Rotate the keys of the");
    JADE_ASSERT(ret > 0 && ret < sizeof(line1));
    ret = snprintf(line2, sizeof(line2), "%s: %lu -> %lu?", branch_name(branch), g->current, g->current + 1);
    JADE_ASSERT(ret > 0 && ret < sizeof(line2));
    const char* message[] = { line1, line2, "Old keys only decrypt" };
    if (!await_yesno_activity("Rotate HSM keys", message, 3, true, HSM_HELP_URL)) {
        jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "Declined on Ruby");
        goto cleanup;
    }

    memmove(g->decrypt_only + 1, g->decrypt_only, g->num_decrypt_only * sizeof(uint32_t));
    g->decrypt_only[0] = g->current;
    g->num_decrypt_only++;
    g->current++;
    if (!hsm_store_generations(purpose, branch, g)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to store the generations");
        goto cleanup;
    }
    reply(process, &r);
cleanup:
    return;
}

void hsm_finish_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "hsm_finish");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);
    uint32_t branch = 0, generation = 0, purpose = 0;
    if (!get_branch(process, &params, &branch) || !get_purpose(process, &params, &purpose)) {
        goto cleanup;
    }
    if (!rpc_get_uint32("generation", &params, &generation)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "No generation");
        goto cleanup;
    }
    hsm_reply_t r = { .purpose = purpose, .has_generations = true };
    hsm_load_generations(purpose, branch, &r.generations);
    hsm_generations_t* const g = &r.generations;
    size_t at = g->num_decrypt_only;
    for (size_t i = 0; i < g->num_decrypt_only; ++i) {
        if (g->decrypt_only[i] == generation) {
            at = i;
        }
    }
    if (generation == g->current || at == g->num_decrypt_only) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS,
            generation == g->current ? "The current generation can not be finished" : "Not a decrypt-only generation");
        goto cleanup;
    }

    char line2[32];
    const int ret = snprintf(line2, sizeof(line2), "%s generation %lu?", branch_name(branch), generation);
    JADE_ASSERT(ret > 0 && ret < sizeof(line2));
    const char* message[] = { "Finish the rotation of", line2, "Its messages can no", "longer be decrypted" };
    if (!await_yesno_activity("Finish rotation", message, 4, true, HSM_HELP_URL)) {
        jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "Declined on Ruby");
        goto cleanup;
    }
    memmove(g->decrypt_only + at, g->decrypt_only + at + 1, (g->num_decrypt_only - at - 1) * sizeof(uint32_t));
    g->num_decrypt_only--;
    if (!hsm_store_generations(purpose, branch, g)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to store the generations");
        goto cleanup;
    }
    reply(process, &r);
cleanup:
    return;
}

// After a restore of the words (or Replace Ruby): the generations the wallet had, set once
void hsm_set_generation_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "hsm_set_generation");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);
    uint32_t branch = 0, purpose = 0;
    if (!get_branch(process, &params, &branch) || !get_purpose(process, &params, &purpose)) {
        goto cleanup;
    }
    hsm_reply_t r = { .purpose = purpose, .has_generations = true };
    hsm_load_generations(purpose, branch, &r.generations);
    if (r.generations.current != 1 || r.generations.num_decrypt_only) {
        jade_process_reject_message(
            process, CBOR_RPC_BAD_PARAMETERS, "The generations of this Ruby were already set or rotated");
        goto cleanup;
    }
    hsm_generations_t g = { 0 };
    if (!rpc_get_uint32("current", &params, &g.current) || g.current < 1 || g.current > HSM_MAX_GENERATION) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid current generation");
        goto cleanup;
    }
    CborValue array;
    size_t n = 0;
    if (rpc_get_array("decrypt_only", &params, &array, &n)) {
        if (n > HSM_MAX_DECRYPT_ONLY) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Too many decrypt-only generations");
            goto cleanup;
        }
        CborValue item;
        if (cbor_value_enter_container(&array, &item) != CborNoError) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid decrypt-only generations");
            goto cleanup;
        }
        for (size_t i = 0; i < n; ++i) {
            uint64_t v = 0;
            if (!cbor_value_is_unsigned_integer(&item) || cbor_value_get_uint64(&item, &v) != CborNoError || v < 1
                || v >= g.current || hsm_generation_loaded(&g, (uint32_t)v)) {
                jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid decrypt-only generations");
                goto cleanup;
            }
            g.decrypt_only[g.num_decrypt_only++] = (uint32_t)v;
            if (cbor_value_advance_fixed(&item) != CborNoError) {
                jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid decrypt-only generations");
                goto cleanup;
            }
        }
    }

    char line2[32];
    const int ret = snprintf(line2, sizeof(line2), "%s: generation %lu", branch_name(branch), g.current);
    JADE_ASSERT(ret > 0 && ret < sizeof(line2));
    const char* message[] = { "Set the generation of", "the restored wallet", line2 };
    if (!await_yesno_activity("HSM generation", message, 3, true, HSM_HELP_URL)) {
        jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "Declined on Ruby");
        goto cleanup;
    }
    if (!hsm_store_generations(purpose, branch, &g)) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to store the generations");
        goto cleanup;
    }
    r.generations = g;
    reply(process, &r);
cleanup:
    return;
}

// ---------------------------------------------------------------- 7000' public keys (normal mode)

void hsm_get_pubkey_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "hsm_get_pubkey");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);
    CHECK_NETWORK_CONSISTENT(process);
    uint8_t privkey[EC_PRIVATE_KEY_LEN];
    SENSITIVE_PUSH(privkey, sizeof(privkey));

    uint32_t index = 0;
    if (!rpc_get_uint32("index", &params, &index) || index & 0x80000000) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid index");
        goto cleanup;
    }
    uint32_t purpose = 0;
    if (!get_purpose(process, &params, &purpose)) {
        goto cleanup;
    }
    const uint32_t wanted = rpc_get_uint32_or("generation", &params, 0);
    hsm_generations_t gens;
    hsm_load_generations(purpose, HSM_BRANCH_RUBY, &gens);
    const uint32_t generation = wanted ? wanted : gens.current;
    if (!hsm_generation_loaded(&gens, generation)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Generation not loaded");
        goto cleanup;
    }
    const bool mainnet = network_to_type(network_id) == NETWORK_TYPE_MAIN;
    if (!hsm_wallet_child_key(mainnet, purpose, HSM_BRANCH_RUBY, generation, index, privkey, sizeof(privkey))) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive the key");
        goto cleanup;
    }
    hsm_reply_t r = { .purpose = purpose, .has_pubkey = true, .generation = generation };
    JADE_WALLY_VERIFY(wally_ec_public_key_from_private_key(privkey, sizeof(privkey), r.pubkey, sizeof(r.pubkey)));
    reply(process, &r);
cleanup:
    SENSITIVE_POP(privkey);
}

// ---------------------------------------------------------------- entering HSM mode

static bool same_bytes(const uint8_t* a, const uint8_t* b, const size_t len)
{
    uint8_t diff = 0;
    for (size_t i = 0; i < len; ++i) {
        diff |= a[i] ^ b[i];
    }
    return diff == 0;
}

// NBitcoin Key.Decrypt (BIE1) of a short text with Ruby's ephemeral key: the HMAC is checked first
static bool bie1_decrypt(const uint8_t* privkey, const uint8_t* enc, const size_t enc_len, uint8_t* out,
    const size_t out_len, size_t* written)
{
    const size_t overhead = 4 + EC_PUBLIC_KEY_LEN + HMAC_SHA256_LEN;
    if (!enc || enc_len < overhead + AES_BLOCK_LEN || enc_len > overhead + out_len + AES_BLOCK_LEN
        || (enc_len - overhead) % AES_BLOCK_LEN || memcmp(enc, "BIE1", 4)) {
        return false;
    }
    uint8_t keys[SHA512_LEN];
    SENSITIVE_PUSH(keys, sizeof(keys));
    uint8_t mac[HMAC_SHA256_LEN];
    bool ok = false;
    if (bie1_shared_keys(privkey, enc + 4, keys, sizeof(keys))) {
        JADE_WALLY_VERIFY(wally_hmac_sha256(keys + 32, 32, enc, enc_len - HMAC_SHA256_LEN, mac, sizeof(mac)));
        ok = same_bytes(mac, enc + enc_len - HMAC_SHA256_LEN, sizeof(mac))
            && wally_aes_cbc(keys + 16, 16, keys, 16, enc + 4 + EC_PUBLIC_KEY_LEN, enc_len - overhead,
                   AES_FLAG_DECRYPT, out, out_len, written)
                == WALLY_OK
            && *written <= out_len;
    }
    SENSITIVE_POP(keys);
    return ok;
}

void hsm_enter_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "hsm_enter");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    uint8_t eph_privkey[EC_PRIVATE_KEY_LEN];
    SENSITIVE_PUSH(eph_privkey, sizeof(eph_privkey));
    uint8_t api_key[HSM_MAX_API_KEY_LEN + AES_BLOCK_LEN];
    SENSITIVE_PUSH(api_key, sizeof(api_key));
    GET_MSG_PARAMS(process);
    CHECK_NETWORK_CONSISTENT(process);

    uint64_t utc_time = 0;
    if (!rpc_get_uint64("time", &params, &utc_time) || utc_time < 1700000000) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid time");
        goto cleanup;
    }
    if (keychain_has_temporary()) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Not with a temporary wallet");
        goto cleanup;
    }
    uint32_t purpose = 0;
    if (!get_purpose(process, &params, &purpose)) {
        goto cleanup;
    }
    const bool mainnet = network_to_type(network_id) == NETWORK_TYPE_MAIN;

    // 1. Ruby's ephemeral key for the API key
    uint8_t eph_pubkey[EC_PUBLIC_KEY_LEN];
    if (!keychain_get_new_privatekey(eph_privkey, sizeof(eph_privkey))) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to create a key");
        goto cleanup;
    }
    JADE_WALLY_VERIFY(
        wally_ec_public_key_from_private_key(eph_privkey, sizeof(eph_privkey), eph_pubkey, sizeof(eph_pubkey)));
    jade_process_reply_to_message_bytes(&process->ctx, eph_pubkey, sizeof(eph_pubkey));

    // 2. The API key encrypted to it
    jade_process_load_in_message(process, true);
    if (IS_CURRENT_MESSAGE(process, "cancel")) {
        jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "Cancelled");
        goto cleanup;
    }
    if (!IS_CURRENT_MESSAGE(process, "hsm_enter_data")) {
        jade_process_reject_message(process, CBOR_RPC_PROTOCOL_ERROR, "Unexpected message, expecting 'hsm_enter_data'");
        goto cleanup;
    }
    {
        GET_MSG_PARAMS(process);
        const uint8_t* enc = NULL;
        size_t enc_len = 0, api_key_len = 0;
        rpc_get_bytes_ptr("api_key", &params, &enc, &enc_len);
        if (!bie1_decrypt(eph_privkey, enc, enc_len, api_key, sizeof(api_key), &api_key_len) || !api_key_len
            || api_key_len > HSM_MAX_API_KEY_LEN) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid encrypted API key");
            goto cleanup;
        }

        // The user agrees on Ruby: Ruby stops being a wallet until it restarts
        hsm_generations_t gens;
        hsm_load_generations(purpose, HSM_BRANCH_RUBY, &gens);
        char fp_line[32];
        const uint8_t* const fp = keychain_get()->xpriv.hash160;
        int ret = snprintf(fp_line, sizeof(fp_line), "%02X%02X%02X%02X BIP%lu gen %lu", fp[0], fp[1], fp[2], fp[3],
            purpose, gens.current);
        JADE_ASSERT(ret > 0 && ret < sizeof(fp_line));
        const char* message[] = { "Start the HSM on Ruby?", "Ruby stops working as", "a wallet until restart", fp_line };
        if (!await_yesno_activity("HSM on Ruby", message, 4, false, HSM_HELP_URL)) {
            jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "Declined on Ruby");
            goto cleanup;
        }
        if (!hsm_mode_enter(mainnet, purpose, api_key, api_key_len, utc_time)) {
            jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to start the HSM");
            goto cleanup;
        }
        jade_process_reply_to_message_ok(process);
        JADE_LOGI("Success: HSM mode");
    }

cleanup:
    SENSITIVE_POP(api_key);
    SENSITIVE_POP(eph_privkey);
}

// ---------------------------------------------------------------- HSM mode requests

static bool get_text(const char* field, const CborValue* params, const char** text, size_t* len)
{
    *text = NULL;
    *len = 0;
    rpc_get_string_ptr(field, params, text, len);
    return *text != NULL;
}

// The ephemeral key of a BIE1 payload in base64 ("BIE1" | pubkey 33 | ...): the first 52 characters are 39 bytes
static bool bie1_ephemeral_key(const char* payload, const size_t payload_len, uint8_t* pubkey)
{
    if (payload_len < 52) {
        return false;
    }
    char prefix[53];
    memcpy(prefix, payload, 52);
    prefix[52] = '\0';
    uint8_t bytes[39];
    size_t written = 0;
    if (wally_base64_to_bytes(prefix, 0, bytes, sizeof(bytes), &written) != WALLY_OK || written != 39
        || memcmp(bytes, "BIE1", 4)) {
        return false;
    }
    memcpy(pubkey, bytes + 4, EC_PUBLIC_KEY_LEN);
    return wally_ec_public_key_verify(pubkey, EC_PUBLIC_KEY_LEN) == WALLY_OK;
}

static bool ecdh_point(const uint8_t* privkey, const uint8_t* pubkey, uint8_t* point)
{
    const secp256k1_context* ctx = (const secp256k1_context*)wally_get_secp_context();
    secp256k1_pubkey p;
    size_t len = EC_PUBLIC_KEY_LEN;
    return secp256k1_ec_pubkey_parse(ctx, &p, pubkey, EC_PUBLIC_KEY_LEN) && secp256k1_ec_pubkey_tweak_mul(ctx, &p, privkey)
        && secp256k1_ec_pubkey_serialize(ctx, point, &len, &p, SECP256K1_EC_COMPRESSED) && len == EC_PUBLIC_KEY_LEN;
}

#define IS_OP(name) (op_len == strlen(name) && !strncmp(op, name, op_len))

void hsm_request_process(void* process_ptr)
{
    jade_process_t* process = process_ptr;
    ASSERT_CURRENT_MESSAGE(process, "hsm_request");
    JADE_ASSERT(hsm_mode_active());
    uint8_t privkey[EC_PRIVATE_KEY_LEN];
    SENSITIVE_PUSH(privkey, sizeof(privkey));
    uint8_t tweaked[EC_PRIVATE_KEY_LEN];
    SENSITIVE_PUSH(tweaked, sizeof(tweaked));
    GET_MSG_PARAMS(process);

    const char *op = NULL, *timestamp = NULL, *nonce = NULL, *signature = NULL;
    size_t op_len = 0, timestamp_len = 0, nonce_len = 0, signature_len = 0;
    if (!get_text("op", &params, &op, &op_len) || !get_text("timestamp", &params, &timestamp, &timestamp_len)
        || !get_text("nonce", &params, &nonce, &nonce_len) || !get_text("signature", &params, &signature, &signature_len)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Unauthorized");
        goto cleanup;
    }
    uint32_t index = 0;
    if (!rpc_get_uint32("index", &params, &index) || index & 0x80000000) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid index");
        goto cleanup;
    }

    // The lines of the StringToSign, from the values Ruby uses
    char lines[2][65];
    size_t num_lines = 2;
    uint8_t message_hash[SHA256_LEN];
    const char* text = NULL; // public_key or payload
    size_t text_len = 0;
    uint32_t generation = 0;
    const bool needs_hash = IS_OP("encrypt") || IS_OP("encryptToPubKey") || IS_OP("sign") || IS_OP("SignSchnorr");
    if (needs_hash && !rpc_get_n_bytes("message_hash", &params, sizeof(message_hash), message_hash)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid message_hash");
        goto cleanup;
    }
    if (IS_OP("getPubKey")) {
        hsm_hex_sha256_uint(index, lines[0]);
        num_lines = 1;
    } else if (IS_OP("getPubKeyOfGeneration")) {
        if (!rpc_get_uint32("generation", &params, &generation)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "No generation");
            goto cleanup;
        }
        hsm_hex_sha256_uint(index, lines[0]);
        hsm_hex_sha256_uint(generation, lines[1]);
    } else if (IS_OP("encryptToPubKey")) {
        if (!get_text("public_key", &params, &text, &text_len)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "No public_key");
            goto cleanup;
        }
        static const char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < SHA256_LEN; ++i) {
            lines[0][2 * i] = hex[message_hash[i] >> 4];
            lines[0][2 * i + 1] = hex[message_hash[i] & 0x0f];
        }
        lines[0][64] = '\0';
        hsm_hex_sha256((const uint8_t*)text, text_len, lines[1]);
    } else if (needs_hash) {
        static const char hex[] = "0123456789abcdef";
        for (size_t i = 0; i < SHA256_LEN; ++i) {
            lines[0][2 * i] = hex[message_hash[i] >> 4];
            lines[0][2 * i + 1] = hex[message_hash[i] & 0x0f];
        }
        lines[0][64] = '\0';
        hsm_hex_sha256_uint(index, lines[1]);
    } else if (IS_OP("decrypt") || IS_OP("reencrypt")) {
        if (!get_text("payload", &params, &text, &text_len) || text_len > HSM_MAX_PAYLOAD_LEN) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid payload");
            goto cleanup;
        }
        hsm_hex_sha256((const uint8_t*)text, text_len, lines[0]);
        hsm_hex_sha256_uint(index, lines[1]);
    } else {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Unknown operation");
        goto cleanup;
    }

    const int auth = hsm_mode_authorize(
        op, op_len, timestamp, timestamp_len, nonce, nonce_len, signature, signature_len, lines, num_lines);
    if (auth) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, auth == 2 ? "Busy" : "Unauthorized");
        goto cleanup;
    }

    hsm_reply_t r = { 0 };
    const char* recorded = NULL;
    if (IS_OP("encryptToPubKey")) {
        recorded = "encryptToPubKey";
    } else if (IS_OP("decrypt") || IS_OP("reencrypt")) {
        uint8_t eph[EC_PUBLIC_KEY_LEN];
        if (!bie1_ephemeral_key(text, text_len, eph)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid payload");
            goto cleanup;
        }
        uint32_t gens[1 + HSM_MAX_DECRYPT_ONLY];
        const size_t n = hsm_mode_generations(gens, sizeof(gens) / sizeof(gens[0]));
        for (size_t i = 0; i < n; ++i) {
            uint32_t used = 0;
            if (!hsm_mode_child_key(gens[i], index, privkey, sizeof(privkey), &used)
                || !ecdh_point(privkey, eph, r.points[r.num_points])) {
                jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to derive the key");
                goto cleanup;
            }
            r.point_generations[r.num_points++] = used;
        }
        if (IS_OP("reencrypt")) {
            uint32_t used = 0;
            JADE_ASSERT(hsm_mode_child_key(0, index, privkey, sizeof(privkey), &used));
            JADE_WALLY_VERIFY(
                wally_ec_public_key_from_private_key(privkey, sizeof(privkey), r.pubkey, sizeof(r.pubkey)));
            r.has_pubkey = true;
            r.generation = used;
        }
        recorded = IS_OP("decrypt") ? "decrypt" : "reencrypt";
    } else {
        uint32_t used = 0;
        if (!hsm_mode_child_key(generation, index, privkey, sizeof(privkey), &used)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Generation not loaded");
            goto cleanup;
        }
        r.generation = used;
        if (IS_OP("sign") || IS_OP("SignSchnorr")) {
            // HsmService signs SHA-256(SHA-256(message)) = SHA-256(message_hash)
            uint8_t hash[SHA256_LEN];
            JADE_WALLY_VERIFY(wally_sha256(message_hash, sizeof(message_hash), hash, sizeof(hash)));
            if (IS_OP("sign")) {
                JADE_WALLY_VERIFY(wally_ec_sig_from_bytes(
                    privkey, sizeof(privkey), hash, sizeof(hash), EC_FLAG_ECDSA, r.signature, EC_SIGNATURE_LEN));
                recorded = "sign";
            } else {
                // Taproot key spend: BIP341 tweak with no script tree, then BIP340
                JADE_WALLY_VERIFY(
                    wally_ec_private_key_bip341_tweak(privkey, sizeof(privkey), NULL, 0, 0, tweaked, sizeof(tweaked)));
                JADE_WALLY_VERIFY(wally_ec_sig_from_bytes(
                    tweaked, sizeof(tweaked), hash, sizeof(hash), EC_FLAG_SCHNORR, r.signature, EC_SIGNATURE_LEN));
                recorded = "SignSchnorr";
            }
            r.signature_len = EC_SIGNATURE_LEN;
        } else {
            // getPubKey, getPubKeyOfGeneration, encrypt (the PC encrypts to this key)
            JADE_WALLY_VERIFY(
                wally_ec_public_key_from_private_key(privkey, sizeof(privkey), r.pubkey, sizeof(r.pubkey)));
            r.has_pubkey = true;
            recorded = IS_OP("encrypt") ? "encrypt" : "getPubKey";
        }
    }
    hsm_mode_record(recorded, index);
    reply(process, &r);

cleanup:
    SENSITIVE_POP(tweaked);
    SENSITIVE_POP(privkey);
}
#endif // AMALGAMATED_BUILD
