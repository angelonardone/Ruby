#ifndef AMALGAMATED_BUILD
#include "../button_events.h"
#include "../descriptor.h"
#include "../group.h"
#include "../jade_assert.h"
#include "../jade_wally_verify.h"
#include "../keychain.h"
#include "../multisig.h"
#include "../musig2.h"
#include "../process.h"
#include "../sensitive.h"
#include "../storage.h"
#include "../ui/sign_tx.h"
#include "../utils/cbor_rpc.h"
#include "../utils/event.h"
#include "../utils/malloc_ext.h"
#include "../utils/psbt.h"
#include "../utils/temporary_stack.h"
#include "../utils/util.h"
#include "../utils/wally_ext.h"
#include "../wallet.h"

#include <sodium/utils.h>

#include <wally_crypto.h>
#include <wally_map.h>
#include <wally_psbt.h>
#include <wally_psbt_members.h>
#include <wally_script.h>

#include "sign_utils.h"

bool deserialise_psbt(const uint8_t* bytes, size_t bytes_len, struct wally_psbt** psbt_out);
bool serialise_psbt(const struct wally_psbt* psbt, uint8_t** output, size_t* output_len);

// Ruby - group payments with pre-signed fee levels (DistributedCryptography, 2026-11-13).
// The member who starts a group payment signs the same payment once per fee option, so that the last signer can
// choose which one is sent. Instead of one confirmation per transaction, the first 'sign_psbt' carries the other fee
// levels ('fee_options': an array of psbt bytes): Ruby shows the payment once with every fee and, when the user
// accepts, keeps the txid and the fee of each other transaction. Each of them is then signed by its own 'sign_psbt',
// with every check done again and without asking, only if: its txid was approved, its fee is the fee shown, and it
// pays exactly what the user saw (every other output must be verified change). Single use, 10 minutes.
// 2026-11-15: a fee option may also be approved when the change is NOT recognised (a Taproot group's change, shown
// on Ruby): if it pays exactly the outputs of the payment shown except that ONE of them gets less (or is dropped,
// a change below the dust limit), by exactly the extra fee. Nothing then goes anywhere the user did not see, nobody
// gets more than shown, and the difference is the fee the user approved with the others ('fee_only').
#define MAX_FEE_OPTIONS 4
#define FEE_OPTIONS_LIFETIME_MS (10 * 60 * 1000)
typedef struct {
    uint8_t txids[MAX_FEE_OPTIONS][WALLY_TXHASH_LEN];
    uint64_t fees[MAX_FEE_OPTIONS];
    bool fee_only[MAX_FEE_OPTIONS];
    size_t count;
    network_t network_id;
    uint8_t spend_hash[SHA256_LEN];
    TickType_t expires;
} fee_options_approval_t;
static fee_options_approval_t fee_options_approval;

// Hash of what the user is shown as paid: every output not flagged as change (script and amount, in order)
static bool hash_spend_outputs(const struct wally_tx* tx, const output_info_t* outinfo, uint8_t* hash, size_t hash_len)
{
    JADE_ASSERT(tx);
    JADE_ASSERT(outinfo);
    JADE_ASSERT(hash_len == SHA256_LEN);
    size_t len = 0;
    for (size_t i = 0; i < tx->num_outputs; ++i) {
        if (!(outinfo[i].flags & OUTPUT_FLAG_CHANGE)) {
            len += sizeof(uint32_t) + tx->outputs[i].script_len + sizeof(uint64_t);
        }
    }
    uint8_t* const buf = JADE_MALLOC(len ? len : 1);
    uint8_t* p = buf;
    for (size_t i = 0; i < tx->num_outputs; ++i) {
        if (!(outinfo[i].flags & OUTPUT_FLAG_CHANGE)) {
            const uint32_t script_len = (uint32_t)tx->outputs[i].script_len;
            memcpy(p, &script_len, sizeof(script_len));
            p += sizeof(script_len);
            memcpy(p, tx->outputs[i].script, script_len);
            p += script_len;
            memcpy(p, &tx->outputs[i].satoshi, sizeof(uint64_t));
            p += sizeof(uint64_t);
        }
    }
    const bool ok = wally_sha256(buf, len, hash, hash_len) == WALLY_OK;
    free(buf);
    return ok;
}

// A transaction approved with its fee options: true once (the approval of that txid is used up)
static bool take_fee_option_approval(
    const network_t network_id, const uint8_t* txid, const uint64_t fee, const uint8_t* spend_hash)
{
    fee_options_approval_t* const a = &fee_options_approval;
    if (!a->count || a->network_id != network_id || (int32_t)(xTaskGetTickCount() - a->expires) > 0) {
        return false;
    }
    const bool same_spend = !sodium_memcmp(a->spend_hash, spend_hash, SHA256_LEN);
    for (size_t i = 0; i < a->count; ++i) {
        // the txid binds the outputs checked when it was approved ('fee_only'), or they must be the ones shown
        if (!sodium_memcmp(a->txids[i], txid, WALLY_TXHASH_LEN) && a->fees[i] == fee && (same_spend || a->fee_only[i])) {
            // used up: move the last one here
            --a->count;
            memcpy(a->txids[i], a->txids[a->count], WALLY_TXHASH_LEN);
            a->fees[i] = a->fees[a->count];
            a->fee_only[i] = a->fee_only[a->count];
            return true;
        }
    }
    return false;
}

static bool same_output(const struct wally_tx_output* a, const struct wally_tx_output* b)
{
    return a->satoshi == b->satoshi && a->script_len == b->script_len
        && (!a->script_len || !memcmp(a->script, b->script, a->script_len));
}

// Ruby: true if 'option' pays exactly the outputs of 'base' (same order) except that ONE output gets less, or is
// dropped, by exactly 'fee_increase' (see 'fee_only' above)
static bool fee_option_takes_from_one_output(
    const struct wally_tx* base, const struct wally_tx* option, const uint64_t fee_increase)
{
    if (!fee_increase) {
        return false;
    }
    if (option->num_outputs == base->num_outputs) {
        size_t changed = 0;
        uint64_t taken = 0;
        for (size_t i = 0; i < base->num_outputs; ++i) {
            const struct wally_tx_output* b = &base->outputs[i];
            const struct wally_tx_output* o = &option->outputs[i];
            if (b->script_len != o->script_len || (b->script_len && memcmp(b->script, o->script, b->script_len))
                || o->satoshi > b->satoshi) {
                return false;
            }
            if (o->satoshi != b->satoshi) {
                ++changed;
                taken = b->satoshi - o->satoshi;
            }
        }
        return changed == 1 && taken == fee_increase;
    }
    if (option->num_outputs + 1 == base->num_outputs) {
        for (size_t dropped = 0; dropped < base->num_outputs; ++dropped) {
            if (base->outputs[dropped].satoshi != fee_increase) {
                continue;
            }
            bool same = true;
            for (size_t i = 0, j = 0; i < base->num_outputs && same; ++i) {
                if (i != dropped) {
                    same = same_output(&base->outputs[i], &option->outputs[j++]);
                }
            }
            if (same) {
                return true;
            }
        }
    }
    return false;
}

// The other fee levels of this payment: they must spend exactly the same coins. Their txids and fees are returned.
static bool get_fee_options(CborValue* params, const struct wally_tx* tx, const uint64_t base_fee,
    uint8_t txids[][WALLY_TXHASH_LEN], uint64_t* fees, bool* fee_only, size_t max_options, size_t* num_options,
    const char** errmsg)
{
    JADE_ASSERT(params);
    JADE_ASSERT(tx);
    JADE_INIT_OUT_SIZE(num_options);
    JADE_INIT_OUT_PPTR(errmsg);

    CborValue array;
    size_t num_items = 0;
    if (!rpc_get_array("fee_options", params, &array, &num_items) || !num_items || num_items > max_options) {
        *errmsg = "Invalid fee options";
        return false;
    }
    CborValue item;
    if (cbor_value_enter_container(&array, &item) != CborNoError) {
        *errmsg = "Invalid fee options";
        return false;
    }
    for (size_t n = 0; n < num_items; ++n) {
        const uint8_t* bytes = NULL;
        size_t bytes_len = 0;
        rpc_get_raw_bytes_ptr(&item, &bytes, &bytes_len);
        struct wally_psbt* psbt = NULL;
        if (!bytes || !bytes_len || !deserialise_psbt(bytes, bytes_len, &psbt)) {
            *errmsg = "Invalid fee option psbt";
            return false;
        }
        struct wally_tx* otx = NULL;
        if (psbt->version == WALLY_PSBT_VERSION_0) {
            otx = psbt->tx;
        } else if (wally_psbt_extract(psbt, WALLY_PSBT_EXTRACT_NON_FINAL, &otx) != WALLY_OK) {
            otx = NULL;
        }
        uint64_t in = 0, out = 0;
        bool ok = otx && otx->num_inputs == tx->num_inputs && psbt->num_inputs == tx->num_inputs;
        for (size_t i = 0; ok && i < tx->num_inputs; ++i) {
            const struct wally_tx_output* utxo = NULL;
            ok = !memcmp(otx->inputs[i].txhash, tx->inputs[i].txhash, WALLY_TXHASH_LEN)
                && otx->inputs[i].index == tx->inputs[i].index
                && wally_psbt_get_input_best_utxo(psbt, i, &utxo) == WALLY_OK && utxo
                && checked_add_uint64(in, utxo->satoshi, &in);
        }
        ok = ok && wally_tx_get_total_output_satoshi(otx, &out) == WALLY_OK && out <= in;
        if (ok) {
            fees[n] = in - out;
            JADE_WALLY_VERIFY(wally_tx_get_txid(otx, txids[n], WALLY_TXHASH_LEN));
            fee_only[n] = fees[n] > base_fee && fee_option_takes_from_one_output(tx, otx, fees[n] - base_fee);
        }
        if (otx && psbt->version != WALLY_PSBT_VERSION_0) {
            JADE_WALLY_VERIFY(wally_tx_free(otx));
        }
        JADE_WALLY_VERIFY(wally_psbt_free(psbt));
        if (!ok) {
            *errmsg = "A fee option does not spend the same coins";
            return false;
        }
        if (cbor_value_advance(&item) != CborNoError) {
            *errmsg = "Invalid fee options";
            return false;
        }
    }
    *num_options = num_items;
    return true;
}

// Ruby: sign a taproot input by its script path (Delegated group member, Multi Signature group, TEV bounty): one BIP340
// signature of our (untweaked) key per leaf script our key's leaf hashes name, over the BIP342 tapscript sighash.
// The leaves were checked by the key iterator (multi_a or TEV bounty leaves of our key, committed in the coin spent).
// Each signature goes in the input as PSBT_IN_TAP_SCRIPT_SIG (key: x-only key || leaf hash).
static bool sign_taproot_script_path(
    struct wally_psbt* psbt, const size_t index, const struct wally_tx* tx, const struct ext_key* hdkey)
{
    JADE_ASSERT(psbt);
    JADE_ASSERT(tx);
    JADE_ASSERT(hdkey);
    struct wally_psbt_input* input = &psbt->inputs[index];
    const uint8_t* xonly = hdkey->pub_key + 1;

    size_t found = 0;
    if (wally_map_find(&input->taproot_leaf_hashes, xonly, EC_XONLY_PUBLIC_KEY_LEN, &found) != WALLY_OK || !found) {
        return false;
    }
    const struct wally_map_item* hashes = &input->taproot_leaf_hashes.items[found - 1];
    if (!hashes->value || !hashes->value_len || hashes->value_len % SHA256_LEN) {
        return false;
    }
    const struct wally_tx_output* utxo = NULL;
    if (wally_psbt_get_input_best_utxo(psbt, index, &utxo) != WALLY_OK || !utxo) {
        return false;
    }

    // The scripts and amounts of every input (BIP341 signs them all), by input index
    struct wally_map scripts, values;
    JADE_WALLY_VERIFY(wally_map_init(psbt->num_inputs, NULL, &scripts));
    JADE_WALLY_VERIFY(wally_map_init(psbt->num_inputs, NULL, &values));
    bool ok = true;
    for (size_t i = 0; i < psbt->num_inputs && ok; ++i) {
        const struct wally_tx_output* spent = NULL;
        ok = wally_psbt_get_input_best_utxo(psbt, i, &spent) == WALLY_OK && spent && spent->script
            && wally_map_add_integer(&scripts, i, spent->script, spent->script_len) == WALLY_OK
            && wally_map_add_integer(&values, i, (const unsigned char*)&spent->satoshi, sizeof(spent->satoshi))
                == WALLY_OK;
    }

    const uint32_t sighash = input->sighash ? input->sighash : WALLY_SIGHASH_DEFAULT;
    uint8_t txhash[SHA256_LEN];
    uint8_t sig[EC_SIGNATURE_LEN + 1];
    uint8_t sig_key[EC_XONLY_PUBLIC_KEY_LEN + SHA256_LEN];
    for (size_t off = 0; off < hashes->value_len && ok; off += SHA256_LEN) {
        const uint8_t* leaf_hash = hashes->value + off;
        const struct wally_map_item* leaf = psbt_find_taproot_leaf_script(input, leaf_hash, utxo);
        if (!leaf) {
            ok = false;
            break;
        }
        // The tapscript sighash: the leaf script (without its version), key version 0, no code separator
        if (wally_tx_get_input_signature_hash(tx, index, &scripts, NULL, &values, leaf->value, leaf->value_len - 1,
                0, WALLY_NO_CODESEPARATOR, NULL, 0, NULL, 0, sighash, WALLY_SIGTYPE_SW_V1, psbt->signing_cache, txhash,
                sizeof(txhash))
            != WALLY_OK) {
            ok = false;
            break;
        }
        size_t sig_len = EC_SIGNATURE_LEN;
        if (wally_ec_sig_from_bytes(hdkey->priv_key + 1, EC_PRIVATE_KEY_LEN, txhash, sizeof(txhash), EC_FLAG_SCHNORR,
                sig, EC_SIGNATURE_LEN)
            != WALLY_OK) {
            ok = false;
            break;
        }
        if (sighash != WALLY_SIGHASH_DEFAULT) {
            sig[sig_len++] = sighash & 0xff;
        }
        memcpy(sig_key, xonly, EC_XONLY_PUBLIC_KEY_LEN);
        memcpy(sig_key + EC_XONLY_PUBLIC_KEY_LEN, leaf_hash, SHA256_LEN);
        ok = wally_map_replace(&input->taproot_leaf_signatures, sig_key, sizeof(sig_key), sig, sig_len) == WALLY_OK;
    }

    // The maps own copies of the scripts and amounts
    JADE_WALLY_VERIFY(wally_map_clear(&scripts));
    JADE_WALLY_VERIFY(wally_map_clear(&values));
    return ok;
}

// From https://github.com/bitcoin/bips/blob/master/bip-0174.mediawiki
static const uint8_t PSBT_MAGIC_PREFIX[5] = { 0x70, 0x73, 0x62, 0x74, 0xFF }; // 'psbt' + 0xff

// Cache what type of inputs we are signing
#define PSBT_SIGNING_SINGLESIG 0x1
#define PSBT_SIGNING_MULTISIG 0x2
#define PSBT_SIGNING_GREEN_MULTISIG 0x4
// Ruby: an input of a DistributedCryptography Taproot group (key path with a merkle root, or script path)
#define PSBT_SIGNING_TAPROOT_GROUP 0x8

// Also if just one multisig record used for all signing inputs
#define PSBT_SIGNING_SINGLE_MULTISIG_RECORD 0x10
#define PSBT_SIGNING_MULTISIG_CHANGE_ABANDONED 0x20

#define PSBT_OUT_CHUNK_SIZE (MAX_OUTPUT_MSG_SIZE - 64)

// Check if the input corresponds to a green multisig input.
// If identified as a Green input here, additional validation is done later.
// NOTE: For 2of3 multisig inputs, if the users recovery path is a full path
//       (from the root of the recovery mnemonic's key) instead of the path
//       from the first parent key (m/3'/subaccount'), then this logic cannot
//       determine which key is the user key vs the recovery key and so will
//       return false. Signing still works correctly, but the additional
//       validation is skipped as the tx is treated as non-Green standard 2of3.
//       The Green wallets based on gdk provide the short path for 2of3 PSBTs.
static bool is_green_multisig_signers(const network_t network_id, const key_iter* iter, struct ext_key* recovery_hdkey)
{
    JADE_ASSERT(network_id != NETWORK_NONE);
    JADE_ASSERT(iter && iter->is_valid);

    const size_t num_keys = key_iter_get_num_keys(iter);
    if (num_keys != 2 && num_keys != 3) {
        // Green multisig is 2of2 or 2of3 only
        return false;
    }

    uint8_t wallet_fingerprint[BIP32_KEY_FINGERPRINT_LEN];
    wallet_get_fingerprint(wallet_fingerprint, sizeof(wallet_fingerprint));

    uint8_t ga_fingerprint[BIP32_KEY_FINGERPRINT_LEN];
    if (!wallet_get_gaservice_fingerprint(network_id, ga_fingerprint, sizeof(ga_fingerprint))) {
        // Can't get ga-signer for network
        return false;
    }

    uint32_t path[GA_USER_PATH_MAX_LEN], user_path[GA_USER_PATH_MAX_LEN];
    uint32_t ga_path[MAX_GASERVICE_PATH_LEN], recovery_path[GA_RECOVERY_PATH_LEN];
    size_t path_len = 0, user_path_len = 0, ga_path_len = 0, recovery_path_len = 0;
    for (size_t ikey = 0; ikey < num_keys; ++ikey) {
        uint8_t key_fingerprint[BIP32_KEY_FINGERPRINT_LEN];
        key_iter_get_fingerprint_at(iter, ikey, key_fingerprint, sizeof(key_fingerprint));

        if (!memcmp(key_fingerprint, ga_fingerprint, sizeof(key_fingerprint))) {
            // Appears to be the Green service signer
            if (ga_path_len || !key_iter_get_path_at(iter, ikey, ga_path, MAX_GASERVICE_PATH_LEN, &ga_path_len)) {
                // Seen ga service signer already or path too long
                return false;
            }
            continue; // Check next key
        }
        if (!memcmp(key_fingerprint, wallet_fingerprint, sizeof(key_fingerprint))) {
            // Appears to be our signer, matching either user or recovery key
            if (num_keys == 3 && iter->is_ga_2of3_recovery_key && path_len == GA_RECOVERY_PATH_LEN
                && (recovery_path_len
                    || !key_iter_get_path_at(iter, ikey, recovery_path, GA_RECOVERY_PATH_LEN, &recovery_path_len))) {
                // Seen 2of3 recovery signer already or path too long
                return false;
            }
            if (user_path_len || !key_iter_get_path_at(iter, ikey, user_path, GA_USER_PATH_MAX_LEN, &user_path_len)) {
                // Seen user signer already or path too long
                return false;
            }
            continue; // Check next key
        }
        if (num_keys != 3 || !key_iter_get_path_at(iter, ikey, path, GA_USER_PATH_MAX_LEN, &path_len)) {
            // Can't be a 2of3 recovery key
            return false;
        }
        // At this point, the key is either:
        // - A user key which does not belong to our wallet, or
        // - A 2of3 recovery key potentially for our wallet, or
        // - An unknown key (and thus not a Green multisig).
        uint32_t user_subaccount = 0;
        if (iter->is_ga_2of3_recovery_key && !user_path_len
            && is_potential_green_user_path(path, path_len, &user_subaccount)) {
            // Appears to be a user key path (that is not for our wallet)
            user_path_len = path_len;
            memcpy(user_path, path, path_len * sizeof(path[0]));
            continue; // Check next key
        }
        if (!recovery_path_len && is_potential_green_recovery_path(path, path_len)) {
            // Appears to be a recovery key path
            recovery_path_len = path_len;
            memcpy(recovery_path, path, path_len * sizeof(path[0]));

            if (recovery_hdkey) {
                // Return the recovery pubkey to the caller.
                // NOTE: only compressed pubkeys are expected/supported.
                if (!key_iter_get_pubkey_at(iter, ikey, recovery_hdkey->pub_key, sizeof(recovery_hdkey->pub_key))) {
                    JADE_LOGE("Error fetching ga-multisig 2of3 recovery key");
                    return false;
                }
            }
            continue; // Check next key
        }
        // Seen a signer already or unknown path format
        return false;
    }

    // Check we found the expected paths
    if (!user_path_len || !ga_path_len || (num_keys == 3 && !recovery_path_len)) {
        return false;
    }

    // Check final path elements identical
    const uint32_t user_ptr = user_path[user_path_len - 1];
    if (ga_path[ga_path_len - 1] != user_ptr || (num_keys == 3 && recovery_path[recovery_path_len - 1] != user_ptr)) {
        return false;
    }

    if (num_keys == 3 && iter->is_ga_2of3_recovery_key) {
        // Wallet is the recovery signer. Skip the ga-service path check below
        // because we do not have the user key required for calculating the
        // exact Green backend path. Note we have already verified the general
        // form of the path when iter->is_ga_2of3_recovery_key was set.
        return true;
    }

    // Check the Green backend service path matches
    uint32_t expected_ga_path[MAX_GASERVICE_PATH_LEN];
    size_t expected_ga_path_len = 0;
    if (!wallet_get_gaservice_path(
            user_path, user_path_len, expected_ga_path, MAX_GASERVICE_PATH_LEN, &expected_ga_path_len)) {
        // Can't get ga-service path for given user path
        return false;
    }

    // If the backend path matches then this is a Green multisig
    return ga_path_len == expected_ga_path_len
        && !sodium_memcmp(expected_ga_path, ga_path, ga_path_len * sizeof(ga_path[0]));
}

// Generate a green-multisig script, and compare it to the target script provided.
// Returns true if the generated script matches the target script.
static bool verify_ga_script_matches(const network_t network_id, const struct ext_key* user_key,
    const struct ext_key* recovery_key, const uint32_t* path, const size_t path_len, const uint8_t* target_script,
    const size_t target_script_len)
{
    JADE_ASSERT(network_id != NETWORK_NONE);
    JADE_ASSERT(path);
    JADE_ASSERT(target_script);
    JADE_ASSERT(target_script_len);

    uint32_t csv_blocks = 0;
    // NOTE: 2of3 csv not supported, so we don't check for it if we have a recovery key
    if (recovery_key) {
        // 2of2: fetch the number of csv blocks if this is a csv script
        int ret = wally_scriptpubkey_csv_blocks_from_csv_2of2_then_1(target_script, target_script_len, &csv_blocks);
        if (ret == WALLY_OK && !network_is_known_csv_blocks(network_id, csv_blocks)) {
            return false; // csv script with an invalid csv_blocks
        }
    }

    // Generate and match the script, either csv, or legacy if csv_blocks is 0
    size_t trial_script_len = 0;
    uint8_t trial_script[WALLY_SCRIPTPUBKEY_P2WSH_LEN]; // Sufficient

    if (!wallet_build_ga_script_ex(network_id, user_key, recovery_key, csv_blocks, path, path_len, trial_script,
            sizeof(trial_script), &trial_script_len)) {
        // Failed to build script
        JADE_LOGE("Receive script cannot be constructed");
        return false;
    }

    // Compare generated script to that expected/in the txn
    if (trial_script_len != target_script_len || sodium_memcmp(target_script, trial_script, trial_script_len) != 0) {
        JADE_LOGW("Receive script failed validation");
        return false;
    }

    // Script matches
    return true;
}

// Helper to generate a singlesig script of the given type with the pubkey given, and
// compare it to the target script provided.
// Returns true if the generated script matches the target script.
static bool verify_singlesig_script_matches(const network_t network_id, const script_variant_t script_variant,
    const struct ext_key* hdkey, const uint8_t* target_script, const size_t target_script_len)
{
    JADE_ASSERT(is_singlesig(script_variant));
    JADE_ASSERT(hdkey);
    JADE_ASSERT(target_script);

    // Check expected script length
    if (script_length_for_variant(script_variant) != target_script_len) {
        JADE_LOGE("Receive script unexpected size");
        return false;
    }

    // Build our script
    size_t trial_script_len = 0;
    uint8_t trial_script[WALLY_SCRIPTPUBKEY_P2WSH_LEN]; // Sufficient
    if (!wallet_build_singlesig_script(
            network_id, script_variant, hdkey, trial_script, sizeof(trial_script), &trial_script_len)) {
        // Failed to build script
        JADE_LOGE("Receive script cannot be constructed");
        return false;
    }

    // Compare generated script to that expected/in the txn
    if (trial_script_len != target_script_len || sodium_memcmp(target_script, trial_script, trial_script_len) != 0) {
        JADE_LOGW("Receive script failed validation");
        return false;
    }

    // Script matches
    return true;
}

// Use the passed multisig to derive the signers pubkeys, and if they seem good to make the output script
// Return whether that is all good and the generated output script matches the passed target script
static bool verify_multisig_script_matches(const multisig_data_t* multisig_data, const uint32_t* path,
    const size_t path_len, const key_iter* iter, const uint8_t* target_script, const size_t target_script_len)
{
    JADE_ASSERT(multisig_data);
    JADE_ASSERT(path);
    JADE_ASSERT(path_len);
    JADE_ASSERT(iter && iter->is_valid);
    JADE_ASSERT(target_script);
    JADE_ASSERT(target_script_len);

    // Ensure script length matches
    if (script_length_for_variant(multisig_data->variant) != target_script_len) {
        JADE_LOGD("Mismatch in script size");
        return false;
    }

    // Ensure number of signatories match
    const size_t num_keys = key_iter_get_num_keys(iter);
    if (multisig_data->num_xpubs != num_keys) {
        JADE_LOGD("Mismatch in number of signatories");
        return false;
    }

    // Check pubkeys match those given
    struct ext_key hdkey;
    uint8_t pubkeys[MAX_ALLOWED_SIGNERS * EC_PUBLIC_KEY_LEN]; // Sufficient
    const size_t pubkeys_len = multisig_data->num_xpubs * EC_PUBLIC_KEY_LEN;
    for (size_t i = 0; i < multisig_data->num_xpubs; ++i) {
        // Derive a pubkey for this registered signer based for the common path tail
        const uint8_t* xpub = multisig_data->xpubs + (i * BIP32_SERIALIZED_LEN);
        if (!wallet_derive_pubkey(xpub, BIP32_SERIALIZED_LEN, path, path_len, BIP32_FLAG_SKIP_HASH, &hdkey)) {
            JADE_LOGE("Failed to derive pubkey from xpub and path (len %u)", path_len);
            return false;
        }

        // See if it is present in the iterators keypath map
        if (!key_iter_contains_pubkey(iter, hdkey.pub_key, sizeof(hdkey.pub_key))) {
            // Derived key not in map
            JADE_LOGD("Derived key not present in output keymap");
            return false;
        }

        // Copy pubkey
        uint8_t* const dest = pubkeys + (i * EC_PUBLIC_KEY_LEN);
        memcpy(dest, hdkey.pub_key, EC_PUBLIC_KEY_LEN);
    }

    // Build multisig script
    size_t trial_script_len = 0;
    uint8_t trial_script[WALLY_SCRIPTPUBKEY_P2WSH_LEN]; // Sufficient;
    if (!wallet_build_multisig_script(multisig_data->variant, multisig_data->sorted, multisig_data->threshold, pubkeys,
            pubkeys_len, trial_script, sizeof(trial_script), &trial_script_len)) {
        JADE_LOGE("Receive script cannot be constructed");
        return false;
    }

    // Compare generated script to that expected/in the txn
    if (trial_script_len != target_script_len || sodium_memcmp(trial_script, target_script, target_script_len) != 0) {
        JADE_LOGW("Receive script failed validation");
        return false;
    }

    // Script matches
    return true;
}

// Use the passed descriptor to derive the output script
// Return whether the generated output script matches the passed target script
static bool verify_descriptor_script_matches_impl(const char* descriptor_name, const descriptor_data_t* descriptor,
    const network_t network_id, const uint32_t multi_index, const uint32_t index, const uint8_t* target_script,
    const size_t target_script_len)
{
    JADE_ASSERT(descriptor_name);
    JADE_ASSERT(descriptor);
    JADE_ASSERT(network_id != NETWORK_NONE);
    JADE_ASSERT(target_script);
    JADE_ASSERT(target_script_len);

    // Build descriptor script
    const char* errmsg = NULL;
    size_t trial_script_len = 0;
    uint8_t trial_script[WALLY_SCRIPTPUBKEY_P2WSH_LEN]; // Sufficient;
    if (!wallet_build_descriptor_script(network_id, descriptor_name, descriptor, multi_index, index, trial_script,
            sizeof(trial_script), &trial_script_len, &errmsg)) {
        JADE_LOGE("Receive script cannot be constructed");
        return false;
    }

    // Compare generated script to that expected/in the txn
    if (trial_script_len != target_script_len || sodium_memcmp(trial_script, target_script, target_script_len) != 0) {
        JADE_LOGW("Receive script failed validation");
        return false;
    }

    // Script matches
    return true;
}

// Use the passed descriptor to derive the output script
// Return whether the generated output script matches the passed target script
static bool verify_descriptor_script_matches(const char* descriptor_name, const descriptor_data_t* descriptor,
    const network_t network_id, const uint32_t* path, const size_t path_len, const key_iter* iter,
    const uint8_t* target_script, const size_t target_script_len)
{
    JADE_ASSERT(descriptor_name);
    JADE_ASSERT(descriptor);
    JADE_ASSERT(network_id != NETWORK_NONE);
    JADE_ASSERT(path);
    JADE_ASSERT(path_len);
    JADE_ASSERT(iter && iter->is_valid);
    JADE_ASSERT(target_script);
    JADE_ASSERT(target_script_len);

    // Ensure number of pubkeys is not less than the number of xpub signers
    // (xpubs can be reused with different paths, but they cannot be left unused)
    const size_t num_signing_values = descriptor->num_values;
    const size_t num_keys = key_iter_get_num_keys(iter);
    if (num_signing_values > num_keys) {
        JADE_LOGD("Mismatch in number of signatories");
        return false;
    }

    // Get the final path index
    const uint32_t index = path[path_len - 1];

    // If longer path tail, try descriptor with multi-path 1
    uint32_t multi_index = 1;
    if (path_len > 1
        && verify_descriptor_script_matches_impl(
            descriptor_name, descriptor, network_id, multi_index, index, target_script, target_script_len)) {
        return true;
    }

    multi_index = 0;
    return verify_descriptor_script_matches_impl(
        descriptor_name, descriptor, network_id, multi_index, index, target_script, target_script_len);
}

// Try to find a multisig registration which creates the passed script with the given
// key iterators keys.  Our signer's path tail is passed in, and is assumed to be common across signers.
static bool get_suitable_multisig_record(const key_iter* iter, const uint32_t* path, const size_t path_len,
    const uint8_t* target_script, const size_t target_script_len, char* wallet_name, const size_t wallet_name_len,
    multisig_data_t* const multisig_data)
{
    JADE_ASSERT(iter && iter->is_valid);
    JADE_ASSERT(target_script);
    JADE_ASSERT(target_script_len);
    JADE_ASSERT(wallet_name);
    JADE_ASSERT(wallet_name_len);
    JADE_ASSERT(multisig_data);

    // Load multisig record names saved in nvs
    char names[MAX_MULTISIG_REGISTRATIONS][NVS_KEY_NAME_MAX_SIZE]; // Sufficient
    const size_t num_names = sizeof(names) / sizeof(names[0]);
    size_t num_multisigs = 0;
    if (!storage_get_all_multisig_registration_names(names, num_names, &num_multisigs)) {
        JADE_LOGE("Error loading multisig record names");
        return false;
    }

    // Iterate over named persisted multisigs to see if one fits
    for (int i = 0; i < num_multisigs; ++i) {
        const char* errmsg = NULL;
        if (!multisig_load_from_storage(names[i], multisig_data, NULL, 0, NULL, &errmsg)) {
            JADE_LOGD("Ignoring multisig %s as not valid for this wallet", names[i]);
            continue;
        }

        JADE_LOGD("Trying loaded multisig: %s", names[i]);
        if (!verify_multisig_script_matches(multisig_data, path, path_len, iter, target_script, target_script_len)) {
            JADE_LOGD("Receive script failed validation with %s", names[i]);
            continue;
        }

        // Found suitable record
        JADE_LOGI("Found suitable multisig record: %s", names[i]);
        JADE_ASSERT(strlen(names[i]) < wallet_name_len);
        strcpy(wallet_name, names[i]);
        return true;
    }

    JADE_LOGW("No suitable multisig record found");
    return false;
}

// Try to find a descriptor registration which creates the passed script with the given
// key iterators keys.  Our signer's path tail is passed in, and is assumed to be common across signers.
static bool get_suitable_descriptor_record(const key_iter* iter, const uint32_t* path, const size_t path_len,
    const uint8_t* target_script, const size_t target_script_len, const network_t network_id, char* wallet_name,
    const size_t wallet_name_len, descriptor_data_t* const descriptor)
{
    JADE_ASSERT(iter && iter->is_valid);
    JADE_ASSERT(target_script);
    JADE_ASSERT(target_script_len);
    JADE_ASSERT(network_id != NETWORK_NONE);
    JADE_ASSERT(wallet_name);
    JADE_ASSERT(wallet_name_len);
    JADE_ASSERT(descriptor);

    // Load descriptor record names saved in nvs
    char names[MAX_DESCRIPTOR_REGISTRATIONS][NVS_KEY_NAME_MAX_SIZE]; // Sufficient
    const size_t num_names = sizeof(names) / sizeof(names[0]);
    size_t num_descriptors = 0;
    if (!storage_get_all_descriptor_registration_names(names, num_names, &num_descriptors)) {
        JADE_LOGE("Error loading descriptor record names");
        return false;
    }

    // Iterate over named persisted descriptors to see if one fits
    for (int i = 0; i < num_descriptors; ++i) {
        const char* errmsg = NULL;
        if (!descriptor_load_from_storage(names[i], descriptor, &errmsg)) {
            JADE_LOGD("Ignoring descriptor %s as not valid for this wallet", names[i]);
            continue;
        }

        JADE_LOGI("Trying loaded descriptor: %s", names[i]);
        if (!verify_descriptor_script_matches(
                names[i], descriptor, network_id, path, path_len, iter, target_script, target_script_len)) {
            JADE_LOGD("Receive script failed validation with %s", names[i]);
            continue;
        }

        // Found suitable record
        JADE_LOGI("Found suitable descriptor record: %s", names[i]);
        JADE_ASSERT(strlen(names[i]) < wallet_name_len);
        strcpy(wallet_name, names[i]);
        return true;
    }

    JADE_LOGW("No suitable descriptor record found");
    return false;
}

// Ruby: true if the group gives exactly 'script' at our key 'path' (our chain path + /i)
static bool group_script_matches(const group_data_t* group, const network_t network_id, const uint32_t* path,
    const size_t path_len, const uint8_t* script, const size_t script_len, uint8_t* chain_out)
{
    JADE_ASSERT(group);
    JADE_ASSERT(path);
    JADE_ASSERT(chain_out);
    uint8_t chain = 0;
    uint32_t index = 0;
    uint8_t trial[WALLY_SCRIPTPUBKEY_P2TR_LEN];
    if (group->network_id != network_id || !script || script_len != sizeof(trial)
        || !group_path_to_chain_index(group, path, path_len, &chain, &index)
        || !group_get_script(group, chain, index, trial, sizeof(trial))) {
        return false;
    }
    *chain_out = chain;
    return !sodium_memcmp(trial, script, sizeof(trial));
}

// Ruby: find the registered group whose address at our key path is the coin spent
static bool get_suitable_group_record(const network_t network_id, const uint32_t* path, const size_t path_len,
    const uint8_t* script, const size_t script_len, char* group_name, const size_t group_name_len,
    group_data_t* group)
{
    char names[MAX_GROUP_REGISTRATIONS][NVS_KEY_NAME_MAX_SIZE];
    size_t num_names = 0;
    if (!storage_get_all_group_registration_names(names, MAX_GROUP_REGISTRATIONS, &num_names)) {
        JADE_LOGE("Error loading group record names");
        return false;
    }
    for (size_t i = 0; i < num_names; ++i) {
        const char* errmsg = NULL;
        uint8_t chain = 0;
        if (!group_load_from_storage(names[i], group, &errmsg)) {
            JADE_LOGD("Ignoring group %s: %s", names[i], errmsg ? errmsg : "not valid");
            continue;
        }
        if (group_script_matches(group, network_id, path, path_len, script, script_len, &chain)) {
            JADE_LOGI("Found suitable group record: %s", names[i]);
            JADE_ASSERT(strlen(names[i]) < group_name_len);
            strcpy(group_name, names[i]);
            return true;
        }
    }
    JADE_LOGI("No registered group for this input");
    return false;
}

// Examine outputs for change we can automatically validate
// Ruby: 'group' (optional) is the registered group of every input signed: its own addresses are recognised.
static bool psbt_update_outputs(const network_t network_id, struct wally_psbt* psbt, const uint8_t signing_flags,
    const char* wallet_name, const multisig_data_t* multisig_data, const descriptor_data_t* descriptor,
    const group_data_t* group, const char* group_name, output_info_t* output_info, const char** errmsg)
{
    JADE_ASSERT(network_id != NETWORK_NONE);
    JADE_ASSERT(psbt);
    // wallet_name, multisig_data and descriptor optional
    JADE_ASSERT(output_info);
    JADE_INIT_OUT_PPTR(errmsg);

    JADE_ASSERT(!multisig_data || !descriptor); // cannot have both

    key_iter iter; // Holds any public key in use

    // Check each output in turn
    for (size_t index = 0; index < psbt->num_outputs; ++index) {
        output_info_t* const outinfo = output_info + index;

        JADE_LOGD("Considering output %u for change", index);

        // Initially we assume the output isn't a wallet output or wallet
        // change, so the user must explicitly confirm it.
        JADE_ASSERT(!(outinfo->flags & (OUTPUT_FLAG_IS_OURS | OUTPUT_FLAG_CHANGE)));

        // Find the first key belonging to this signer
        if (!key_iter_output_begin_public(psbt, index, &iter)) {
            // No key in this output belongs to this signer
            JADE_LOGD("No key in output %u, ignoring", index);
            continue;
        }

        // Get the key path, and check the penultimate element
        size_t path_len = 0;
        uint32_t path[MAX_PATH_LEN];
        if (!key_iter_get_path(&iter, path, MAX_PATH_LEN, &path_len)) {
            JADE_LOGE("No valid path in output %u, ignoring", index);
            continue;
        }
        const bool is_change = path_len >= 2 && path[path_len - 2] == 1;

        // Get the output scriptpubkey
        uint8_t tx_script[WALLY_SCRIPTPUBKEY_P2WSH_LEN]; // Sufficient
        size_t tx_script_len = 0;
        if (wally_psbt_get_output_script(psbt, index, tx_script, sizeof(tx_script), &tx_script_len) != WALLY_OK
            || tx_script_len > sizeof(tx_script)) {
            JADE_LOGE("Failed to get output script for output %u", index);
            continue;
        }

        const size_t num_keys = key_iter_get_num_keys(&iter);

        // Ruby: an address of the registered group the inputs belong to (our key is one of the group's): change on
        // the change chain, else a receiving address of the same group
        uint8_t group_chain = 0;
        if (group && num_keys == 1
            && group_script_matches(group, network_id, path, path_len, tx_script, tx_script_len, &group_chain)) {
            const bool is_group_change = group_chain == GROUP_CHAIN_CHANGE;
            JADE_LOGI("Output %u group %s address validated: %s", index, is_group_change ? "change" : "receive",
                group_name);
            outinfo->flags |= OUTPUT_FLAG_IS_OURS;
            if (is_group_change) {
                outinfo->flags |= OUTPUT_FLAG_CHANGE;
            }
            continue;
        }

        if (num_keys == 1) {
            JADE_ASSERT(iter.key_index == 0); // only key present

            // Skip if we did not sign any singlesig inputs
            if (!(signing_flags & PSBT_SIGNING_SINGLESIG)) {
                JADE_LOGD("Ignoring singlesig output %u as not signing singlesig inputs", index);
                continue;
            }

            // Get our script 'variant'
            size_t script_type;
            script_variant_t script_variant;
            if (wally_scriptpubkey_get_type(tx_script, tx_script_len, &script_type) != WALLY_OK
                || !get_singlesig_variant_from_script_type(script_type, &script_variant)) {
                JADE_LOGE("Failed to get valid script variant type");
                continue;
            }

            // Check that we can generate a script that matches the tx
            if (!verify_singlesig_script_matches(network_id, script_variant, &iter.hdkey, tx_script, tx_script_len)) {
                JADE_LOGW("Receive script failed validation");
                continue;
            }

            // Change path valid and matches tx output script
            JADE_LOGI("Output %u singlesig %s path/script validated", index, is_change ? "change" : "receive");

            // Set appropriate flags
            outinfo->flags |= OUTPUT_FLAG_IS_OURS;
            if (is_change) {
                outinfo->flags |= OUTPUT_FLAG_CHANGE;
            }

            // Check the path is as expected
            if (!wallet_is_expected_singlesig_path(network_id, script_variant, is_change, path, path_len)) {
                // Not our standard change path - add warning
                char path_str[MAX_PATH_STR_LEN(MAX_PATH_LEN)];
                const bool path_only = false;
                const bool have_path_str
                    = wallet_bip32_path_as_str(path, path_len, path_str, sizeof(path_str), path_only);
                const int ret = snprintf(outinfo->message, sizeof(outinfo->message), "Unusual receive path: %s",
                    have_path_str ? path_str : "too long");
                JADE_ASSERT(ret > 0 && ret < sizeof(outinfo->message));
            }
        } else if (signing_flags == (PSBT_SIGNING_GREEN_MULTISIG | PSBT_SIGNING_MULTISIG_CHANGE_ABANDONED)) {
            // Signed only Green multisig inputs, only consider similar outputs
            JADE_ASSERT(iter.key_index < num_keys);

            struct ext_key recovery_hdkey;
            struct ext_key* recovery_p = num_keys == 3 ? &recovery_hdkey : NULL;
            if (!is_green_multisig_signers(network_id, &iter, recovery_p)) {
                JADE_LOGD("Ignoring non-green-multisig output %u as only signing green-multisig inputs", index);
                continue;
            }

            if (iter.is_ga_2of3_recovery_key
                || !verify_ga_script_matches(
                    network_id, &iter.hdkey, recovery_p, path, path_len, tx_script, tx_script_len)) {
                // Not able to verify that output belongs to green 2of3 when Jade matches recovery key
                // as backend path is calculated from user key.
                JADE_LOGD("Receive script failed validation for Green multisig");
                continue;
            }

            // Change path valid and matches expected output script
            JADE_LOGI("Output %u green-multisig path/script validated", index);

            // Set appropriate flags - note Green wallet-output is always assumed to be change
            outinfo->flags |= (OUTPUT_FLAG_IS_OURS | OUTPUT_FLAG_CHANGE);

        } else if (signing_flags == (PSBT_SIGNING_MULTISIG | PSBT_SIGNING_SINGLE_MULTISIG_RECORD)) {
            // Generic multisig or descriptor
            JADE_ASSERT(iter.key_index < num_keys);
            JADE_ASSERT(!multisig_data != !descriptor); // one or the other

            // Get the path tail after the last hardened element
            const size_t path_tail_start = path_get_unhardened_tail_index(path, path_len);
            JADE_ASSERT(path_tail_start <= path_len);
            const size_t path_tail_len = path_len - path_tail_start;

            if (multisig_data
                && !verify_multisig_script_matches(
                    multisig_data, &path[path_tail_start], path_tail_len, &iter, tx_script, tx_script_len)) {
                JADE_LOGD("Receive script failed validation with multisig %s", wallet_name);
                continue;
            }
            if (descriptor
                && !verify_descriptor_script_matches(wallet_name, descriptor, network_id, &path[path_tail_start],
                    path_tail_len, &iter, tx_script, tx_script_len)) {
                JADE_LOGD("Receive script failed validation with descriptor %s", wallet_name);
                continue;
            }

            // Change path valid and matches expected output script
            JADE_LOGI("Output %u multisig %s path/script validated: %s", index, is_change ? "change" : "receive",
                wallet_name);

            // Set appropriate flags
            outinfo->flags |= OUTPUT_FLAG_IS_OURS;
            if (is_change) {
                outinfo->flags |= OUTPUT_FLAG_CHANGE;
            }

            // Check path tail looks as expected
            if (!wallet_is_expected_multisig_path(iter.key_index, is_change, &path[path_tail_start], path_tail_len)) {
                // Not our standard change path - add warning
                char path_str[MAX_PATH_STR_LEN(MAX_PATH_LEN)];
                const bool path_only = false;
                const bool have_path_str
                    = wallet_bip32_path_as_str(path, path_len, path_str, sizeof(path_str), path_only);
                const int ret = snprintf(outinfo->message, sizeof(outinfo->message), "Unusual change path suffix: %s",
                    have_path_str ? path_str : "too long");
                JADE_ASSERT(ret > 0 && ret < sizeof(outinfo->message));
            }
        } else {
            // Skip if we did not sign *only* multisig inputs for a single multisig record
            JADE_LOGI(
                "Ignoring multisig output %u as not signing only multisig inputs for a single registration", index);
        }
    }
    return true;
}

// Return whether an input has a supported signing script
static bool is_valid_input_signing_script(
    const struct wally_psbt* psbt, const size_t index, const struct wally_tx_output* utxo, const uint32_t sig_type)
{
    JADE_ASSERT(psbt && index < psbt->num_inputs && utxo);

    if (sig_type != WALLY_SIGTYPE_PRE_SW && sig_type != WALLY_SIGTYPE_SW_V0 && sig_type != WALLY_SIGTYPE_SW_V1) {
        return false; // Unknown sig_type
    }

    size_t prevout_type = 0;
    size_t redeem_len = 0;
    if (wally_scriptpubkey_get_type(utxo->script, utxo->script_len, &prevout_type) != WALLY_OK
        || wally_psbt_get_input_redeem_script_len(psbt, index, &redeem_len) != WALLY_OK
        || (prevout_type == WALLY_SCRIPT_TYPE_P2SH && !redeem_len)) {
        return false; // P2SH missing the corresponding redeem script
    }

    uint8_t script[WALLY_SCRIPTSIG_MAX_LEN];
    size_t script_len = 0;
    size_t scriptcode_len = 0;
    if (wally_psbt_get_input_signing_script(psbt, index, script, sizeof(script), &script_len) != WALLY_OK
        || script_len > sizeof(script)
        || wally_psbt_get_input_scriptcode_len(psbt, index, script, script_len, &scriptcode_len) != WALLY_OK
        || scriptcode_len > WALLY_SCRIPTSIG_MAX_LEN) {
        return false; // Signing script or scriptcode too large
    }

    if (sig_type == WALLY_SIGTYPE_SW_V1 && prevout_type != WALLY_SCRIPT_TYPE_P2TR) {
        return false; // Attempting to v1 sign a non-v1 input
    }

    size_t witness_len = 0;
    size_t script_type = 0;
    if (wally_psbt_get_input_witness_script_len(psbt, index, &witness_len) != WALLY_OK) {
        return false; // Error fetching witness script length
    }
    if (witness_len) {
        // Witness script is present
        if (wally_scriptpubkey_get_type(script, script_len, &script_type) != WALLY_OK
            || script_type != WALLY_SCRIPT_TYPE_P2WSH) {
            return false; // scriptPubKey/redeem script is not P2WSH
        }
    }
    return true;
}

// Deduce the network to try to sign with given a psbt.
network_t network_from_psbt_type(struct wally_psbt* psbt)
{
    JADE_ASSERT(psbt);
    if (keychain_get_network_type_restriction() == NETWORK_TYPE_TEST) {
        return NETWORK_BITCOIN_TESTNET;
    }
    return NETWORK_BITCOIN;
}

// Verify a btc transaction prevout.
// TODO: Use wally to verify this when its validation functions are exposed.
static bool is_valid_btc_prevout(
    const struct wally_psbt_input* input, const struct wally_tx_input* tx_input, const char** errmsg)
{
    JADE_ASSERT(input && input->utxo && tx_input && errmsg);

    uint8_t txhash[WALLY_TXHASH_LEN];
    const int res = wally_tx_get_txid(input->utxo, txhash, sizeof(txhash));
    if (res != WALLY_OK || sodium_memcmp(txhash, tx_input->txhash, sizeof(txhash)) != 0) {
        *errmsg = "Input non-witness utxo cannot be verified against transaction input data";
        return false;
    }

    if (input->utxo->num_outputs <= tx_input->index) {
        *errmsg = "Input non-witness utxo missing corresponding output";
        return false;
    }

    const struct wally_tx_output* const witness = input->witness_utxo;
    if (witness) {
        const struct wally_tx_output* const prevout = &input->utxo->outputs[tx_input->index];
        if (witness->satoshi != prevout->satoshi || witness->script_len != prevout->script_len
            || (prevout->script_len && sodium_memcmp(witness->script, prevout->script, prevout->script_len))) {
            *errmsg = "Input witness utxo does not match non-witness utxo";
            return false;
        }
    }

    return true;
}

// Sign a psbt - the passed wally psbt struct is updated with any signatures.
// Returns 0 if no errors occurred - does not necessarily indicate that signatures were added.
// Returns an rpc/message error code on error, and the error string should be populated.
// Ruby: the signature hash of a single-signature input: the scriptpubkey or redeemscript, then the actual signing
// script, then the hash.  Fails for an input whose coin script can not be signed (eg. malformed).
static bool get_input_txhash(
    struct wally_psbt* psbt, const size_t index, const struct wally_tx* tx, uint8_t* txhash, const size_t txhash_len)
{
    JADE_ASSERT(psbt);
    JADE_ASSERT(tx);
    JADE_ASSERT(txhash);
    JADE_ASSERT(txhash_len == WALLY_TXHASH_LEN);

    uint8_t script[WALLY_SCRIPTSIG_MAX_LEN]; // Sufficient
    uint8_t scriptcode[WALLY_SCRIPTSIG_MAX_LEN]; // Sufficient
    size_t script_len = 0;
    size_t scriptcode_len = 0;
    return wally_psbt_get_input_signing_script(psbt, index, script, sizeof(script), &script_len) == WALLY_OK
        && script_len <= sizeof(script)
        && wally_psbt_get_input_scriptcode(
               psbt, index, script, script_len, scriptcode, sizeof(scriptcode), &scriptcode_len)
        == WALLY_OK
        && scriptcode_len <= sizeof(scriptcode)
        && wally_psbt_get_input_signature_hash(psbt, index, tx, scriptcode, scriptcode_len, 0, txhash, txhash_len)
        == WALLY_OK;
}

int sign_psbt(jade_process_t* process, CborValue* params, const network_t network_id, struct wally_psbt* psbt,
    const bool is_qr, const char** errmsg)
{
    JADE_ASSERT(psbt);
    JADE_INIT_OUT_PPTR(errmsg);
    JADE_ASSERT(network_id != NETWORK_NONE);
    int retval = 0;

    struct wally_tx* tx = NULL; // Holds the extracted tx

    // Fetch the tx to sign
    if (psbt->version == WALLY_PSBT_VERSION_0) {
        tx = psbt->tx; // For v0, use the PSBT tx directly
    } else if (wally_psbt_extract(psbt, WALLY_PSBT_EXTRACT_NON_FINAL, &tx) != WALLY_OK) {
        *errmsg = "Failed to extract valid txn from passed psbt";
        return CBOR_RPC_BAD_PARAMETERS;
    }
    JADE_ASSERT(tx && tx->num_inputs == psbt->num_inputs && tx->num_outputs == psbt->num_outputs);

    if (!params_txn_validate(tx, errmsg)) {
        retval = CBOR_RPC_BAD_PARAMETERS;
        goto cleanup_tx;
    }

    key_iter iter; // Holds any public/private key in use
    SENSITIVE_PUSH(&iter, sizeof(iter));

    // We track if the type of the inputs we are signing changes (ie. single-sig vs
    // green/multisig/other) so we can show a warning to the user if so.
    script_flavour_t aggregate_inputs_scripts_flavour = SCRIPT_FLAVOUR_NONE;

    // Output info
    output_info_t* const output_info = JADE_CALLOC(psbt->num_outputs, sizeof(output_info_t));

    // Go through each of the inputs summing amounts
    // Also, if we are signing this input, inspect the script type and any multisig info
    // For inputs we are signing, record the signature type
    uint8_t* const sig_types = JADE_CALLOC(psbt->num_inputs, sizeof(uint8_t));
    uint64_t unverified_input_amount = 0, input_amount = 0;
    uint8_t signing_flags = 0;
    bool signing_segwit_v0 = false;
    char wallet_name[NVS_KEY_NAME_MAX_SIZE] = { '\0' };
    multisig_data_t* multisig_data = NULL;
    descriptor_data_t* descriptor = NULL;
    // Ruby: the registered group of the Taproot group inputs (if all of them belong to the same one)
    char group_name[NVS_KEY_NAME_MAX_SIZE] = { '\0' };
    group_data_t* group = NULL;
    bool group_change_abandoned = false;
    bool segwit_group_searched = false;
    // Ruby: MuSig2 inputs (round 2): whatever happens, Ruby's secret nonces are wiped at the end
    bool has_musig2_inputs = false;
    // Ruby: the signature hash of each single-signature input, computed before the screens
    uint8_t* txhashes = NULL;
    for (size_t index = 0; index < psbt->num_inputs; ++index) {
        struct wally_psbt_input* input = &psbt->inputs[index];

        // Get the utxo being spent
        const struct wally_tx_output* utxo = NULL;
        if (wally_psbt_get_input_best_utxo(psbt, index, &utxo) != WALLY_OK || !utxo) {
            *errmsg = "Input utxo missing";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }
        // Collect input total for fee calculation
        if (!utxo->satoshi) {
            *errmsg = "input amounts must be non-zero";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }
        uint64_t* amt = &input_amount;
        if (!input->utxo && psbt->num_inputs != 1) {
            // Treat witness-only amounts as unverified in txs that
            // may be vulnerable to the segwit fee attack.
            amt = &unverified_input_amount;
        }
        if (!checked_add_uint64(*amt, utxo->satoshi, amt)) {
            *errmsg = "Total input amounts exceed maximum";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }

        if (!key_iter_input_begin_public(psbt, index, &iter)) {
            // Our key not present: we are not signing this input.
            // Fox BTC, validate the input's prevout, as it contributes to the fee
            if (input->utxo && !is_valid_btc_prevout(input, &tx->inputs[index], errmsg)) {
                retval = CBOR_RPC_BAD_PARAMETERS; // Invalid prevout
                goto cleanup;
            }
            continue;
        }

        // Found our key - we are signing this input
        JADE_LOGD("Key %u belongs to this signer, so we will need to sign input %u", iter.key_index, index);

        uint32_t sig_type;
        if (wally_psbt_get_input_signature_type(psbt, index, &sig_type) != WALLY_OK) {
            *errmsg = "Failed to determine input signature type";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }
        signing_segwit_v0 |= sig_type == WALLY_SIGTYPE_SW_V0;

        if (!is_valid_input_signing_script(psbt, index, utxo, sig_type)) {
            *errmsg = "Unsupported or invalid input script";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }
        sig_types[index] = (uint8_t)sig_type; // Sufficient

        // Ruby: a Taproot group input (script path, or key path with a merkle root): validated by the key iterator
        const uint32_t psbt_in_tap_merkle_root = 0x18; // From BIP-174
        const bool is_musig2_input = musig2_input_present(input);
        has_musig2_inputs = has_musig2_inputs || is_musig2_input;
        const bool is_taproot_group_input = sig_type == WALLY_SIGTYPE_SW_V1
            && (is_musig2_input || input->taproot_leaf_scripts.num_items
                || wally_map_get_integer(&input->psbt_fields, psbt_in_tap_merkle_root));

        // Ruby (2026-12-09): a P2WSH input of a registered SegWit group (Delegated P2WSH, group.h) - the owner alone or
        // the members. Signed as any P2WSH input; recognised only to tell the group's own change in the outputs. The
        // records are searched once per payment (by the first P2WSH input), so other P2WSH payments stay fast.
        bool is_segwit_group_input = false;
        size_t witness_script_len = 0;
        if (!is_taproot_group_input && sig_type == WALLY_SIGTYPE_SW_V0
            && wally_psbt_get_input_witness_script_len(psbt, index, &witness_script_len) == WALLY_OK
            && witness_script_len) {
            size_t path_len = 0;
            uint32_t path[MAX_PATH_LEN];
            uint8_t chain = 0;
            if (key_iter_get_path(&iter, path, MAX_PATH_LEN, &path_len)) {
                if (group) {
                    is_segwit_group_input = group_type_is_segwit(group->type)
                        && group_script_matches(
                            group, network_id, path, path_len, utxo->script, utxo->script_len, &chain);
                } else if (!segwit_group_searched) {
                    segwit_group_searched = true;
                    group_data_t* const candidate = JADE_MALLOC(sizeof(group_data_t));
                    if (get_suitable_group_record(network_id, path, path_len, utxo->script, utxo->script_len,
                            group_name, sizeof(group_name), candidate)
                        && group_type_is_segwit(candidate->type)) {
                        group = candidate;
                        is_segwit_group_input = true;
                    } else {
                        free(candidate);
                        group_name[0] = '\0';
                    }
                }
            }
        }
        const bool is_group_input = is_taproot_group_input || is_segwit_group_input;

        const size_t num_keys = key_iter_get_num_keys(&iter);
        if (is_group_input) {
            signing_flags |= PSBT_SIGNING_TAPROOT_GROUP;
        } else if (num_keys > 1) {
            const bool is_green = is_green_multisig_signers(network_id, &iter, NULL);
            signing_flags |= is_green ? PSBT_SIGNING_GREEN_MULTISIG : PSBT_SIGNING_MULTISIG;
        } else {
            signing_flags |= PSBT_SIGNING_SINGLESIG;
        }

        // Check sighash, but only if one was provided (the default is always valid)
        if (input->sighash && !sighash_is_supported(sig_type, input->sighash)) {
            JADE_LOGW("Unsupported sighash for signing input %u", index);
            *errmsg = "Unsupported sighash value";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }

        // Track the types of the input prevout scripts
        if (utxo->script && utxo->script_len) {
            bool is_p2tr = false;
            const script_flavour_t script_flavour = get_script_flavour(utxo->script, utxo->script_len, &is_p2tr);
            if (is_p2tr != (sig_type == WALLY_SIGTYPE_SW_V1)) {
                *errmsg = "Unsupported or invalid input script";
                retval = CBOR_RPC_BAD_PARAMETERS;
                goto cleanup;
            }
            update_aggregate_scripts_flavour(script_flavour, &aggregate_inputs_scripts_flavour);
        }

        // Ruby: a group input (Taproot or SegWit) - see if every group input is an address of the same registered group, and if so keep
        // the record to recognise the group's change (and receiving) addresses in the outputs
        if (is_group_input) {
            if (!group_change_abandoned) {
                size_t path_len = 0;
                uint32_t path[MAX_PATH_LEN];
                uint8_t chain = 0;
                if (!key_iter_get_path(&iter, path, MAX_PATH_LEN, &path_len)) {
                    group_change_abandoned = true;
                } else if (group) {
                    if (!group_script_matches(
                            group, network_id, path, path_len, utxo->script, utxo->script_len, &chain)) {
                        JADE_LOGW("Group '%s' inappropriate for input %u - group change detection abandoned",
                            group_name, index);
                        group_change_abandoned = true;
                    }
                } else {
                    group = JADE_MALLOC(sizeof(group_data_t));
                    if (!get_suitable_group_record(network_id, path, path_len, utxo->script, utxo->script_len,
                            group_name, sizeof(group_name), group)) {
                        group_change_abandoned = true;
                    }
                }
            }
            continue;
        }

        // If multisig, see if all signing inputs match the same persisted wallet record
        // and if so, cache the record details to use later to verify any multisig change outputs
        if (signing_flags & PSBT_SIGNING_MULTISIG_CHANGE_ABANDONED) {
            // Already abandoned multisig change detection - do nothing
        } else if (signing_flags & (PSBT_SIGNING_SINGLESIG | PSBT_SIGNING_GREEN_MULTISIG)) {
            // Green-multisig or singlesig input - mark multisig change detection as abandoned
            JADE_LOGW("Signing singlesig or Green-multisig input %u - multisig change detection abandoned", index);
            signing_flags |= PSBT_SIGNING_MULTISIG_CHANGE_ABANDONED;
        } else {
            size_t path_len = 0;
            uint32_t path[MAX_PATH_LEN];
            if (!key_iter_get_path(&iter, path, MAX_PATH_LEN, &path_len)) {
                JADE_LOGE("No valid path in input %u, ignoring", index);
                continue;
            }

            // Get the path tail after the last hardened element
            const size_t path_tail_start = path_get_unhardened_tail_index(path, path_len);
            JADE_ASSERT(path_tail_start <= path_len);
            const size_t path_tail_len = path_len - path_tail_start;

            if (signing_flags & PSBT_SIGNING_SINGLE_MULTISIG_RECORD) {
                // Test this input against the record previously found
                JADE_ASSERT(!multisig_data != !descriptor); // must be one or the other

                if (multisig_data
                    && !verify_multisig_script_matches(
                        multisig_data, &path[path_tail_start], path_tail_len, &iter, utxo->script, utxo->script_len)) {
                    // Previously found multisig record does not work for this input.  Abandon multisig
                    // change detection.
                    JADE_LOGW("Previously found multisig record '%s' inappropriate for input %u - change "
                              "detection abandoned",
                        wallet_name, index);
                    signing_flags |= PSBT_SIGNING_MULTISIG_CHANGE_ABANDONED;
                }

                if (descriptor
                    && !verify_descriptor_script_matches(wallet_name, descriptor, network_id, &path[path_tail_start],
                        path_tail_len, &iter, utxo->script, utxo->script_len)) {
                    // Previously found descriptor record does not work for this input.  Abandon multisig
                    // change detection.
                    JADE_LOGW("Previously found descriptor record '%s' inappropriate for input %u - change "
                              "detection abandoned",
                        wallet_name, index);
                    signing_flags |= PSBT_SIGNING_MULTISIG_CHANGE_ABANDONED;
                }
            } else {
                // Search all multisig and descriptor records looking for one that fits this input
                multisig_data = JADE_MALLOC(sizeof(multisig_data_t));
                if (get_suitable_multisig_record(&iter, &path[path_tail_start], path_tail_len, utxo->script,
                        utxo->script_len, wallet_name, sizeof(wallet_name), multisig_data)) {
                    JADE_LOGI("Signing multisig input - registered multisig record found: %s", wallet_name);
                    signing_flags |= PSBT_SIGNING_SINGLE_MULTISIG_RECORD;
                } else {
                    free(multisig_data);
                    multisig_data = NULL;
                }

                if (!multisig_data) {
                    descriptor = JADE_MALLOC(sizeof(descriptor_data_t));
                    if (get_suitable_descriptor_record(&iter, &path[path_tail_start], path_tail_len, utxo->script,
                            utxo->script_len, network_id, wallet_name, sizeof(wallet_name), descriptor)) {
                        JADE_LOGI("Signing multisig input - registered descriptor record found: %s", wallet_name);
                        signing_flags |= PSBT_SIGNING_SINGLE_MULTISIG_RECORD;
                    } else {
                        free(descriptor);
                        descriptor = NULL;
                    }
                }

                if (!multisig_data && !descriptor) {
                    // No suitable multisig or descriptor record - mark as abandoned
                    JADE_LOGW(
                        "No multisig or descriptor record found for input %u - change detection abandoned", index);
                    signing_flags |= PSBT_SIGNING_MULTISIG_CHANGE_ABANDONED;
                }
            }
        }
    } // iterate keys

    // Ruby: the group's own addresses are recognised only when every input signed is of that one registered group
    const bool only_group_inputs = signing_flags == PSBT_SIGNING_TAPROOT_GROUP;
    const group_data_t* const outputs_group = group && !group_change_abandoned && only_group_inputs ? group : NULL;

    // Examine outputs for change we can automatically validate
    if (!psbt_update_outputs(network_id, psbt, signing_flags, wallet_name, multisig_data, descriptor, outputs_group,
            group_name, output_info, errmsg)) {
        // errmsg will be populated
        retval = CBOR_RPC_BAD_PARAMETERS;
        goto cleanup;
    }

    // Sanity check amounts
    uint64_t output_amount = 0;
    if (wally_tx_get_total_output_satoshi(tx, &output_amount) != WALLY_OK) {
        *errmsg = "Total output amounts exceed maximum";
        retval = CBOR_RPC_BAD_PARAMETERS;
        goto cleanup;
    }
    uint64_t total_input_amount = 0;
    if (!checked_add_uint64(unverified_input_amount, input_amount, &total_input_amount)) {
        *errmsg = "Total input amounts exceed maximum";
        retval = CBOR_RPC_BAD_PARAMETERS;
        goto cleanup;
    }
    if (unverified_input_amount && !signing_segwit_v0) {
        // Not signing segwit v0 inputs - not vulnerable to segwit fee attack.
        // Treat unverified inputs as verified, since any sigs generated
        // for them are invalid in any other tx.
        unverified_input_amount = 0;
        input_amount = total_input_amount;
    }
    if (output_amount > total_input_amount) {
        *errmsg = "Total input amounts less than total output amounts";
        retval = CBOR_RPC_BAD_PARAMETERS;
        goto cleanup;
    }
    // Ruby: a SegWit v0 payment whose coins came without their previous transactions: the fee shown is only the part
    // of it Ruby can verify (Jade's segwit fee attack warning). The DistributedCryptography app sends the previous
    // transactions, so this is seen only with other hosts or a PSBT too large to carry them.
    const bool have_unverified_inputs = unverified_input_amount != 0;

    // Ruby: the signature hash of every input signed with a single signature (not MuSig2, not script path) is
    // computed now, before any screen: an input whose hash can not be made (eg. a malformed coin script) is refused
    // here, so the user is never asked to confirm a payment that then fails
    JADE_WALLY_VERIFY(wally_psbt_signing_cache_enable(psbt, 0));
    txhashes = JADE_CALLOC(psbt->num_inputs, WALLY_TXHASH_LEN);
    for (size_t index = 0; index < psbt->num_inputs; ++index) {
        if (!sig_types[index] || musig2_input_present(&psbt->inputs[index])
            || psbt->inputs[index].taproot_leaf_scripts.num_items) {
            continue;
        }
        if (!get_input_txhash(psbt, index, tx, txhashes + index * WALLY_TXHASH_LEN, WALLY_TXHASH_LEN)) {
            JADE_LOGE("Failed to generate tx input hash for input %u", index);
            *errmsg = "Failed to generate tx input hash";
            retval = CBOR_RPC_BAD_PARAMETERS;
            goto cleanup;
        }
    }

    {
        // Ruby: fee options of a group payment (see fee_options_approval)
        uint8_t txid[WALLY_TXHASH_LEN];
        uint8_t spend_hash[SHA256_LEN];
        // the fee the transaction claims (every input): the fee options are compared with it
        const uint64_t fee = total_input_amount - output_amount;
        JADE_WALLY_VERIFY(wally_tx_get_txid(tx, txid, sizeof(txid)));
        if (!hash_spend_outputs(tx, output_info, spend_hash, sizeof(spend_hash))) {
            *errmsg = "Failed to hash the outputs";
            retval = CBOR_RPC_INTERNAL_ERROR;
            goto cleanup;
        }

        if (take_fee_option_approval(network_id, txid, fee, spend_hash)) {
            // Approved with the first transaction of this payment: no screen
            JADE_LOGI("Fee option approved with its payment - signing without asking again");
        } else {
            uint8_t option_txids[MAX_FEE_OPTIONS - 1][WALLY_TXHASH_LEN];
            uint64_t fees[MAX_FEE_OPTIONS];
            bool fee_only[MAX_FEE_OPTIONS - 1] = { false };
            size_t num_options = 0;
            fees[0] = fee;
            if (params && rpc_has_field_data("fee_options", params)
                && !get_fee_options(params, tx, fee, option_txids, fees + 1, fee_only, MAX_FEE_OPTIONS - 1,
                    &num_options, errmsg)) {
                retval = CBOR_RPC_BAD_PARAMETERS;
                goto cleanup;
            }

            if (!show_btc_transaction_outputs_activity(network_id, tx, output_info)) {
                fee_options_approval.count = 0;
                *errmsg = "User declined to sign psbt";
                retval = CBOR_RPC_USER_CANCELLED;
                goto cleanup;
            }
            JADE_LOGD("User accepted outputs");

            const bool accepted = num_options
                ? show_btc_fee_options_confirmation_activity(network_id, fees, num_options + 1)
                : show_btc_fee_confirmation_activity(network_id, tx, output_info, aggregate_inputs_scripts_flavour,
                      input_amount, output_amount, have_unverified_inputs);
            if (!accepted) {
                fee_options_approval.count = 0;
                *errmsg = "User declined to sign psbt";
                retval = CBOR_RPC_USER_CANCELLED;
                goto cleanup;
            }
            JADE_LOGD("User accepted fee");

            if (have_unverified_inputs && !is_qr) {
                JADE_LOGI("Unverified inputs: asking 'Fee may be higher than shown'");
                const char* fee_msg[] = { "Fee may be higher", "than shown.", "Sign anyway?" };
                if (!await_yesno_activity(
                        "Sign Transaction", fee_msg, 3, false, "distributedcryptography.com/ruby/inputs")) {
                    fee_options_approval.count = 0;
                    *errmsg = "User declined to sign psbt";
                    retval = CBOR_RPC_USER_CANCELLED;
                    goto cleanup;
                }
            }

            // Keep the approval of the other fee options (replaces any older one)
            fee_options_approval.count = num_options;
            fee_options_approval.network_id = network_id;
            memcpy(fee_options_approval.spend_hash, spend_hash, sizeof(spend_hash));
            for (size_t i = 0; i < num_options; ++i) {
                memcpy(fee_options_approval.txids[i], option_txids[i], WALLY_TXHASH_LEN);
                fee_options_approval.fees[i] = fees[i + 1];
                fee_options_approval.fee_only[i] = fee_only[i];
            }
            fee_options_approval.expires = xTaskGetTickCount() + pdMS_TO_TICKS(FEE_OPTIONS_LIFETIME_MS);
        }
    }

    // Show warning if nothing to sign
    if (!signing_flags) {
        await_message_2("There are no relevant", "inputs to be signed");
    }

    display_processing_message_activity();

    // Sign our inputs (the signing cache was enabled before the screens)
    for (size_t index = 0; index < psbt->num_inputs; ++index) {
        // See if we flagged this input for signing
        if (!sig_types[index]) {
            JADE_LOGD("Not required to sign input %u", index);
            continue;
        }

        JADE_LOGD("Signing input %u", index);

        if (musig2_input_present(&psbt->inputs[index])) {
            // Ruby: a MuSig2 input: our partial signature with the nonces of round 1 (musig2.h)
            key_iter_input_begin(psbt, index, &iter);
            if (!iter.is_valid) {
                *errmsg = "Failed to generate signature";
                retval = CBOR_RPC_INTERNAL_ERROR;
                goto cleanup;
            }
            if (!musig2_sign_input(psbt, index, tx, &iter.hdkey, errmsg)) {
                retval = CBOR_RPC_BAD_PARAMETERS;
                goto cleanup;
            }
            continue;
        }

        if (psbt->inputs[index].taproot_leaf_scripts.num_items) {
            // Ruby: a script-path input (accepted by the key iterator only for multi_a or TEV bounty leaves of
            // our key): signed per leaf, never by the key path
            key_iter_input_begin(psbt, index, &iter);
            if (!iter.is_valid || !sign_taproot_script_path(psbt, index, tx, &iter.hdkey)) {
                *errmsg = "Failed to generate signature";
                retval = CBOR_RPC_INTERNAL_ERROR;
                goto cleanup;
            }
            continue;
        }

        // The txhash was computed before the screens
        const uint8_t* const txhash = txhashes + index * WALLY_TXHASH_LEN;

        key_iter_input_begin(psbt, index, &iter);
        while (iter.is_valid) {
            // Sign the input with this key
            const uint32_t sign_flags = EC_FLAG_GRIND_R;
            if (wally_psbt_sign_input_bip32(
                    psbt, index, iter.key_index, txhash, WALLY_TXHASH_LEN, &iter.hdkey, sign_flags)
                != WALLY_OK) {
                *errmsg = "Failed to generate signature";
                retval = CBOR_RPC_INTERNAL_ERROR;
                goto cleanup;
            }
            // Loop in case we need sign again - ie. we are multiple signers in a multisig
            // Continue search from next key index position
            key_iter_next(&iter);
        }
    }

    // No errors - may or may not have added signatures
    JADE_ASSERT(!retval);

cleanup:
    SENSITIVE_POP(&iter);
    if (has_musig2_inputs) {
        musig2_clear();
    }
    free(txhashes);
    free(group);
    free(descriptor);
    free(multisig_data);
    free(sig_types);
    free(output_info);
cleanup_tx:
    if (tx && psbt->version != WALLY_PSBT_VERSION_0) {
        JADE_WALLY_VERIFY(wally_tx_free(tx));
    }
    return retval;
}

typedef struct {
    const uint8_t* bytes;
    size_t bytes_len;
    struct wally_psbt* psbt_out;
} psbt_parse_data_t;

bool parse_psbt_bytes(void* ctx)
{
    JADE_ASSERT(ctx);
    psbt_parse_data_t* data = (psbt_parse_data_t*)ctx;
    data->psbt_out = NULL;
    const uint32_t flags = WALLY_PSBT_PARSE_FLAG_STRICT | WALLY_PSBT_PARSE_FLAG_COMPLETE;
    const int wret = wally_psbt_from_bytes(data->bytes, data->bytes_len, flags, &data->psbt_out);
    return wret == WALLY_OK && data->psbt_out != NULL;
}

// PSBT bytes -> wally struct
// Returns false on error.
// Otherwise caller takes ownership of wally struct, and must call wally_psbt_free()
bool deserialise_psbt(const uint8_t* bytes, const size_t bytes_len, struct wally_psbt** psbt_out)
{
    JADE_ASSERT(bytes);
    JADE_INIT_OUT_PPTR(psbt_out);

    psbt_parse_data_t data = { .bytes = bytes, .bytes_len = bytes_len, NULL };
    bool ret = false;

    if (bytes_len <= sizeof(PSBT_MAGIC_PREFIX)) {
        ret = false; // PSBT is too short
    } else if (!memcmp(bytes, PSBT_MAGIC_PREFIX, sizeof(PSBT_MAGIC_PREFIX))) {
        // PSBT - can parse immediately
        ret = parse_psbt_bytes(&data);
    }
    if (ret) {
        // Ruby: refuse a PSBT that libwally parses but cannot serialise back (eg. a non_witness_utxo
        // with no outputs). Otherwise the user would review, confirm and sign it, and only then get
        // "Failed to serialise sign psbt". Found by fuzzing: fuzz/README.md, finding F2.
        // Peak memory is no higher than the serialisation done after signing.
        uint8_t* check = NULL;
        size_t check_len = 0;
        if (serialise_psbt(data.psbt_out, &check, &check_len) && check_len) {
            free(check);
        } else {
            JADE_LOGE("PSBT parsed but does not serialise");
            JADE_WALLY_VERIFY(wally_psbt_free(data.psbt_out));
            data.psbt_out = NULL;
            ret = false;
        }
    }
    if (ret) {
        *psbt_out = data.psbt_out;
    } else {
        JADE_LOGE("Failed to parse PSBT");
    }
    return ret;
}

// PSBT wally struct -> bytes
// Returns false on error.
// Otherwise caller takes ownership of bytes, and must call free()
bool serialise_psbt(const struct wally_psbt* psbt, uint8_t** output, size_t* output_len)
{
    JADE_ASSERT(psbt);
    JADE_INIT_OUT_PPTR(output);
    JADE_INIT_OUT_SIZE(output_len);

    // Serialise updated psbt
    size_t psbt_len_out = 0;
    if (wally_psbt_get_length(psbt, 0, &psbt_len_out) != WALLY_OK) {
        return false;
    }

    uint8_t* psbt_bytes_out = JADE_MALLOC_PREFER_SPIRAM(psbt_len_out);
    size_t written = 0;
    if (wally_psbt_to_bytes(psbt, 0, psbt_bytes_out, psbt_len_out, &written) != WALLY_OK || written != psbt_len_out) {
        free(psbt_bytes_out);
        return false;
    }

    // Return allocated buffer
    *output = psbt_bytes_out;
    *output_len = psbt_len_out;
    return true;
}

void sign_psbt_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    // We expect a current message to be present
    ASSERT_CURRENT_MESSAGE(process, "sign_psbt");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);
    CHECK_NETWORK_CONSISTENT(process);

    struct wally_psbt* psbt = NULL;
#ifdef CONFIG_SPIRAM
    // The PSBT (and the signatures added to it) in PSRAM: see jade_wally_spiram_window()
    jade_wally_spiram_window(true);
#endif

    {
        // psbt must be sent as bytes
        const uint8_t* bytes = NULL;
        size_t bytes_len = 0;
        rpc_get_bytes_ptr("psbt", &params, &bytes, &bytes_len);
        if (!bytes || !bytes_len) {
            jade_process_reject_message(
                process, CBOR_RPC_BAD_PARAMETERS, "Failed to extract psbt bytes from parameters");
            goto cleanup;
        }

        // Parse to wally structure
        if (!deserialise_psbt(bytes, bytes_len, &psbt)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Failed to extract psbt from passed bytes");
            goto cleanup;
        }
        jade_process_call_on_exit(process, jade_wally_free_psbt_wrapper, psbt);
    }

    // Sign the psbt - parameter updated with any signatures
    const char* errmsg = NULL;
    const bool is_qr = false;
    const int errcode = sign_psbt(process, &params, network_id, psbt, is_qr, &errmsg);
    if (errcode) {
        jade_process_reject_message(process, errcode, errmsg);
        goto cleanup;
    }

    // Serialise signed psbt
    uint8_t* bytes = NULL;
    size_t bytes_len = 0;
    if (!serialise_psbt(psbt, &bytes, &bytes_len) || !bytes_len) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Failed to serialise sign psbt");
        goto cleanup;
    }
    jade_process_free_on_exit(process, bytes);

    // Send as cbor message - maybe split over N messages if the result is large
    char original_id[MAXLEN_ID + 1];
    size_t original_id_len = 0;
    rpc_get_id(&process->ctx.value, original_id, sizeof(original_id), &original_id_len);

    const int nmsgs = ((bytes_len - 1) / PSBT_OUT_CHUNK_SIZE) + 1;
    uint8_t* const msgbuf = JADE_MALLOC(MAX_OUTPUT_MSG_SIZE);
    uint8_t* chunk = bytes;
    for (size_t imsg = 0; imsg < nmsgs; ++imsg) {
        JADE_ASSERT(chunk < bytes + bytes_len);
        const size_t remaining = bytes + bytes_len - chunk;
        const size_t chunk_len = remaining < PSBT_OUT_CHUNK_SIZE ? remaining : PSBT_OUT_CHUNK_SIZE;
        const size_t seqnum = imsg + 1;
        jade_process_reply_to_message_bytes_sequence(
            &process->ctx, seqnum, nmsgs, chunk, chunk_len, msgbuf, MAX_OUTPUT_MSG_SIZE);
        chunk += chunk_len;

        if (seqnum < nmsgs) {
            // Await a 'get_extended_data' message
            jade_process_load_in_message(process, true);
            if (!IS_CURRENT_MESSAGE(process, "get_extended_data")) {
                // Protocol error
                jade_process_reject_message(
                    process, CBOR_RPC_PROTOCOL_ERROR, "Unexpected message, expecting 'get_extended_data'");
                free(msgbuf);
                goto cleanup;
            }

            // Sanity check extended-data payload fields
            GET_MSG_PARAMS(process);
            if (!check_extended_data_fields(&params, original_id, "sign_psbt", seqnum + 1, nmsgs)) {
                // Protocol error
                jade_process_reject_message(
                    process, CBOR_RPC_PROTOCOL_ERROR, "Mismatched fields in 'get_extended_data' message");
                free(msgbuf);
                goto cleanup;
            }
        }
    }
    free(msgbuf);

    JADE_LOGI("Success");

cleanup:
#ifdef CONFIG_SPIRAM
    jade_wally_spiram_window(false);
#endif
    return;
}
#endif // AMALGAMATED_BUILD
