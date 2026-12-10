#ifndef AMALGAMATED_BUILD
// Ruby: the HSM of DistributedCryptography on Ruby - see hsm.h, docs/ruby-hsm-mode.md
#include "hsm.h"
#include "jade_assert.h"
#include "jade_wally_verify.h"
#include "keychain.h"
#include "power.h"
#include "sensitive.h"
#include "storage.h"
#include "utils/malloc_ext.h"
#include "utils/util.h"

#include <esp_system.h>
#include <esp_timer.h>
#include <string.h>
#include <wally_bip32.h>
#include <wally_crypto.h>

// ---------------------------------------------------------------- generations in flash

bool hsm_purpose_valid(const uint32_t purpose) { return purpose == HSM_PURPOSE_BIP84 || purpose == HSM_PURPOSE_BIP86; }

bool hsm_branch_valid(const uint32_t branch) { return branch == HSM_BRANCH_MEMORY || branch == HSM_BRANCH_RUBY; }

// Stored as little-endian uint32: current, count, the decrypt-only generations
void hsm_load_generations(const uint32_t purpose, const uint32_t branch, hsm_generations_t* gens)
{
    JADE_ASSERT(hsm_purpose_valid(purpose));
    JADE_ASSERT(hsm_branch_valid(branch));
    JADE_ASSERT(gens);
    memset(gens, 0, sizeof(*gens));
    gens->current = 1;

    uint32_t data[2 + HSM_MAX_DECRYPT_ONLY];
    size_t written = 0;
    if (!storage_get_hsm_generations(purpose, branch, (uint8_t*)data, sizeof(data), &written) || written < 2 * sizeof(uint32_t)
        || written % sizeof(uint32_t)) {
        return;
    }
    const uint32_t count = data[1];
    if (data[0] < 1 || data[0] > HSM_MAX_GENERATION || count > HSM_MAX_DECRYPT_ONLY
        || written != (2 + count) * sizeof(uint32_t)) {
        JADE_LOGE("Invalid HSM generations in flash for purpose %lu branch %lu", purpose, branch);
        return;
    }
    gens->current = data[0];
    gens->num_decrypt_only = count;
    memcpy(gens->decrypt_only, data + 2, count * sizeof(uint32_t));
}

bool hsm_store_generations(const uint32_t purpose, const uint32_t branch, const hsm_generations_t* gens)
{
    JADE_ASSERT(hsm_purpose_valid(purpose));
    JADE_ASSERT(hsm_branch_valid(branch));
    JADE_ASSERT(gens);
    JADE_ASSERT(gens->current >= 1 && gens->current <= HSM_MAX_GENERATION);
    JADE_ASSERT(gens->num_decrypt_only <= HSM_MAX_DECRYPT_ONLY);

    uint32_t data[2 + HSM_MAX_DECRYPT_ONLY];
    data[0] = gens->current;
    data[1] = gens->num_decrypt_only;
    memcpy(data + 2, gens->decrypt_only, gens->num_decrypt_only * sizeof(uint32_t));
    return storage_set_hsm_generations(
        purpose, branch, (const uint8_t*)data, (2 + gens->num_decrypt_only) * sizeof(uint32_t));
}

bool hsm_generation_loaded(const hsm_generations_t* gens, const uint32_t generation)
{
    JADE_ASSERT(gens);
    if (generation == gens->current) {
        return true;
    }
    for (size_t i = 0; i < gens->num_decrypt_only; ++i) {
        if (gens->decrypt_only[i] == generation) {
            return true;
        }
    }
    return false;
}

// The HSM path relative to nothing: <purpose>'/<coin>'/0'/<branch>'/<generation>'
static void hsm_generation_path(
    const bool mainnet, const uint32_t purpose, const uint32_t branch, const uint32_t generation, uint32_t* path)
{
    JADE_ASSERT(hsm_purpose_valid(purpose));
    path[0] = harden(purpose);
    path[1] = harden(mainnet ? 0 : 1);
    path[2] = harden(0);
    path[3] = harden(branch);
    path[4] = harden(generation);
}

bool hsm_wallet_child_key(const bool mainnet, const uint32_t purpose, const uint32_t branch, const uint32_t generation, const uint32_t index,
    uint8_t* privkey, const size_t privkey_len)
{
    JADE_ASSERT(keychain_get());
    JADE_ASSERT(privkey);
    JADE_ASSERT(privkey_len == EC_PRIVATE_KEY_LEN);
    if (!hsm_purpose_valid(purpose) || !hsm_branch_valid(branch) || generation < 1 || generation > HSM_MAX_GENERATION || index & 0x80000000) {
        return false;
    }
    // NOTE: derived directly from the master (wallet_get_hdkey refuses the 7000' branch on purpose)
    uint32_t path[6];
    hsm_generation_path(mainnet, purpose, branch, generation, path);
    path[5] = harden(index);
    struct ext_key derived;
    SENSITIVE_PUSH(&derived, sizeof(derived));
    const bool ok = bip32_key_from_parent_path(&keychain_get()->xpriv, path, 6,
                        BIP32_FLAG_KEY_PRIVATE | BIP32_FLAG_SKIP_HASH, &derived)
        == WALLY_OK;
    if (ok) {
        memcpy(privkey, derived.priv_key + 1, EC_PRIVATE_KEY_LEN);
    }
    SENSITIVE_POP(&derived);
    return ok;
}

// ---------------------------------------------------------------- HSM mode

// 8-byte hashes of the nonces accepted in the last HSM_CLOCK_SKEW_SECS (+ the skew), with the uptime they expire at
#define HSM_NONCE_RING 1024
typedef struct {
    uint8_t hash[8];
    uint32_t expiry; // seconds of uptime; 0 = free
} hsm_nonce_t;

typedef struct {
    bool active;
    uint8_t fingerprint[BIP32_KEY_FINGERPRINT_LEN];
    uint32_t num_generations; // current first
    uint32_t generations[1 + HSM_MAX_DECRYPT_ONLY];
    struct ext_key generation_keys[1 + HSM_MAX_DECRYPT_ONLY]; // m/<purpose>'/c'/0'/7000'/<generation>'
    uint8_t api_key[HSM_MAX_API_KEY_LEN];
    size_t api_key_len;
    uint64_t utc_at_enter;
    uint64_t uptime_at_enter; // seconds
    hsm_nonce_t* nonces;
    uint32_t operations;
    uint32_t version;
    const char* last_op;
    uint32_t last_index;
} hsm_state_t;

static hsm_state_t* hsm = NULL;

static uint64_t uptime_secs(void) { return (uint64_t)(esp_timer_get_time() / 1000000); }

bool hsm_mode_active(void) { return hsm && hsm->active; }

uint32_t hsm_mode_version(void) { return hsm ? hsm->version : 0; }

void hsm_mode_status(uint8_t* fingerprint, const size_t fingerprint_len, uint32_t* operations,
    uint32_t* current_generation, const char** last_op, uint32_t* last_index)
{
    JADE_ASSERT(hsm_mode_active());
    JADE_ASSERT(fingerprint && fingerprint_len == BIP32_KEY_FINGERPRINT_LEN);
    JADE_ASSERT(operations && current_generation && last_op && last_index);
    memcpy(fingerprint, hsm->fingerprint, fingerprint_len);
    *operations = hsm->operations;
    *current_generation = hsm->generations[0];
    *last_op = hsm->last_op;
    *last_index = hsm->last_index;
}

static void hsm_wipe(void)
{
    if (hsm) {
        if (hsm->nonces) {
            free(hsm->nonces);
        }
        wally_bzero(hsm, sizeof(*hsm));
        free(hsm);
        hsm = NULL;
    }
}

bool hsm_mode_enter(const bool mainnet, const uint32_t purpose, const uint8_t* api_key, const size_t api_key_len,
    const uint64_t utc_time)
{
    JADE_ASSERT(keychain_get());
    JADE_ASSERT(!hsm_mode_active());
    if (!hsm_purpose_valid(purpose) || !api_key || !api_key_len || api_key_len > HSM_MAX_API_KEY_LEN || utc_time < 1700000000) {
        return false;
    }

    hsm_generations_t gens;
    hsm_load_generations(purpose, HSM_BRANCH_RUBY, &gens);

    hsm_wipe();
    hsm = JADE_CALLOC(1, sizeof(hsm_state_t));
    hsm->nonces = JADE_CALLOC(HSM_NONCE_RING, sizeof(hsm_nonce_t));

    memcpy(hsm->fingerprint, keychain_get()->xpriv.hash160, sizeof(hsm->fingerprint));
    hsm->generations[0] = gens.current;
    for (size_t i = 0; i < gens.num_decrypt_only; ++i) {
        hsm->generations[1 + i] = gens.decrypt_only[i];
    }
    hsm->num_generations = 1 + gens.num_decrypt_only;
    for (size_t i = 0; i < hsm->num_generations; ++i) {
        uint32_t path[5];
        hsm_generation_path(mainnet, purpose, HSM_BRANCH_RUBY, hsm->generations[i], path);
        if (bip32_key_from_parent_path(&keychain_get()->xpriv, path, 5, BIP32_FLAG_KEY_PRIVATE | BIP32_FLAG_SKIP_HASH,
                &hsm->generation_keys[i])
            != WALLY_OK) {
            hsm_wipe();
            return false;
        }
    }
    memcpy(hsm->api_key, api_key, api_key_len);
    hsm->api_key_len = api_key_len;
    hsm->utc_at_enter = utc_time;
    hsm->uptime_at_enter = uptime_secs();
    hsm->last_op = "";
    hsm->active = true;
    hsm->version = 1;

    // Ruby is no longer a wallet: the seed and every other key go (until the next restart, which ends HSM mode)
    keychain_clear();
    JADE_LOGI("HSM mode: %lu generation(s), current %lu", hsm->num_generations, hsm->generations[0]);
    return true;
}

void hsm_mode_exit_and_restart(void)
{
    hsm_wipe();
    keychain_clear();
    esp_restart();
}

void hsm_mode_check_power(void)
{
    if (hsm_mode_active() && !usb_is_powered()) {
        JADE_LOGW("HSM mode: USB power lost - wiping and turning off");
        hsm_wipe();
        keychain_clear();
        power_shutdown();
    }
}

void hsm_hex_sha256(const uint8_t* data, const size_t len, char* out65)
{
    JADE_ASSERT(out65);
    uint8_t hash[SHA256_LEN];
    JADE_WALLY_VERIFY(wally_sha256(data, len, hash, sizeof(hash)));
    static const char hex[] = "0123456789abcdef";
    for (size_t i = 0; i < SHA256_LEN; ++i) {
        out65[2 * i] = hex[hash[i] >> 4];
        out65[2 * i + 1] = hex[hash[i] & 0x0f];
    }
    out65[64] = '\0';
}

void hsm_hex_sha256_uint(const uint32_t value, char* out65)
{
    char text[12];
    const int ret = snprintf(text, sizeof(text), "%lu", (unsigned long)value);
    JADE_ASSERT(ret > 0 && ret < sizeof(text));
    hsm_hex_sha256((const uint8_t*)text, ret, out65);
}

static bool hsm_parse_uint64(const char* text, const size_t len, uint64_t* value)
{
    if (!len || len > 19) {
        return false;
    }
    uint64_t v = 0;
    for (size_t i = 0; i < len; ++i) {
        if (text[i] < '0' || text[i] > '9') {
            return false;
        }
        v = v * 10 + (text[i] - '0');
    }
    *value = v;
    return true;
}

static int hex_digit(const char c)
{
    return c >= '0' && c <= '9' ? c - '0' : c >= 'a' && c <= 'f' ? c - 'a' + 10 : c >= 'A' && c <= 'F' ? c - 'A' + 10 : -1;
}

int hsm_mode_authorize(const char* op, const size_t op_len, const char* timestamp, const size_t timestamp_len,
    const char* nonce, const size_t nonce_len, const char* signature, const size_t signature_len, const char lines[][65],
    const size_t num_lines)
{
    JADE_ASSERT(hsm_mode_active());
    if (!op || !op_len || !timestamp || !nonce || !signature || signature_len != 2 * HMAC_SHA256_LEN) {
        return 1;
    }

    // The time: within the skew of Ruby's clock (the UTC time of hsm_enter + uptime)
    uint64_t ts = 0;
    if (!hsm_parse_uint64(timestamp, timestamp_len, &ts)) {
        return 1;
    }
    const uint64_t up = uptime_secs();
    const uint64_t now = hsm->utc_at_enter + (up - hsm->uptime_at_enter);
    if (ts + HSM_CLOCK_SKEW_SECS < now || ts > now + HSM_CLOCK_SKEW_SECS) {
        return 1;
    }

    // The nonce: 16-128 of A-Z a-z 0-9 - _
    if (nonce_len < 16 || nonce_len > 128) {
        return 1;
    }
    for (size_t i = 0; i < nonce_len; ++i) {
        const char c = nonce[i];
        if (!((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '-' || c == '_')) {
            return 1;
        }
    }

    // HMAC-SHA256(api key, StringToSign)
    uint8_t expected[HMAC_SHA256_LEN];
    {
        // StringToSign = "DC-HSM-HMAC-SHA256\n" op "\n" timestamp "\n" nonce ("\n" line)*
        const size_t len = 18 + 1 + op_len + 1 + timestamp_len + 1 + nonce_len + num_lines * 65;
        char* const sts = JADE_MALLOC(len);
        size_t pos = 0;
        memcpy(sts + pos, "DC-HSM-HMAC-SHA256\n", 19);
        pos += 19;
        memcpy(sts + pos, op, op_len);
        pos += op_len;
        sts[pos++] = '\n';
        memcpy(sts + pos, timestamp, timestamp_len);
        pos += timestamp_len;
        sts[pos++] = '\n';
        memcpy(sts + pos, nonce, nonce_len);
        pos += nonce_len;
        for (size_t i = 0; i < num_lines; ++i) {
            sts[pos++] = '\n';
            memcpy(sts + pos, lines[i], 64);
            pos += 64;
        }
        JADE_ASSERT(pos <= len);
        JADE_WALLY_VERIFY(
            wally_hmac_sha256(hsm->api_key, hsm->api_key_len, (const uint8_t*)sts, pos, expected, sizeof(expected)));
        free(sts);
    }
    uint8_t diff = 0;
    for (size_t i = 0; i < HMAC_SHA256_LEN; ++i) {
        const int hi = hex_digit(signature[2 * i]);
        const int lo = hex_digit(signature[2 * i + 1]);
        if (hi < 0 || lo < 0) {
            return 1;
        }
        diff |= (uint8_t)((hi << 4) | lo) ^ expected[i];
    }
    if (diff) {
        return 1;
    }

    // Accepted once: the nonce is remembered until its timestamp leaves the window
    uint8_t nonce_hash[SHA256_LEN];
    JADE_WALLY_VERIFY(wally_sha256((const uint8_t*)nonce, nonce_len, nonce_hash, sizeof(nonce_hash)));
    hsm_nonce_t* free_slot = NULL;
    for (size_t i = 0; i < HSM_NONCE_RING; ++i) {
        hsm_nonce_t* const n = &hsm->nonces[i];
        if (n->expiry && n->expiry >= up) {
            if (!memcmp(n->hash, nonce_hash, sizeof(n->hash))) {
                return 1; // replayed
            }
        } else if (!free_slot) {
            free_slot = n;
        }
    }
    if (!free_slot) {
        return 2; // busy: too many requests in the window
    }
    memcpy(free_slot->hash, nonce_hash, sizeof(free_slot->hash));
    // the uptime at which ts + skew is reached
    const uint64_t expiry_utc = ts + HSM_CLOCK_SKEW_SECS;
    free_slot->expiry = (uint32_t)(hsm->uptime_at_enter + (expiry_utc - hsm->utc_at_enter) + 1);
    return 0;
}

size_t hsm_mode_generations(uint32_t* generations, const size_t max)
{
    JADE_ASSERT(hsm_mode_active());
    JADE_ASSERT(generations);
    const size_t n = hsm->num_generations < max ? hsm->num_generations : max;
    memcpy(generations, hsm->generations, n * sizeof(uint32_t));
    return n;
}

bool hsm_mode_child_key(const uint32_t generation, const uint32_t index, uint8_t* privkey, const size_t privkey_len,
    uint32_t* used_generation)
{
    JADE_ASSERT(hsm_mode_active());
    JADE_ASSERT(privkey && privkey_len == EC_PRIVATE_KEY_LEN);
    JADE_ASSERT(used_generation);
    if (index & 0x80000000) {
        return false;
    }
    const uint32_t g = generation ? generation : hsm->generations[0];
    for (size_t i = 0; i < hsm->num_generations; ++i) {
        if (hsm->generations[i] == g) {
            struct ext_key child;
            SENSITIVE_PUSH(&child, sizeof(child));
            const bool ok = bip32_key_from_parent(&hsm->generation_keys[i], harden(index),
                                BIP32_FLAG_KEY_PRIVATE | BIP32_FLAG_SKIP_HASH, &child)
                == WALLY_OK;
            if (ok) {
                memcpy(privkey, child.priv_key + 1, EC_PRIVATE_KEY_LEN);
                *used_generation = g;
            }
            SENSITIVE_POP(&child);
            return ok;
        }
    }
    return false;
}

void hsm_mode_record(const char* op, const uint32_t index)
{
    JADE_ASSERT(hsm_mode_active());
    hsm->operations++;
    hsm->last_op = op;
    hsm->last_index = index;
    hsm->version++;
}
#endif // AMALGAMATED_BUILD
