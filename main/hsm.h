#ifndef HSM_H_
#define HSM_H_

// Ruby: the HSM of DistributedCryptography on Ruby (docs/ruby-hsm-mode.md, docs/hsm-key-rotation.md).
//
// Keys: m/<purpose>'/<coin>'/0'/<branch>'/<generation>'/<index>' (everything hardened). purpose = the account of the
// app wallet: 86 (BIP86 Taproot wallets, the default) or 84 (BIP84 wallets, the default of the app since 2026-12-09).
// Each purpose has its own HSM: its keys and its generations.
//   branch 6000' = the HSM in memory of the wallet (the app derives it from what get_utility_keys exports);
//   branch 7000' = the HSM on Ruby: never exported, used only here (see ruby_is_hsm_reserved_path).
// Generations: per purpose and branch, the current one (starts at 1) and the decrypt-only ones not finished yet (newest first),
// kept in flash with the wallet. Raised (rotate) and removed (finish) only with a confirmation on Ruby.
//
// HSM mode: after hsm_enter Ruby keeps only the 7000' keys of the loaded generations and the API key, in RAM, and
// clears its wallet (seed, master key): it answers only hsm_request until it restarts.

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define HSM_PURPOSE_BIP84 84
#define HSM_PURPOSE_BIP86 86
#define HSM_DEFAULT_PURPOSE HSM_PURPOSE_BIP86 // what a request without 'purpose' means (apps before 2026-12-09)
#define HSM_BRANCH_MEMORY 6000
#define HSM_BRANCH_RUBY 7000
#define HSM_MAX_DECRYPT_ONLY 16
#define HSM_MAX_GENERATION 1000000
#define HSM_MAX_API_KEY_LEN 128
#define HSM_CLOCK_SKEW_SECS 300

typedef struct {
    uint32_t current;
    uint32_t num_decrypt_only;
    uint32_t decrypt_only[HSM_MAX_DECRYPT_ONLY]; // newest first
} hsm_generations_t;

// Generations in flash (defaults: current 1, none decrypt-only)
bool hsm_purpose_valid(uint32_t purpose);
bool hsm_branch_valid(uint32_t branch);
void hsm_load_generations(uint32_t purpose, uint32_t branch, hsm_generations_t* gens);
bool hsm_store_generations(uint32_t purpose, uint32_t branch, const hsm_generations_t* gens);
bool hsm_generation_loaded(const hsm_generations_t* gens, uint32_t generation);

// The key m/<purpose>'/<coin>'/0'/<branch>'/<generation>'/<index>' of the wallet in the keychain (normal mode)
bool hsm_wallet_child_key(bool mainnet, uint32_t purpose, uint32_t branch, uint32_t generation, uint32_t index, uint8_t* privkey, size_t privkey_len);

// HSM mode
bool hsm_mode_active(void);
uint32_t hsm_mode_version(void); // changes after each operation (the HSM screen is drawn again)
void hsm_mode_status(uint8_t* fingerprint, size_t fingerprint_len, uint32_t* operations, uint32_t* current_generation,
    const char** last_op, uint32_t* last_index);
// Derives the 7000' generation keys of the wallet in the keychain, keeps the API key and the clock, clears the
// keychain. false (nothing changed) on any error.
bool hsm_mode_enter(bool mainnet, uint32_t purpose, const uint8_t* api_key, size_t api_key_len, uint64_t utc_time);
void hsm_mode_exit_and_restart(void);
void hsm_mode_check_power(void); // USB power lost in HSM mode: wipe and power off

// HSM mode: the checks of one request (hsm-api-key.md 3.2). lines = the hex SHA-256 of each parameter, in order.
// Returns 0 = authorized, 1 = unauthorized, 2 = busy (the nonce ring is full).
int hsm_mode_authorize(const char* op, size_t op_len, const char* timestamp, size_t timestamp_len, const char* nonce,
    size_t nonce_len, const char* signature, size_t signature_len, const char lines[][65], size_t num_lines);
// The child key of a loaded 7000' generation (0 = the current one); false if not loaded
bool hsm_mode_child_key(uint32_t generation, uint32_t index, uint8_t* privkey, size_t privkey_len, uint32_t* used_generation);
size_t hsm_mode_generations(uint32_t* generations, size_t max); // current first
void hsm_mode_record(const char* op, uint32_t index);

// hex(SHA-256(text)) as the HMAC client writes a parameter line (65 bytes with the nul)
void hsm_hex_sha256(const uint8_t* data, size_t len, char* out65);
void hsm_hex_sha256_uint(uint32_t value, char* out65);

#endif /* HSM_H_ */
