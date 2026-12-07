#ifndef AMALGAMATED_BUILD
#include "../jade_assert.h"
#include "../keychain.h"
#include "../process.h"
#include "../utils/cbor_rpc.h"
#include "../utils/network.h"
#include "../utils/util.h"
#include "../wallet.h"

#include "process_utils.h"

void get_xpubs_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    // We expect a current message to be present
    ASSERT_CURRENT_MESSAGE(process, "get_xpub");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);
    CHECK_NETWORK_CONSISTENT(process);

    // Ruby: NOT the root key, and not any key above an account (see ruby_xpub_path_allowed()).
    // (Jade allows the empty path here, and HWI uses it - a deliberate difference.)
    size_t written = 0;
    uint32_t path[MAX_PATH_LEN];
    const size_t max_path_len = sizeof(path) / sizeof(path[0]);
    const bool has_path = rpc_get_bip32_path("path", &params, path, max_path_len, &written);
    if (!has_path) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Failed to extract valid path from parameters");
        goto cleanup;
    }
    if (!ruby_xpub_path_allowed(path, written)) {
        jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS,
            "Ruby gives the xpub of an account only: purpose' (44, 48, 49, 84, 86) / coin' / account' / ...");
        goto cleanup;
    }

    char* output = NULL;
    if (!wallet_get_xpub(network_id, path, written, &output) || !output) {
        jade_process_reject_message(process, CBOR_RPC_INTERNAL_ERROR, "Cannot get xpub for path");
        goto cleanup;
    }
    jade_process_wally_free_string_on_exit(process, output);

    uint8_t buf[256];
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), output, cbor_result_string_cb);

    JADE_LOGI("Success");

cleanup:
    return;
}

// Ruby: the fingerprint of the master key (4 bytes), so the host never needs the master xpub.
// No parameters, no screen; as get_xpub, only for the host that unlocked Ruby with the PIN.
void get_master_fingerprint_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    ASSERT_CURRENT_MESSAGE(process, "get_master_fingerprint");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);

    uint8_t fingerprint[BIP32_KEY_FINGERPRINT_LEN];
    wallet_get_fingerprint(fingerprint, sizeof(fingerprint));

    const bytes_info_t bytes_info = { .data = fingerprint, .size = sizeof(fingerprint) };
    uint8_t buf[64];
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), &bytes_info, cbor_result_bytes_cb);

    JADE_LOGI("Success");
}
#endif // AMALGAMATED_BUILD
