#ifndef AMALGAMATED_BUILD
#include <inttypes.h>

#include "../descriptor.h"
#include "../group.h"
#include "../gui.h"
#include "../jade_assert.h"
#include "../keychain.h"
#include "../multisig.h"
#include "../process.h"
#include "../storage.h"
#include "../ui.h"
#include "../utils/address.h"
#include "../utils/cbor_rpc.h"
#include "../utils/malloc_ext.h"
#include "../utils/network.h"
#include "../wallet.h"

#include "../button_events.h"

#include <esp_event.h>
#include <wally_script.h>

#include "process_utils.h"

bool show_confirm_address_activity(const char* address, bool default_selection);

void get_receive_address_process(void* process_ptr)
{
    JADE_LOGI("Starting: %d", xPortGetFreeHeapSize());
    jade_process_t* process = process_ptr;

    // We expect a current message to be present
    ASSERT_CURRENT_MESSAGE(process, "get_receive_address");
    ASSERT_KEYCHAIN_UNLOCKED_BY_MESSAGE_SOURCE(process);
    GET_MSG_PARAMS(process);
    CHECK_NETWORK_CONSISTENT(process);

    // Handle single-sig and generic multisig script variants
    // (Green-multisig is the default for backwards compatibility)
    size_t script_len = 0;
    uint8_t script[WALLY_SCRIPTPUBKEY_P2WSH_LEN]; // Sufficient for all scripts

    char warning_msg[128];
    warning_msg[0] = '\0';
    const char* errmsg = NULL;

    // Confidential addresses are a Liquid feature, not supported by Ruby
    const bool confidential = rpc_get_bool_or("confidential", &params, false);
    if (confidential) {
        jade_process_reject_message(
            process, CBOR_RPC_BAD_PARAMETERS, "Confidential addresses only apply to liquid networks");
        goto cleanup;
    }

    if (rpc_has_field_data("multisig_name", &params)) {
        // Load multisig data record
        multisig_data_t* const multisig_data = JADE_MALLOC(sizeof(multisig_data_t));
        jade_process_free_on_exit(process, multisig_data);

        char multisig_name[MAX_MULTISIG_NAME_SIZE];
        if (!params_load_multisig(&params, multisig_name, sizeof(multisig_name), multisig_data, &errmsg)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, errmsg);
            goto cleanup;
        }

        // Get the paths (suffixes) and derive pubkeys
        const bool is_change = false;
        size_t written = 0;
        uint8_t pubkeys[MAX_ALLOWED_SIGNERS * EC_PUBLIC_KEY_LEN]; // Sufficient
        if (!params_multisig_pubkeys(is_change, &params, multisig_data, pubkeys, sizeof(pubkeys), &written, warning_msg,
                sizeof(warning_msg), &errmsg)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, errmsg);
            goto cleanup;
        }

        // Build a script pubkey for the passed parameters
        if (!wallet_build_multisig_script(multisig_data->variant, multisig_data->sorted, multisig_data->threshold,
                pubkeys, written, script, sizeof(script), &script_len)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Failed to generate valid multisig script");
            goto cleanup;
        }
    } else if (rpc_has_field_data("group_name", &params)) {
        // Ruby: an address of a registered DistributedCryptography group: branch 0 = receiving, 1 = change chain
        group_data_t* const group = JADE_MALLOC(sizeof(group_data_t));
        jade_process_free_on_exit(process, group);

        char group_name[NVS_KEY_NAME_MAX_SIZE];
        size_t written = 0;
        rpc_get_string("group_name", sizeof(group_name), &params, group_name, &written);
        if (!written || !storage_key_name_valid(group_name) || !group_load_from_storage(group_name, group, &errmsg)) {
            jade_process_reject_message(
                process, CBOR_RPC_BAD_PARAMETERS, errmsg ? errmsg : "Missing or invalid group_name");
            goto cleanup;
        }
        if (group->network_id != network_id) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Group registered for another network");
            goto cleanup;
        }

        const uint32_t branch = rpc_get_uint32_or("branch", &params, 0); // optional
        uint32_t pointer = 0;
        if (branch > GROUP_CHAIN_CHANGE || !rpc_get_uint32("pointer", &params, &pointer)
            || !group_get_script(group, (uint8_t)branch, pointer, script, sizeof(script))) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Failed to generate valid group script");
            goto cleanup;
        }
        script_len = WALLY_SCRIPTPUBKEY_P2TR_LEN;
        if (branch == GROUP_CHAIN_CHANGE) {
            const int ret = snprintf(warning_msg, sizeof(warning_msg), "\nNote:\nGroup change\naddress");
            JADE_ASSERT(ret > 0 && ret < sizeof(warning_msg));
        }
    } else if (rpc_has_field_data("descriptor_name", &params)) {
        // Load descriptor record
        descriptor_data_t* const descriptor = JADE_MALLOC(sizeof(descriptor_data_t));
        jade_process_free_on_exit(process, descriptor);

        char descriptor_name[MAX_DESCRIPTOR_NAME_SIZE];
        if (!params_load_descriptor(&params, descriptor_name, sizeof(descriptor_name), descriptor, &errmsg)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, errmsg);
            goto cleanup;
        }

        // The path is given in two parts - optional (change) branch and mandatory index pointer
        const uint32_t branch = rpc_get_uint32_or("branch", &params, 0); // optional
        uint32_t pointer = 0;
        if (!rpc_get_uint32("pointer", &params, &pointer)) {
            jade_process_reject_message(
                process, CBOR_RPC_BAD_PARAMETERS, "Failed to extract path elements from parameters");
            goto cleanup;
        }

        if (branch || !wallet_is_expected_descriptor_child_num(pointer)) {
            const int ret = snprintf(warning_msg, sizeof(warning_msg), "\nWarning:\nNon-standard %s:\n%" PRIu32,
                branch ? "(change)" : "child", pointer);
            JADE_ASSERT(ret > 0 && ret < sizeof(warning_msg));
        }

        // Build a script pubkey for the passed parameters
        if (!wallet_build_descriptor_script(network_id, descriptor_name, descriptor, branch, pointer, script,
                sizeof(script), &script_len, &errmsg)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Failed to generate valid descriptor script");
            goto cleanup;
        }
    } else {
        uint32_t path[MAX_PATH_LEN];
        size_t path_len = 0;
        const size_t max_path_len = sizeof(path) / sizeof(path[0]);

        char variant[MAX_VARIANT_LEN];
        script_variant_t script_variant;

        // Green-multisig is the default (for backwards compatibility) if no variant passed
        size_t written = 0;
        rpc_get_string("variant", sizeof(variant), &params, variant, &written);
        if (!get_script_variant(variant, written, &script_variant)) {
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Invalid script variant parameter");
            goto cleanup;
        }

        if (is_greenaddress(script_variant)) {
            // For green-multisig the path is constructed from subaccount, branch and pointer
            uint32_t subaccount = 0, branch = 0, pointer = 0;
            if (!rpc_get_uint32("subaccount", &params, &subaccount) || !rpc_get_uint32("branch", &params, &branch)
                || !rpc_get_uint32("pointer", &params, &pointer)) {
                jade_process_reject_message(
                    process, CBOR_RPC_BAD_PARAMETERS, "Failed to extract path elements from parameters");
                goto cleanup;
            }
            wallet_build_receive_path(subaccount, branch, pointer, path, max_path_len, &path_len);

            // Optional xpub for 2of3 accounts
            written = 0;
            char xpubrecovery[120]; // Should be sufficient as all xpubs should be <= 112
            rpc_get_string("recovery_xpub", sizeof(xpubrecovery), &params, xpubrecovery, &written);

            // Optional 'blocks' for csv outputs
            const uint32_t csv_blocks = rpc_get_uint32_or("csv_blocks", &params, 0);

            if (csv_blocks && !network_is_known_csv_blocks(network_id, csv_blocks)) {
                const int ret
                    = snprintf(warning_msg, sizeof(warning_msg), "\nWarning:\nNon-standard csv:\n%" PRIu32, csv_blocks);
                JADE_ASSERT(ret > 0 && ret < sizeof(warning_msg));
            }

            // Build a script pubkey for the passed parameters
            if (!wallet_build_ga_script(network_id, written ? xpubrecovery : NULL, csv_blocks, path, path_len, script,
                    sizeof(script), &script_len)) {
                jade_process_reject_message(
                    process, CBOR_RPC_BAD_PARAMETERS, "Failed to generate valid green address script");
                goto cleanup;
            }
        } else if (is_singlesig(script_variant)) {
            // For single-sig the path is explicit in the params
            if (!rpc_get_bip32_path("path", &params, path, max_path_len, &path_len) || path_len == 0) {
                jade_process_reject_message(
                    process, CBOR_RPC_BAD_PARAMETERS, "Failed to extract valid path from parameters");
                goto cleanup;
            }

            // If paths not as expected show a warning message with the address
            bool is_change = false;
            if (!wallet_is_expected_singlesig_path(network_id, script_variant, is_change, path, path_len)) {
                is_change = true;
                is_change = wallet_is_expected_singlesig_path(network_id, script_variant, is_change, path, path_len);

                char path_str[MAX_PATH_STR_LEN(MAX_PATH_LEN)];
                const bool path_only = false;
                if (!wallet_bip32_path_as_str(path, path_len, path_str, sizeof(path_str), path_only)) {
                    jade_process_reject_message(
                        process, CBOR_RPC_INTERNAL_ERROR, "Failed to convert path to string format");
                    goto cleanup;
                }
                const char* path_desc = is_change ? "Note:\nChange path" : "Warning:\nUnusual path";
                const int ret = snprintf(warning_msg, sizeof(warning_msg), "\n%s\n%s", path_desc, path_str);
                JADE_ASSERT(ret > 0 && ret < sizeof(warning_msg));
            }

            // Build a script pubkey for the passed parameters
            struct ext_key derived;
            if (!wallet_get_hdkey(path, path_len, BIP32_FLAG_KEY_PUBLIC | BIP32_FLAG_SKIP_HASH, &derived)
                || !wallet_build_singlesig_script(
                    network_id, script_variant, &derived, script, sizeof(script), &script_len)) {
                jade_process_reject_message(
                    process, CBOR_RPC_BAD_PARAMETERS, "Failed to generate valid singlesig script");
                goto cleanup;
            }
        } else {
            // Multisig handled above, so should be nothing left
            jade_process_reject_message(process, CBOR_RPC_BAD_PARAMETERS, "Unhandled script variant");
            goto cleanup;
        }
    }

    // Convert that into an address string
    JADE_ASSERT(script_len > 0);
    char address[MAX_ADDRESS_LEN];
    const bool has_value = false;
    script_to_address(network_id, script, script_len, has_value, address, sizeof(address));

    // Display to the user to confirm
    const bool default_selection = false;
    if (!show_confirm_address_activity(address, default_selection)) {
        JADE_LOGW("User declined to confirm address");
        jade_process_reject_message(process, CBOR_RPC_USER_CANCELLED, "User declined to confirm address");
        goto cleanup;
    }

    JADE_LOGD("User pressed accept");

    // Show warning if necessary
    if (warning_msg[0] != '\0') {
        await_message(warning_msg);
    }

    // Reply with the address
    uint8_t buf[256];
    jade_process_reply_to_message_result(&process->ctx, buf, sizeof(buf), address, cbor_result_string_cb);

    JADE_LOGI("Success");

cleanup:
    return;
}
#endif // AMALGAMATED_BUILD
