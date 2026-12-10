#ifndef AMALGAMATED_BUILD
#include "sign_utils.h"
#include "../jade_assert.h"
#include "../jade_wally_verify.h"
#include "../ui/sign_tx.h"
#include "../utils/cbor_rpc.h"
#include "../utils/malloc_ext.h"
#include "../utils/util.h"

#include <sodium/utils.h>

#include "process_utils.h"

bool params_txn_validate(const struct wally_tx* const tx, const char** errmsg)
{
    JADE_ASSERT(tx);
    JADE_INIT_OUT_PPTR(errmsg);

    // Reject empty transactions. A tx must have at least one input and one
    // output - this also guarantees a non-zero output count for later processing.
    if (!tx->num_inputs || !tx->num_outputs) {
        *errmsg = "Transaction has no inputs or outputs";
        return false;
    }

    if (tx->num_inputs > MAX_TX_INPUTS) {
        *errmsg = "Too many transaction inputs";
        return false;
    }
    if (tx->num_outputs > MAX_TX_OUTPUTS) {
        *errmsg = "Too many transaction outputs";
        return false;
    }
    return true;
}

bool sighash_is_supported(const uint32_t sig_type, const uint32_t sighash)
{
    if (sig_type == WALLY_SIGTYPE_SW_V1) {
        // Taproot: must be ALL or DEFAULT
        return sighash == WALLY_SIGHASH_DEFAULT || sighash == WALLY_SIGHASH_ALL;
    }
    // All other cases must be ALL at present
    return sighash == WALLY_SIGHASH_ALL;
}

bool show_btc_fee_confirmation_activity(const network_t network_id, const struct wally_tx* tx,
    const output_info_t* outinfo, const script_flavour_t aggregate_inputs_scripts_flavour, const uint64_t input_amount,
    const uint64_t output_amount, const bool have_unverified_inputs)
{
    JADE_ASSERT(tx);
    // outinfo is optional
    if (!have_unverified_inputs) {
        // Amount checks: only make sense for a complete input total
        JADE_ASSERT(input_amount && output_amount && input_amount >= output_amount);
    }

    // User to agree fee amount
    // The fee amount is the shortfall between input and output amounts
    // With unverified inputs excluded, 'fees' is only a lower bound, clamped to zero
    // The 'spend' amount is the total of the outputs not flagged as change
    const uint64_t fees = input_amount > output_amount ? input_amount - output_amount : 0;
    uint64_t spend_amount = output_amount;
    if (outinfo) {
        for (size_t i = 0; i < tx->num_outputs; ++i) {
            if (outinfo[i].flags & OUTPUT_FLAG_CHANGE) {
                // Deduct change output amount
                JADE_ASSERT(spend_amount >= tx->outputs[i].satoshi);
                spend_amount -= tx->outputs[i].satoshi;
            }
        }
    }

    const char* warnings[4] = { NULL, NULL, NULL, NULL }; // sufficient
    size_t warn_idx = 0;

    if (have_unverified_inputs) {
        // Excluded inputs may increase the fee (segwit fee attack)
        warnings[warn_idx++] = WARN_FEE_NOT_FINAL;
    }
    if (aggregate_inputs_scripts_flavour == SCRIPT_FLAVOUR_MIXED) {
        warnings[warn_idx++] = WARN_MIXED_INPUT_TYPES;
    }
    if (fees && fees >= spend_amount) {
        warnings[warn_idx++] = WARN_FEE_ABOVE_SPEND;
    }

    // Return whether the user accepts or declines
    return show_btc_final_confirmation_activity(network_id, fees, warnings, have_unverified_inputs);
}
#endif // AMALGAMATED_BUILD
