#ifndef AMALGAMATED_BUILD
// Ruby: the screen of the HSM on Ruby (hsm.h, docs/ruby-hsm-mode.md 3.5)
#include "../button_events.h"
#include "../hsm.h"
#include "../jade_assert.h"
#include "../ui.h"

#include <stdio.h>

gui_activity_t* make_hsm_activity(void)
{
    uint8_t fp[4];
    uint32_t operations = 0, generation = 0, last_index = 0;
    const char* last_op = "";
    hsm_mode_status(fp, sizeof(fp), &operations, &generation, &last_op, &last_index);

    char line1[32], line2[32], line3[32];
    int ret = snprintf(line1, sizeof(line1), "Wallet %02X%02X%02X%02X, gen %lu", fp[0], fp[1], fp[2], fp[3], generation);
    JADE_ASSERT(ret > 0 && ret < sizeof(line1));
    ret = snprintf(line2, sizeof(line2), "Operations: %lu", operations);
    JADE_ASSERT(ret > 0 && ret < sizeof(line2));
    if (operations) {
        ret = snprintf(line3, sizeof(line3), "Last: %s #%lu", last_op, last_index);
    } else {
        ret = snprintf(line3, sizeof(line3), "Waiting for requests");
    }
    JADE_ASSERT(ret > 0 && ret < sizeof(line3));

    const char* message[] = { line1, line2, line3, "Not a wallet now" };
    btn_data_t footerbtns[] = { { .txt = "Exit HSM", .font = GUI_DEFAULT_FONT, .ev_id = BTN_HSM_EXIT } };
    return make_show_message_activity(message, 4, "HSM mode", NULL, 0, footerbtns, 1);
}
#endif // AMALGAMATED_BUILD
