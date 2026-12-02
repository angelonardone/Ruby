#ifndef UTILS_WALLY_EXT_H_
#define UTILS_WALLY_EXT_H_

#include <stdbool.h>

void jade_wally_init(void);
void jade_wally_randomize_secp_ctx(void);

void jade_wally_free_tx_wrapper(void* tx);
void jade_wally_free_map_wrapper(void* map);
void jade_wally_free_psbt_wrapper(void* psbt);

#ifdef CONFIG_SPIRAM
// Ruby: while open, the calling task's libwally allocations go to PSRAM first (only for public data)
void jade_wally_spiram_window(bool open);
#endif

#endif /* UTILS_WALLY_EXT_H_ */
