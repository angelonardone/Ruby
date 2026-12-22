// Ruby: power management of the emulated LilyGO T-Display-S3 (qemu).
// The real board (power/tdisplays3.inc) reads the battery through an ADC and has no charging status; on USB power
// without a battery it reads under 1 V and reports USB power. The emulator is that board on USB power with no
// battery, so the screens, the version info and the idle-timeout (reboot to lock on USB power) are the real board's.
// Turning it off (Sleep) restarts the emulator: the real board goes to deep sleep and wakes up from a reset.
#include <esp_system.h>

esp_err_t power_init(void) { return ESP_OK; }

esp_err_t power_shutdown(void)
{
    esp_restart();
    return ESP_OK;
}

esp_err_t power_screen_on(void) { return ESP_OK; }
esp_err_t power_screen_off(void) { return ESP_OK; }

esp_err_t power_backlight_on(const uint8_t brightness) { return ESP_OK; }
esp_err_t power_backlight_off(void) { return ESP_OK; }

esp_err_t power_camera_on(void) { return ESP_OK; }
esp_err_t power_camera_off(void) { return ESP_OK; }

// power/tdisplays3.inc with no battery on USB power: vbat under 1 V, so status 0 and "charging" = USB powered
uint16_t power_get_vbat(void) { return 0; }
uint8_t power_get_battery_status(void) { return 0; }
bool power_get_battery_charging(void) { return true; }
uint16_t power_get_ibat_charge(void) { return 0; }
uint16_t power_get_ibat_discharge(void) { return 0; }
uint16_t power_get_vusb(void) { return 0; }
uint16_t power_get_iusb(void) { return 0; }
uint16_t power_get_temp(void) { return 0; }

void disable_usb_host(void) {}
void enable_usb_host(void) {}

bool usb_is_powered(void) { return true; }
