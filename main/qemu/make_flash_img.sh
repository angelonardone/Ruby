#!/usr/bin/env bash
set -eo pipefail

if [ -n "$1" ]; then
    FLASH_IMAGE_FILE="$1"
else
    FLASH_IMAGE_FILE="/flash_image.bin"
fi

if [ -n "$2" ]; then
    EFUSE_FILE="$2"
else
    EFUSE_FILE="/qemu_efuse.bin"
fi

if [ -z "${IDF_PATH}" ]; then
    pushd /opt/esp/idf && . ./export.sh && popd
fi

if grep -q '^CONFIG_IDF_TARGET="esp32s3"' sdkconfig 2>/dev/null; then
    # Ruby: an esp32s3 emulator (switch_to.sh qemu_tdisplays3): the offsets of build/flash_args (bootloader at 0x0,
    # partitionss3.csv) in an 8 MB image, and the default esp32s3 eFuses of ESP-IDF's qemu support (chip rev 0.3)
    (cd build && esptool.py --chip esp32s3 merge_bin --fill-flash-size 8MB -o ${FLASH_IMAGE_FILE} @flash_args)
    python3 -c "
import sys
sys.path.insert(0, '${IDF_PATH}/tools')
from idf_py_actions.qemu_ext import QEMU_TARGETS
open('${EFUSE_FILE}', 'wb').write(QEMU_TARGETS['esp32s3'].default_efuse)
"
else
esptool.py --chip esp32 merge_bin --fill-flash-size 4MB -o ${FLASH_IMAGE_FILE} \
--flash_mode dio --flash_freq 40m --flash_size 4MB \
0x9000 build/partition_table/partition-table.bin \
0xe000 build/ota_data_initial.bin \
0x1000 build/bootloader/bootloader.bin \
0x10000 build/jade.bin

cp main/qemu/qemu_efuse.bin ${EFUSE_FILE}
fi
chmod 777 ${EFUSE_FILE} ${FLASH_IMAGE_FILE}
