# BambuLabRFIDSaver

ESP32-Powered Bambulab RFID Tags decoder. This project uses both PN532 and RC522 to find the Keys-B via UID and HKDF-SHA256 to reset sector trailers to factory default.

## Hardware

- ESP32 development board.
- RC522 RFID module (SPI), and/or a PN532 RFID module (I2C).
- A Bambu Lab filament spool RFID tag.

## Wiring

RC522 (SPI):

| RC522 pin | ESP32 pin |
| --- | --- |
| SDA (SS) | 5 |
| RST | 27 |
| MOSI | 23 |
| MISO | 19 |
| SCK | 18 |

PN532 (I2C)

| PN532 pin | ESP32 pin |
| --- | --- |
| SDA | 4 |
| SCL | 15 |

You can choose to use either reader to decode them. Keep in mind that one uses SPI and the other uses I2C.

## How it works

BambuLab RFID tags are MIFARE Classic where each sector is encrypted with a Key A/Key B pair. And what this code does is use a backdoor of RFID systems that used HKDF-SHA256 to find the Key B with which we can use to write the default Mifare key (`FFFFFFFFFFFF`) to sector trailers to reset it to factory default.

This project can do two main things:

- **Dump** - Verifies all sectors (0-15) using the default Mifare key (`FFFFFFFFFFFF`) and dumps all the data of all blocks. This function is used after resetting the RFID tags to verify all sectors.
- **Reset** - Reads the tag's UID, finds the 16 sector keys, and for each sector: if the found key verifies the tag successfully, it rewrites that sector's trailer block to the default trailer block (default Key A/B, `FFFFFFFFFFFF`). Otherwise, it checks if the sector already has the default key or all zeros key (which is also possible) and prints the result. With this way, we have made the tags to be read/writeable.

## Requirements

- PlatformIO
- Libraries: `MFRC522`, `Adafruit_PN532`
- mbedtls (comes with ESP32 Arduino core) for HKDF/SHA-256

## Getting started

1. Connect all the parts togheter on a breadboard. Follow the wiring above.
2. Open this project in PlatformIO and let it configure itself.
3. Flash it then open serial monitor on 115200 baud. On boot, the firmware checks wether PN532 or RC522 are connected and prints out the list of commands.
5. Enter one of the commands below and place the tag on the reader when told.

## Commands

| Command | Reader | Description |
| --- | --- | --- |
| `rc522Dump` | RC522 | Dump all sectors using the default key |
| `rc522Reset` | RC522 | Find keys and reset the tag to default keys |
| `pn532Dump` | PN532 | Dump all sectors using the default key |
| `pn532Reset` | PN532 | Find keys and reset the tag to default keys |

## Warning

The reset command writes the trailer blocks, changing the keys and access bits of the tag. Only use the reset command on the tag you wish to change, as a failed write operation could leave the sector.
