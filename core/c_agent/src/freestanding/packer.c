#include "util/packer.h"
#include "util/strings.h"

void decode_config_string(char *dest, const unsigned char *encoded,
                          size_t max_len) {
  if (!dest || !encoded || max_len == 0)
    return;
  size_t i = 0;
  /* Stop at the encoded terminator or at the last writable byte, so a value
   * that was not terminated at build time still yields a valid C string. */
  while (i + 1 < max_len && encoded[i] != 0x00) {
    dest[i] = encoded[i] ^ CONFIG_XOR_KEY;
    i++;
  }
  dest[i] = '\0';
}

void derive_key_from_string(const char *str, uint8_t *key) {
  if (!str || !key)
    return;
  uint32_t temp_key[DERIVED_KEY_LEN / 4] = {0};
  size_t len = strlen(str);
  for (int i = 0; i < DERIVED_KEY_LEN / 4; i++) {
    for (size_t j = 0; j < len / 4; j++) {
      temp_key[i] ^= ((uint32_t)(unsigned char)str[i + j * 4]) << (j % 4 * 8);
    }
  }
  memcpy(key, temp_key, DERIVED_KEY_LEN);
}
