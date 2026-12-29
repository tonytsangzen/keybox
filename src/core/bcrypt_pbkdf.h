#pragma once

#include <cstddef>
#include <cstdint>

namespace keybox::crypto {

// OpenSSH-compatible bcrypt_pbkdf. Returns 0 on success, -1 on invalid input.
int bcrypt_pbkdf(const char* pass, size_t passlen, const uint8_t* salt, size_t saltlen, uint8_t* key,
                 size_t keylen, unsigned int rounds);

} // namespace keybox::crypto
