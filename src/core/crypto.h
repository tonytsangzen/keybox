#pragma once

#include <array>
#include <cstddef>
#include <cstdint>
#include <string>
#include <string_view>

namespace keybox::crypto {

using Key256 = std::array<uint8_t, 32>;

std::string b64_encode(std::string_view raw);
std::string b64_encode_nopad(std::string_view raw);
std::string b64_decode(std::string_view b64);
std::string hex_encode(std::string_view raw);
std::string hex_decode(std::string_view hex);

std::string random_bytes(size_t n);
std::string random_hex(size_t nbytes);

std::string sha256(std::string_view data);
std::string fingerprint(std::string_view public_blob);

void secure_zero(void* data, size_t size);
void secure_zero(std::string& s);
bool constant_time_equal(std::string_view a, std::string_view b);

Key256 derive_key(const std::string& password, std::string_view salt, uint32_t iterations);
// Memory-hard scrypt KDF (OpenSSL EVP_PBE_scrypt) used for current vault master keys.
Key256 derive_key_scrypt(const std::string& password, std::string_view salt, uint64_t n, uint64_t r, uint64_t p);

// AES-256-GCM with a random 96-bit nonce. Format: "v1:" + b64(nonce) + ":" + b64(ciphertext || tag).
std::string seal(std::string_view plaintext, const Key256& key);
std::string unseal(std::string_view sealed, const Key256& key);
// Deterministic AES-256-GCM (nonce derived from key+plaintext) for equality-indexed DB fields.
// Format: "v1d:" + b64(nonce) + ":" + b64(ciphertext || tag).
std::string seal_deterministic(std::string_view plaintext, const Key256& key);
std::string unseal_deterministic(std::string_view sealed, const Key256& key);

// AES-256-CTR with explicit key/iv (used by the OpenSSH private key container).
std::string aes256_ctr_crypt(std::string_view data, std::string_view key32, std::string_view iv16);

std::string generate_passphrase(size_t length = 24);

} // namespace keybox::crypto
