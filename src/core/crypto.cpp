#include "crypto.h"

#include "error.h"

#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <openssl/sha.h>

#include <algorithm>
#include <climits>
#include <cstring>
#include <vector>

namespace keybox::crypto {
namespace {

std::string b64_encode_impl(const uint8_t* data, size_t len, bool pad) {
    if (len == 0) return {};
    std::string out(4 * ((len + 2) / 3) + 1, '\0');
    int n = EVP_EncodeBlock(reinterpret_cast<unsigned char*>(out.data()), data, static_cast<int>(len));
    if (n < 0) throw Error("internal", "base64 编码失败", 500);
    out.resize(static_cast<size_t>(n));
    if (!pad) {
        while (!out.empty() && out.back() == '=') out.pop_back();
    }
    return out;
}

} // namespace

std::string b64_encode(std::string_view raw) {
    return b64_encode_impl(reinterpret_cast<const uint8_t*>(raw.data()), raw.size(), true);
}

std::string b64_encode_nopad(std::string_view raw) {
    return b64_encode_impl(reinterpret_cast<const uint8_t*>(raw.data()), raw.size(), false);
}

std::string b64_decode(std::string_view b64) {
    std::string clean;
    clean.reserve(b64.size() + 4);
    for (char c : b64) {
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
        clean.push_back(c);
    }
    if (clean.empty()) return {};
    if (clean.size() % 4 == 1) throw Error("internal", "base64 数据无效", 500);
    while (clean.size() % 4 != 0) clean.push_back('=');
    size_t padding = 0;
    for (auto it = clean.rbegin(); it != clean.rend() && *it == '='; ++it) ++padding;
    std::vector<uint8_t> out(clean.size() / 4 * 3 + 1);
    int n = EVP_DecodeBlock(out.data(), reinterpret_cast<const unsigned char*>(clean.data()),
                            static_cast<int>(clean.size()));
    if (n < 0 || static_cast<size_t>(n) < padding) throw Error("internal", "base64 解码失败", 500);
    return std::string(reinterpret_cast<const char*>(out.data()), static_cast<size_t>(n) - padding);
}

std::string hex_encode(std::string_view raw) {
    static const char* digits = "0123456789abcdef";
    std::string out;
    out.reserve(raw.size() * 2);
    for (unsigned char c : raw) {
        out.push_back(digits[c >> 4]);
        out.push_back(digits[c & 0x0f]);
    }
    return out;
}

std::string hex_decode(std::string_view hex) {
    if (hex.size() % 2 != 0) throw Error("internal", "hex 数据无效", 500);
    auto nibble = [](char c) -> int {
        if (c >= '0' && c <= '9') return c - '0';
        if (c >= 'a' && c <= 'f') return c - 'a' + 10;
        if (c >= 'A' && c <= 'F') return c - 'A' + 10;
        return -1;
    };
    std::string out;
    out.reserve(hex.size() / 2);
    for (size_t i = 0; i < hex.size(); i += 2) {
        int hi = nibble(hex[i]);
        int lo = nibble(hex[i + 1]);
        if (hi < 0 || lo < 0) throw Error("internal", "hex 数据无效", 500);
        out.push_back(static_cast<char>((hi << 4) | lo));
    }
    return out;
}

std::string random_bytes(size_t n) {
    std::string out(n, '\0');
    if (n == 0) return out;
    if (RAND_bytes(reinterpret_cast<unsigned char*>(out.data()), static_cast<int>(n)) != 1) {
        throw Error("internal", "系统随机数生成失败", 500);
    }
    return out;
}

std::string random_hex(size_t nbytes) {
    return hex_encode(random_bytes(nbytes));
}

std::string sha256(std::string_view data) {
    uint8_t digest[SHA256_DIGEST_LENGTH];
    unsigned int len = 0;
    if (EVP_Digest(data.data(), data.size(), digest, &len, EVP_sha256(), nullptr) != 1 || len != 32) {
        throw Error("internal", "SHA-256 计算失败", 500);
    }
    return std::string(reinterpret_cast<const char*>(digest), sizeof(digest));
}

std::string fingerprint(std::string_view public_blob) {
    return "SHA256:" + b64_encode_nopad(sha256(public_blob));
}

void secure_zero(void* data, size_t size) {
    if (data != nullptr && size > 0) OPENSSL_cleanse(data, size);
}

void secure_zero(std::string& s) {
    if (!s.empty()) OPENSSL_cleanse(s.data(), s.size());
    s.clear();
}

bool constant_time_equal(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) return false;
    if (a.empty()) return true;
    return CRYPTO_memcmp(a.data(), b.data(), a.size()) == 0;
}

Key256 derive_key(const std::string& password, std::string_view salt, uint32_t iterations) {
    Key256 key{};
    if (iterations < 1) throw Error("internal", "KDF 迭代次数无效", 500);
    if (PKCS5_PBKDF2_HMAC(password.data(), static_cast<int>(password.size()),
                          reinterpret_cast<const unsigned char*>(salt.data()), static_cast<int>(salt.size()),
                          static_cast<int>(iterations), EVP_sha256(), static_cast<int>(key.size()),
                          key.data()) != 1) {
        throw Error("internal", "密钥派生失败", 500);
    }
    return key;
}

Key256 derive_key_scrypt(const std::string& password, std::string_view salt, uint64_t n, uint64_t r, uint64_t p) {
    Key256 key{};
    if (n < 2 || (n & (n - 1)) != 0 || n > (1ull << 20) || r < 1 || r > 32 || p < 1 || p > 16) {
        throw Error("internal", "scrypt 参数无效", 500);
    }
    const uint64_t memory = 128ull * n * r;
    if (memory > (512ull << 20)) throw Error("internal", "scrypt 内存参数过大", 500);
    const uint64_t maxmem = memory + (8ull << 20);
    if (EVP_PBE_scrypt(password.data(), password.size(), reinterpret_cast<const unsigned char*>(salt.data()),
                       salt.size(), n, r, p, maxmem, key.data(), key.size()) != 1) {
        throw Error("internal", "scrypt 密钥派生失败", 500);
    }
    return key;
}

std::string seal(std::string_view plaintext, const Key256& key) {
    std::string nonce = random_bytes(12);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw Error("internal", "无法创建加密上下文", 500);
    std::string ciphertext(plaintext.size() + 16, '\0');
    int len1 = 0;
    int len2 = 0;
    bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(),
                                 reinterpret_cast<const unsigned char*>(nonce.data())) == 1 &&
              EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char*>(ciphertext.data()), &len1,
                                reinterpret_cast<const unsigned char*>(plaintext.data()),
                                static_cast<int>(plaintext.size())) == 1 &&
              EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(ciphertext.data()) + len1, &len2) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16,
                                  reinterpret_cast<unsigned char*>(ciphertext.data()) + len1 + len2) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) throw Error("internal", "加密失败", 500);
    ciphertext.resize(static_cast<size_t>(len1 + len2) + 16);
    return "v1:" + b64_encode(nonce) + ":" + b64_encode(ciphertext);
}

namespace {

std::string unseal_prefixed(std::string_view sealed, const Key256& key, std::string_view prefix) {
    if (sealed.size() < prefix.size() + 1 || sealed.substr(0, prefix.size()) != prefix) {
        throw Error("vault_corrupt", "密文格式无效", 500);
    }
    size_t sep = sealed.find(':', prefix.size());
    if (sep == std::string_view::npos) throw Error("vault_corrupt", "密文格式无效", 500);
    std::string nonce;
    std::string blob;
    try {
        nonce = b64_decode(sealed.substr(prefix.size(), sep - prefix.size()));
        blob = b64_decode(sealed.substr(sep + 1));
    } catch (const Error&) {
        throw Error("vault_corrupt", "密文格式无效", 500);
    }
    if (nonce.size() != 12 || blob.size() < 16) throw Error("vault_corrupt", "密文格式无效", 500);
    size_t ct_len = blob.size() - 16;
    std::string plaintext(ct_len, '\0');
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw Error("internal", "无法创建解密上下文", 500);
    int len1 = 0;
    int len2 = 0;
    bool ok = EVP_DecryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_DecryptInit_ex(ctx, nullptr, nullptr, key.data(),
                                 reinterpret_cast<const unsigned char*>(nonce.data())) == 1 &&
              EVP_DecryptUpdate(ctx, reinterpret_cast<unsigned char*>(plaintext.data()), &len1,
                                reinterpret_cast<const unsigned char*>(blob.data()),
                                static_cast<int>(ct_len)) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, 16,
                                  reinterpret_cast<unsigned char*>(blob.data()) + ct_len) == 1;
    int final_rc = ok ? EVP_DecryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(plaintext.data()) + len1, &len2)
                      : 0;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok || final_rc != 1) throw Error("vault_corrupt", "密文校验失败", 500);
    plaintext.resize(static_cast<size_t>(len1 + len2));
    return plaintext;
}

} // namespace

std::string unseal(std::string_view sealed, const Key256& key) {
    return unseal_prefixed(sealed, key, "v1:");
}

std::string seal_deterministic(std::string_view plaintext, const Key256& key) {
    std::string material = "keybox-det-v1:";
    material.append(plaintext.data(), plaintext.size());
    std::string digest = sha256(material);
    crypto::secure_zero(material);
    std::string nonce = digest.substr(0, 12);
    crypto::secure_zero(digest);
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw Error("internal", "无法创建加密上下文", 500);
    std::string ciphertext(plaintext.size() + 16, '\0');
    int len1 = 0;
    int len2 = 0;
    bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_gcm(), nullptr, nullptr, nullptr) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_IVLEN, 12, nullptr) == 1 &&
              EVP_EncryptInit_ex(ctx, nullptr, nullptr, key.data(),
                                 reinterpret_cast<const unsigned char*>(nonce.data())) == 1 &&
              EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char*>(ciphertext.data()), &len1,
                                reinterpret_cast<const unsigned char*>(plaintext.data()),
                                static_cast<int>(plaintext.size())) == 1 &&
              EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(ciphertext.data()) + len1, &len2) == 1 &&
              EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, 16,
                                  reinterpret_cast<unsigned char*>(ciphertext.data()) + len1 + len2) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) throw Error("internal", "加密失败", 500);
    ciphertext.resize(static_cast<size_t>(len1 + len2) + 16);
    return "v1d:" + b64_encode(nonce) + ":" + b64_encode(ciphertext);
}

std::string unseal_deterministic(std::string_view sealed, const Key256& key) {
    return unseal_prefixed(sealed, key, "v1d:");
}

std::string aes256_ctr_crypt(std::string_view data, std::string_view key32, std::string_view iv16) {
    if (key32.size() != 32 || iv16.size() != 16) throw Error("internal", "AES 参数无效", 500);
    if (data.empty()) return {};
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw Error("internal", "无法创建加密上下文", 500);
    std::string out(data.size() + 16, '\0');
    int len1 = 0;
    int len2 = 0;
    bool ok = EVP_EncryptInit_ex(ctx, EVP_aes_256_ctr(), nullptr,
                                 reinterpret_cast<const unsigned char*>(key32.data()),
                                 reinterpret_cast<const unsigned char*>(iv16.data())) == 1 &&
              EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char*>(out.data()), &len1,
                                reinterpret_cast<const unsigned char*>(data.data()),
                                static_cast<int>(data.size())) == 1 &&
              EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(out.data()) + len1, &len2) == 1;
    EVP_CIPHER_CTX_free(ctx);
    if (!ok) throw Error("internal", "AES-CTR 运算失败", 500);
    out.resize(static_cast<size_t>(len1 + len2));
    return out;
}

std::string generate_passphrase(size_t length) {
    if (length < 8) length = 8;
    static constexpr char upper[] = "ABCDEFGHJKLMNPQRSTUVWXYZ";   // no I, O
    static constexpr char lower[] = "abcdefghijkmnopqrstuvwxyz"; // no l
    static constexpr char digits[] = "23456789";
    static constexpr char symbols[] = "!@#%^*-_=+";
    const std::string alphabet = std::string(upper) + lower + digits + symbols;
    const size_t base = alphabet.size();
    const unsigned int limit = 256u - (256u % static_cast<unsigned int>(base));

    auto pick_index = [&](size_t bound) {
        while (true) {
            std::string b = random_bytes(1);
            unsigned char v = static_cast<unsigned char>(b[0]);
            if (v < limit) return static_cast<size_t>(v) % bound;
        }
    };

    std::string chars;
    chars.reserve(length);
    // Guarantee all character classes are present.
    chars.push_back(upper[pick_index(sizeof(upper) - 1)]);
    chars.push_back(lower[pick_index(sizeof(lower) - 1)]);
    chars.push_back(digits[pick_index(sizeof(digits) - 1)]);
    chars.push_back(symbols[pick_index(sizeof(symbols) - 1)]);
    while (chars.size() < length) {
        unsigned char v = static_cast<unsigned char>(random_bytes(1)[0]);
        if (v < limit) chars.push_back(alphabet[v % base]);
    }
    // Fisher-Yates shuffle.
    for (size_t i = chars.size() - 1; i > 0; --i) {
        size_t j = pick_index(i + 1);
        std::swap(chars[i], chars[j]);
    }
    // Group into blocks of four for readability.
    std::string out;
    out.reserve(chars.size() + chars.size() / 4);
    for (size_t i = 0; i < chars.size(); ++i) {
        if (i > 0 && i % 4 == 0) out.push_back('-');
        out.push_back(chars[i]);
    }
    secure_zero(chars);
    return out;
}

} // namespace keybox::crypto
