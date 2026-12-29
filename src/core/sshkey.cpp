#include "sshkey.h"

#include "bcrypt_pbkdf.h"
#include "crypto.h"
#include "error.h"

#include <openssl/bio.h>
#include <openssl/bn.h>
#include <openssl/core_names.h>
#include <openssl/ec.h>
#include <openssl/ecdsa.h>
#include <openssl/evp.h>
#include <openssl/param_build.h>
#include <openssl/params.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>

#include <algorithm>
#include <cstdlib>
#include <cstring>
#include <memory>
#include <optional>
#include <string_view>
#include <utility>
#include <vector>

namespace keybox::sshkey {
namespace {

constexpr const char* kOpenSshBegin = "-----BEGIN OPENSSH PRIVATE KEY-----";
constexpr const char* kOpenSshEnd = "-----END OPENSSH PRIVATE KEY-----";
constexpr uint32_t kBcryptRounds = 16;

[[noreturn]] void bad_key(const std::string& message = "密钥格式无效") {
    throw Error("bad_key_format", message, 400);
}

class Writer {
public:
    std::string buf;

    void u32(uint32_t v) {
        buf.push_back(static_cast<char>((v >> 24) & 0xff));
        buf.push_back(static_cast<char>((v >> 16) & 0xff));
        buf.push_back(static_cast<char>((v >> 8) & 0xff));
        buf.push_back(static_cast<char>(v & 0xff));
    }

    void str(std::string_view s) {
        u32(static_cast<uint32_t>(s.size()));
        buf.append(s.data(), s.size());
    }
};

class Reader {
public:
    explicit Reader(std::string_view data) : data_(data) {}

    uint32_t u32() {
        need(4);
        uint32_t v = (static_cast<uint8_t>(data_[pos_]) << 24) |
                     (static_cast<uint8_t>(data_[pos_ + 1]) << 16) |
                     (static_cast<uint8_t>(data_[pos_ + 2]) << 8) |
                     static_cast<uint8_t>(data_[pos_ + 3]);
        pos_ += 4;
        return v;
    }

    std::string_view str() {
        uint32_t n = u32();
        need(n);
        auto out = data_.substr(pos_, n);
        pos_ += n;
        return out;
    }

    size_t pos() const { return pos_; }
    size_t remaining() const { return data_.size() - pos_; }

private:
    void need(size_t n) const {
        if (data_.size() - pos_ < n) bad_key("密钥数据不完整");
    }

    std::string_view data_;
    size_t pos_ = 0;
};

std::string extract_pem_body(const std::string& content, const std::string& label) {
    const std::string begin = "-----BEGIN " + label + "-----";
    const std::string end = "-----END " + label + "-----";
    size_t b = content.find(begin);
    if (b == std::string::npos) bad_key("未找到密钥起始标记");
    size_t body_start = b + begin.size();
    // Only accept whitespace until the newline that ends the BEGIN line.
    size_t e = content.find(end, body_start);
    if (e == std::string::npos) bad_key("未找到密钥结束标记");
    std::string b64;
    b64.reserve(e - body_start);
    for (size_t i = body_start; i < e; ++i) {
        char c = content[i];
        if (c == ' ' || c == '\n' || c == '\r' || c == '\t') continue;
        b64.push_back(c);
    }
    try {
        return crypto::b64_decode(b64);
    } catch (const Error&) {
        bad_key("密钥 base64 数据无效");
    }
}

std::string armor_openssh(const std::string& raw) {
    std::string b64 = crypto::b64_encode(raw);
    std::string out;
    out.reserve(std::strlen(kOpenSshBegin) + b64.size() + b64.size() / 70 + 64);
    out += kOpenSshBegin;
    out += "\n";
    for (size_t i = 0; i < b64.size(); i += 70) {
        out.append(b64, i, 70);
        out.push_back('\n');
    }
    out += kOpenSshEnd;
    out += "\n";
    return out;
}

struct Container {
    std::string cipher;
    std::string kdf;
    std::string kdfoptions;
    std::vector<std::string> pub_blobs;
    std::string priv;
};

Container parse_container(const std::string& raw) {
    if (raw.size() < 15 || raw.compare(0, 15, std::string_view("openssh-key-v1\0", 15)) != 0) {
        bad_key("不是有效的 OpenSSH 私钥");
    }
    Reader r(std::string_view(raw).substr(15));
    Container c;
    c.cipher = std::string(r.str());
    c.kdf = std::string(r.str());
    c.kdfoptions = std::string(r.str());
    uint32_t nkeys = r.u32();
    if (nkeys < 1 || nkeys > 64) bad_key("私钥包含的密钥数量无效");
    c.pub_blobs.reserve(nkeys);
    for (uint32_t i = 0; i < nkeys; ++i) c.pub_blobs.emplace_back(r.str());
    c.priv = std::string(r.str());
    if (r.remaining() != 0) bad_key("私钥包含多余数据");
    return c;
}

struct CipherSpec {
    const EVP_CIPHER* (*cipher)();
    size_t key_len;
    size_t iv_len;
    size_t block_size;
};

std::optional<CipherSpec> find_cipher(const std::string& name) {
    if (name == "aes128-ctr") return CipherSpec{EVP_aes_128_ctr, 16, 16, 16};
    if (name == "aes192-ctr") return CipherSpec{EVP_aes_192_ctr, 24, 16, 16};
    if (name == "aes256-ctr") return CipherSpec{EVP_aes_256_ctr, 32, 16, 16};
    if (name == "aes128-cbc") return CipherSpec{EVP_aes_128_cbc, 16, 16, 16};
    if (name == "aes192-cbc") return CipherSpec{EVP_aes_192_cbc, 24, 16, 16};
    if (name == "aes256-cbc") return CipherSpec{EVP_aes_256_cbc, 32, 16, 16};
    return std::nullopt;
}

std::string cipher_crypt(const CipherSpec& spec, bool encrypt, const uint8_t* key, const uint8_t* iv,
                         std::string_view input) {
    EVP_CIPHER_CTX* ctx = EVP_CIPHER_CTX_new();
    if (!ctx) throw Error("internal", "无法创建加密上下文", 500);
    std::string out(input.size() + spec.block_size, '\0');
    int len1 = 0;
    int len2 = 0;
    const EVP_CIPHER* cipher = spec.cipher();
    int ok = encrypt ? EVP_EncryptInit_ex(ctx, cipher, nullptr, key, iv)
                     : EVP_DecryptInit_ex(ctx, cipher, nullptr, key, iv);
    if (ok == 1) ok = EVP_CIPHER_CTX_set_padding(ctx, 0);
    if (ok == 1) {
        ok = encrypt ? EVP_EncryptUpdate(ctx, reinterpret_cast<unsigned char*>(out.data()), &len1,
                                         reinterpret_cast<const unsigned char*>(input.data()),
                                         static_cast<int>(input.size()))
                     : EVP_DecryptUpdate(ctx, reinterpret_cast<unsigned char*>(out.data()), &len1,
                                         reinterpret_cast<const unsigned char*>(input.data()),
                                         static_cast<int>(input.size()));
    }
    if (ok == 1) {
        ok = encrypt ? EVP_EncryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(out.data()) + len1, &len2)
                     : EVP_DecryptFinal_ex(ctx, reinterpret_cast<unsigned char*>(out.data()) + len1, &len2);
    }
    EVP_CIPHER_CTX_free(ctx);
    if (ok != 1) throw Error("bad_key_format", "密钥加解密失败", 400);
    out.resize(static_cast<size_t>(len1 + len2));
    return out;
}

struct DecryptedPrivate {
    std::string payload; // private key fields + comment string (without checkints/padding)
    std::string comment;
    std::string key_type;
};

DecryptedPrivate decrypt_payload(const Container& c, const std::string& passphrase, bool& needs_cipher_block) {
    const bool encrypted = c.cipher != "none";
    needs_cipher_block = false;
    size_t block_size = 8;
    std::string plain;

    if (!encrypted) {
        if (c.kdf != "none" || !c.kdfoptions.empty()) bad_key("未加密私钥的 KDF 字段无效");
        plain = c.priv;
    } else {
        if (passphrase.empty()) throw Error("passphrase_required", "该密钥已加密，请输入口令", 400);
        if (c.kdf != "bcrypt") throw Error("unsupported_key", "不支持的密钥派生算法: " + c.kdf, 400);
        auto spec = find_cipher(c.cipher);
        if (!spec) throw Error("unsupported_key", "不支持的密钥加密算法: " + c.cipher, 400);
        block_size = spec->block_size;
        if (c.priv.size() % block_size != 0) throw Error("bad_passphrase", "口令错误，无法解锁私钥", 400);

        Reader ko(c.kdfoptions);
        std::string_view salt = ko.str();
        uint32_t rounds = ko.u32();
        if (salt.empty() || salt.size() > (1u << 20) || rounds < 1 || rounds > 4096 || ko.remaining() != 0) {
            bad_key("密钥 KDF 参数无效");
        }
        std::vector<uint8_t> okm(spec->key_len + spec->iv_len, 0);
        if (crypto::bcrypt_pbkdf(passphrase.data(), passphrase.size(),
                                 reinterpret_cast<const uint8_t*>(salt.data()), salt.size(), okm.data(), okm.size(),
                                 rounds) != 0) {
            throw Error("internal", "bcrypt_pbkdf 失败", 500);
        }
        plain = cipher_crypt(*spec, false, okm.data(), okm.data() + spec->key_len, c.priv);
        crypto::secure_zero(okm.data(), okm.size());
    }

    Reader r(plain);
    uint32_t c1 = r.u32();
    uint32_t c2 = r.u32();
    if (c1 != c2) {
        if (encrypted) throw Error("bad_passphrase", "口令错误，无法解锁私钥", 400);
        bad_key("私钥校验失败");
    }
    std::string key_type(r.str());
    if (key_type == "ssh-ed25519") {
        r.str();
        r.str();
    } else if (key_type == "ssh-rsa") {
        for (int i = 0; i < 6; ++i) r.str();
    } else if (key_type.rfind("ecdsa-sha2-", 0) == 0) {
        r.str();
        r.str();
        r.str();
    } else {
        throw Error("unsupported_key", "不支持的密钥类型: " + key_type, 400);
    }
    std::string comment(r.str());
    const size_t pad = plain.size() - r.pos();
    if (pad >= block_size) {
        if (encrypted) throw Error("bad_passphrase", "口令错误，无法解锁私钥", 400);
        bad_key("私钥填充无效");
    }
    for (size_t i = 0; i < pad; ++i) {
        if (static_cast<uint8_t>(plain[r.pos() + i]) != static_cast<uint8_t>(i + 1)) {
            if (encrypted) throw Error("bad_passphrase", "口令错误，无法解锁私钥", 400);
            bad_key("私钥填充无效");
        }
    }
    DecryptedPrivate out;
    out.comment = comment;
    out.key_type = key_type;
    out.payload = plain.substr(8, r.pos() - 8);
    crypto::secure_zero(plain);
    return out;
}

std::string build_pem(const std::string& public_blob, const std::string& payload, const std::string& passphrase) {
    std::string check = crypto::random_bytes(4);
    std::string inner = check + check + payload;
    std::string header_cipher = "none";
    std::string header_kdf = "none";
    std::string kdfoptions;
    std::string body;

    if (passphrase.empty()) {
        size_t pad = (8 - inner.size() % 8) % 8;
        for (size_t i = 0; i < pad; ++i) inner.push_back(static_cast<char>(i + 1));
        body = std::move(inner);
    } else {
        header_cipher = "aes256-ctr";
        header_kdf = "bcrypt";
        std::string salt = crypto::random_bytes(16);
        Writer ko;
        ko.str(salt);
        ko.u32(kBcryptRounds);
        kdfoptions = ko.buf;

        size_t pad = (16 - inner.size() % 16) % 16;
        for (size_t i = 0; i < pad; ++i) inner.push_back(static_cast<char>(i + 1));

        uint8_t okm[48];
        if (crypto::bcrypt_pbkdf(passphrase.data(), passphrase.size(),
                                 reinterpret_cast<const uint8_t*>(salt.data()), salt.size(), okm, sizeof(okm),
                                 kBcryptRounds) != 0) {
            throw Error("internal", "bcrypt_pbkdf 失败", 500);
        }
        body = crypto::aes256_ctr_crypt(inner, std::string_view(reinterpret_cast<const char*>(okm), 32),
                                        std::string_view(reinterpret_cast<const char*>(okm + 32), 16));
        crypto::secure_zero(okm, sizeof(okm));
        crypto::secure_zero(inner);
        crypto::secure_zero(salt);
    }

    Writer w;
    w.buf.append("openssh-key-v1\0", 15);
    w.str(header_cipher);
    w.str(header_kdf);
    w.str(kdfoptions);
    w.u32(1);
    w.str(public_blob);
    w.str(body);
    return armor_openssh(w.buf);
}

struct BnDeleter {
    void operator()(BIGNUM* b) const { BN_clear_free(b); }
};
using BnPtr = std::unique_ptr<BIGNUM, BnDeleter>;

BnPtr get_bn(EVP_PKEY* pkey, const char* name) {
    BIGNUM* raw = nullptr;
    if (EVP_PKEY_get_bn_param(pkey, name, &raw) != 1 || raw == nullptr) {
        throw Error("internal", "无法读取密钥参数", 500);
    }
    return BnPtr(raw);
}

std::string bn_mpint(const BIGNUM* bn) {
    int n = BN_num_bytes(bn);
    if (n <= 0) return {};
    std::string raw(static_cast<size_t>(n), '\0');
    BN_bn2bin(bn, reinterpret_cast<unsigned char*>(raw.data()));
    std::string out;
    if (static_cast<uint8_t>(raw[0]) & 0x80) out.push_back('\0');
    out += raw;
    return out;
}

void write_mpint(Writer& w, const BIGNUM* bn) {
    w.str(bn_mpint(bn));
}

size_t mpint_bits(std::string_view raw) {
    size_t i = 0;
    while (i < raw.size() && raw[i] == '\0') ++i;
    if (i == raw.size()) return 0;
    uint8_t first = static_cast<uint8_t>(raw[i]);
    size_t top = 0;
    while (first) {
        ++top;
        first >>= 1;
    }
    return (raw.size() - i - 1) * 8 + top;
}

struct CurveInfo {
    int nid;
    const char* curl_name;
    const char* ssh_type;
    const char* type_id;
    int bits;
};

constexpr CurveInfo kP256{NID_X9_62_prime256v1, "nistp256", "ecdsa-sha2-nistp256", "ecdsa-p256", 256};
constexpr CurveInfo kP384{NID_secp384r1, "nistp384", "ecdsa-sha2-nistp384", "ecdsa-p384", 384};
constexpr CurveInfo kP521{NID_secp521r1, "nistp521", "ecdsa-sha2-nistp521", "ecdsa-p521", 521};

const CurveInfo* curve_for_type(KeyType type) {
    switch (type) {
        case KeyType::EcdsaP256: return &kP256;
        case KeyType::EcdsaP384: return &kP384;
        case KeyType::EcdsaP521: return &kP521;
        default: return nullptr;
    }
}

const CurveInfo* curve_from_pkey(EVP_PKEY* pkey) {
    char group[80] = {0};
    size_t len = 0;
    if (EVP_PKEY_get_utf8_string_param(pkey, OSSL_PKEY_PARAM_GROUP_NAME, group, sizeof(group), &len) != 1) {
        throw Error("unsupported_key", "不支持的椭圆曲线密钥", 400);
    }
    std::string name(group, len);
    if (name == "prime256v1" || name == "secp256r1" || name == "P-256") return &kP256;
    if (name == "secp384r1" || name == "P-384") return &kP384;
    if (name == "secp521r1" || name == "P-521") return &kP521;
    throw Error("unsupported_key", "不支持的椭圆曲线: " + name, 400);
}

struct Parts {
    std::string ssh_type;
    std::string type_id;
    int bits = 0;
    std::string pub_blob;
    std::string fields; // private key fields (without comment)
};

Parts parts_ed25519(EVP_PKEY* pkey) {
    std::string seed(32, '\0');
    std::string pub(32, '\0');
    size_t seed_len = seed.size();
    size_t pub_len = pub.size();
    if (EVP_PKEY_get_raw_private_key(pkey, reinterpret_cast<unsigned char*>(seed.data()), &seed_len) != 1 ||
        seed_len != 32 || EVP_PKEY_get_raw_public_key(pkey, reinterpret_cast<unsigned char*>(pub.data()), &pub_len) != 1 ||
        pub_len != 32) {
        throw Error("internal", "无法读取 Ed25519 密钥材料", 500);
    }
    Parts p;
    p.ssh_type = "ssh-ed25519";
    p.type_id = "ed25519";
    p.bits = 256;
    Writer pubw;
    pubw.str("ssh-ed25519");
    pubw.str(pub);
    p.pub_blob = pubw.buf;

    Writer w;
    w.str("ssh-ed25519");
    w.str(pub);
    std::string sk = seed + pub;
    w.str(sk);
    p.fields = w.buf;
    crypto::secure_zero(seed);
    crypto::secure_zero(sk);
    return p;
}

Parts parts_rsa(EVP_PKEY* pkey) {
    BnPtr n = get_bn(pkey, OSSL_PKEY_PARAM_RSA_N);
    BnPtr e = get_bn(pkey, OSSL_PKEY_PARAM_RSA_E);
    BnPtr d = get_bn(pkey, OSSL_PKEY_PARAM_RSA_D);
    BnPtr p = get_bn(pkey, OSSL_PKEY_PARAM_RSA_FACTOR1);
    BnPtr q = get_bn(pkey, OSSL_PKEY_PARAM_RSA_FACTOR2);
    BN_CTX* bn_ctx = BN_CTX_new();
    if (!bn_ctx) throw Error("internal", "无法创建大数上下文", 500);
    BIGNUM* iqmp_raw = BN_mod_inverse(nullptr, q.get(), p.get(), bn_ctx);
    BN_CTX_free(bn_ctx);
    if (!iqmp_raw) throw Error("internal", "无法计算 RSA 系数", 500);
    BnPtr iqmp(iqmp_raw);

    Parts parts;
    parts.ssh_type = "ssh-rsa";
    parts.bits = static_cast<int>(BN_num_bits(n.get()));
    parts.type_id = "rsa-" + std::to_string(parts.bits);

    Writer pubw;
    pubw.str("ssh-rsa");
    write_mpint(pubw, e.get());
    write_mpint(pubw, n.get());
    parts.pub_blob = pubw.buf;

    Writer w;
    w.str("ssh-rsa");
    write_mpint(w, n.get());
    write_mpint(w, e.get());
    write_mpint(w, d.get());
    write_mpint(w, iqmp.get());
    write_mpint(w, p.get());
    write_mpint(w, q.get());
    parts.fields = std::move(w.buf);
    return parts;
}

Parts parts_ecdsa(EVP_PKEY* pkey, const CurveInfo& curve) {
    size_t point_len = 0;
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, nullptr, 0, &point_len) != 1 ||
        point_len == 0) {
        throw Error("internal", "无法读取椭圆曲线公钥", 500);
    }
    std::string point(point_len, '\0');
    if (EVP_PKEY_get_octet_string_param(pkey, OSSL_PKEY_PARAM_PUB_KEY, reinterpret_cast<unsigned char*>(point.data()),
                                        point.size(), &point_len) != 1) {
        throw Error("internal", "无法读取椭圆曲线公钥", 500);
    }
    point.resize(point_len);
    if (static_cast<uint8_t>(point[0]) != 0x04) {
        throw Error("unsupported_key", "仅支持未压缩椭圆曲线公钥点", 400);
    }
    BnPtr d = get_bn(pkey, OSSL_PKEY_PARAM_PRIV_KEY);

    Parts parts;
    parts.ssh_type = curve.ssh_type;
    parts.type_id = curve.type_id;
    parts.bits = curve.bits;

    Writer pubw;
    pubw.str(curve.ssh_type);
    pubw.str(curve.curl_name);
    pubw.str(point);
    parts.pub_blob = pubw.buf;

    Writer w;
    w.str(curve.ssh_type);
    w.str(curve.curl_name);
    w.str(point);
    write_mpint(w, d.get());
    parts.fields = std::move(w.buf);
    return parts;
}

Parts parts_from_pkey(EVP_PKEY* pkey, const CurveInfo* curve_hint) {
    int base = EVP_PKEY_get_base_id(pkey);
    if (base == EVP_PKEY_ED25519) return parts_ed25519(pkey);
    if (base == EVP_PKEY_RSA) return parts_rsa(pkey);
    if (base == EVP_PKEY_EC) return parts_ecdsa(pkey, curve_hint ? *curve_hint : *curve_from_pkey(pkey));
    throw Error("unsupported_key", "不支持的密钥算法", 400);
}

std::string normalize_to_openssh(const std::string& content, bool& was_legacy) {
    was_legacy = false;
    if (content.find(kOpenSshBegin) != std::string::npos) {
        std::string raw = extract_pem_body(content, "OPENSSH PRIVATE KEY");
        parse_container(raw); // structural validation
        return armor_openssh(raw);
    }
    was_legacy = true;
    if (content.find("-----BEGIN ") == std::string::npos) bad_key("不是受支持的私钥格式");
    BIO* bio = BIO_new_mem_buf(content.data(), static_cast<int>(content.size()));
    if (!bio) throw Error("internal", "无法创建 BIO", 500);
    auto no_password = [](char*, int, int, void*) -> int { return 0; };
    EVP_PKEY* pkey = PEM_read_bio_PrivateKey(bio, nullptr, no_password, nullptr);
    BIO_free(bio);
    if (!pkey) {
        throw Error("unsupported_key", "无法解析 PEM 私钥（可能已加密或格式不受支持）", 400);
    }
    Parts parts;
    try {
        parts = parts_from_pkey(pkey, nullptr);
    } catch (...) {
        EVP_PKEY_free(pkey);
        throw;
    }
    EVP_PKEY_free(pkey);
    Writer payload_writer;
    payload_writer.buf = parts.fields;
    payload_writer.str(""); // empty comment
    return build_pem(parts.pub_blob, payload_writer.buf, "");
}

struct PubInfo {
    std::string ssh_type;
    std::string type_id;
    int bits = 0;
};

PubInfo analyze_public_blob(std::string_view blob) {
    Reader r(blob);
    std::string type(r.str());
    PubInfo info;
    info.ssh_type = type;
    if (type == "ssh-ed25519") {
        if (r.str().size() != 32 || r.remaining() != 0) bad_key("Ed25519 公钥数据无效");
        info.type_id = "ed25519";
        info.bits = 256;
    } else if (type == "ssh-rsa") {
        std::string_view e = r.str();
        std::string_view n = r.str();
        if (r.remaining() != 0 || e.empty() || n.empty()) bad_key("RSA 公钥数据无效");
        info.bits = static_cast<int>(mpint_bits(n));
        if (info.bits <= 0) bad_key("RSA 公钥数据无效");
        info.type_id = "rsa-" + std::to_string(info.bits);
    } else if (type.rfind("ecdsa-sha2-nistp", 0) == 0) {
        std::string curve(r.str());
        std::string_view point = r.str();
        if (r.remaining() != 0 || point.empty()) bad_key("ECDSA 公钥数据无效");
        const CurveInfo* ci = nullptr;
        if (curve == "nistp256") ci = &kP256;
        else if (curve == "nistp384") ci = &kP384;
        else if (curve == "nistp521") ci = &kP521;
        if (!ci || type != ci->ssh_type) throw Error("unsupported_key", "不支持的椭圆曲线: " + curve, 400);
        info.type_id = ci->type_id;
        info.bits = ci->bits;
    } else {
        throw Error("unsupported_key", "不支持的密钥类型: " + type, 400);
    }
    return info;
}

std::string current_username_host() {
    const char* user = std::getenv("USER");
    if (!user) user = std::getenv("USERNAME");
    std::string u = user ? user : "keybox";
    return u + "@keybox";
}

} // namespace

const std::vector<KeyType>& all_types() {
    static const std::vector<KeyType> types = {
        KeyType::Ed25519,     KeyType::Rsa3072,  KeyType::Rsa4096,
        KeyType::EcdsaP256,   KeyType::EcdsaP384, KeyType::EcdsaP521,
    };
    return types;
}

std::string key_type_id(KeyType type) {
    switch (type) {
        case KeyType::Ed25519: return "ed25519";
        case KeyType::Rsa3072: return "rsa-3072";
        case KeyType::Rsa4096: return "rsa-4096";
        case KeyType::EcdsaP256: return "ecdsa-p256";
        case KeyType::EcdsaP384: return "ecdsa-p384";
        case KeyType::EcdsaP521: return "ecdsa-p521";
    }
    return "ed25519";
}

std::optional<KeyType> key_type_from_id(const std::string& id) {
    if (id == "ed25519") return KeyType::Ed25519;
    if (id == "rsa-3072") return KeyType::Rsa3072;
    if (id == "rsa-4096") return KeyType::Rsa4096;
    if (id == "ecdsa-p256") return KeyType::EcdsaP256;
    if (id == "ecdsa-p384") return KeyType::EcdsaP384;
    if (id == "ecdsa-p521") return KeyType::EcdsaP521;
    return std::nullopt;
}

int key_bits(KeyType type) {
    switch (type) {
        case KeyType::Ed25519: return 256;
        case KeyType::Rsa3072: return 3072;
        case KeyType::Rsa4096: return 4096;
        case KeyType::EcdsaP256: return 256;
        case KeyType::EcdsaP384: return 384;
        case KeyType::EcdsaP521: return 521;
    }
    return 0;
}

std::string ssh_type_of(KeyType type) {
    switch (type) {
        case KeyType::Ed25519: return "ssh-ed25519";
        case KeyType::Rsa3072:
        case KeyType::Rsa4096: return "ssh-rsa";
        case KeyType::EcdsaP256: return "ecdsa-sha2-nistp256";
        case KeyType::EcdsaP384: return "ecdsa-sha2-nistp384";
        case KeyType::EcdsaP521: return "ecdsa-sha2-nistp521";
    }
    return "ssh-ed25519";
}

std::string key_type_label(const std::string& id) {
    if (id == "ed25519") return "Ed25519";
    if (id == "rsa-3072") return "RSA 3072";
    if (id == "rsa-4096") return "RSA 4096";
    if (id == "ecdsa-p256") return "ECDSA P-256";
    if (id == "ecdsa-p384") return "ECDSA P-384";
    if (id == "ecdsa-p521") return "ECDSA P-521";
    if (id.rfind("rsa-", 0) == 0) return "RSA " + id.substr(4);
    return id;
}

KeyMaterial generate(const GenerateOptions& opts) {
    if (opts.passphrase.size() > 1024) throw Error("invalid_input", "口令过长（最多 1024 个字符）", 400);
    EVP_PKEY_CTX* raw_ctx = nullptr;
    EVP_PKEY* pkey = nullptr;
    int rc = 0;

    if (opts.type == KeyType::Ed25519) {
        raw_ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_ED25519, nullptr);
        if (raw_ctx) rc = EVP_PKEY_keygen_init(raw_ctx) == 1 && EVP_PKEY_keygen(raw_ctx, &pkey) == 1 ? 1 : 0;
    } else if (opts.type == KeyType::Rsa3072 || opts.type == KeyType::Rsa4096) {
        raw_ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, nullptr);
        if (raw_ctx && EVP_PKEY_keygen_init(raw_ctx) == 1 &&
            EVP_PKEY_CTX_set_rsa_keygen_bits(raw_ctx, key_bits(opts.type)) == 1 &&
            EVP_PKEY_keygen(raw_ctx, &pkey) == 1) {
            rc = 1;
        }
    } else {
        const CurveInfo* curve = curve_for_type(opts.type);
        if (!curve) throw Error("invalid_input", "不支持的密钥类型", 400);
        raw_ctx = EVP_PKEY_CTX_new_from_name(nullptr, "EC", nullptr);
        if (raw_ctx && EVP_PKEY_keygen_init(raw_ctx) == 1 &&
            EVP_PKEY_CTX_set_ec_paramgen_curve_nid(raw_ctx, curve->nid) == 1 &&
            EVP_PKEY_CTX_set_ec_param_enc(raw_ctx, OPENSSL_EC_NAMED_CURVE) == 1 &&
            EVP_PKEY_keygen(raw_ctx, &pkey) == 1) {
            rc = 1;
        }
    }
    if (raw_ctx) EVP_PKEY_CTX_free(raw_ctx);
    if (rc != 1 || !pkey) {
        if (pkey) EVP_PKEY_free(pkey);
        throw Error("internal", "密钥生成失败", 500);
    }

    Parts parts;
    try {
        parts = parts_from_pkey(pkey, curve_for_type(opts.type));
    } catch (...) {
        EVP_PKEY_free(pkey);
        throw;
    }
    EVP_PKEY_free(pkey);

    std::string comment = opts.comment;
    if (comment.empty()) comment = current_username_host();
    if (comment.size() > 256) throw Error("invalid_input", "注释过长（最多 256 个字符）", 400);

    Writer payload_writer;
    payload_writer.buf = parts.fields;
    payload_writer.str(comment);

    KeyMaterial m;
    m.type_id = parts.type_id;
    m.ssh_type = parts.ssh_type;
    m.bits = parts.bits;
    m.public_blob = parts.pub_blob;
    m.public_line = make_public_line(parts.ssh_type, parts.pub_blob);
    m.fingerprint = crypto::fingerprint(parts.pub_blob);
    m.comment = comment;
    m.pem = build_pem(parts.pub_blob, payload_writer.buf, opts.passphrase);
    return m;
}

bool is_private_key_text(const std::string& content) {
    if (content.find("-----BEGIN ") == std::string::npos) return false;
    return content.find("PRIVATE KEY-----") != std::string::npos;
}

bool is_encrypted(const std::string& pem) {
    if (pem.find(kOpenSshBegin) != std::string::npos) {
        try {
            std::string raw = extract_pem_body(pem, "OPENSSH PRIVATE KEY");
            Container c = parse_container(raw);
            return c.cipher != "none";
        } catch (const Error&) {
            return false;
        }
    }
    return pem.find("ENCRYPTED") != std::string::npos || pem.find("Proc-Type: 4,ENCRYPTED") != std::string::npos;
}

ParseResult inspect(const std::string& pem) {
    bool legacy = false;
    std::string normalized = normalize_to_openssh(pem, legacy);
    std::string raw = extract_pem_body(normalized, "OPENSSH PRIVATE KEY");
    Container c = parse_container(raw);
    PubInfo info = analyze_public_blob(c.pub_blobs[0]);

    ParseResult out;
    out.type_id = info.type_id;
    out.ssh_type = info.ssh_type;
    out.bits = info.bits;
    out.public_blob = c.pub_blobs[0];
    out.public_line = make_public_line(info.ssh_type, c.pub_blobs[0]);
    out.fingerprint = crypto::fingerprint(c.pub_blobs[0]);
    out.encrypted = c.cipher != "none";
    out.cipher = c.cipher;
    out.pem = normalized;
    if (!out.encrypted) {
        bool unused = false;
        DecryptedPrivate d = decrypt_payload(c, "", unused);
        out.comment = d.comment;
    }
    return out;
}

ParseResult unlock_and_inspect(const std::string& pem, const std::string& passphrase) {
    ParseResult out = inspect(pem);
    std::string raw = extract_pem_body(out.pem, "OPENSSH PRIVATE KEY");
    Container c = parse_container(raw);
    bool needs_block = false;
    DecryptedPrivate d = decrypt_payload(c, out.encrypted ? passphrase : "", needs_block);
    if (d.key_type != out.ssh_type) bad_key("私钥与公钥不匹配");
    out.comment = d.comment;
    return out;
}

std::string change_passphrase(const std::string& pem, const std::string& old_passphrase,
                              const std::string& new_passphrase) {
    if (new_passphrase.size() > 1024) throw Error("invalid_input", "口令过长（最多 1024 个字符）", 400);
    bool legacy = false;
    std::string normalized = normalize_to_openssh(pem, legacy);
    std::string raw = extract_pem_body(normalized, "OPENSSH PRIVATE KEY");
    Container c = parse_container(raw);
    bool encrypted = c.cipher != "none";
    if (encrypted && old_passphrase.empty()) throw Error("passphrase_required", "该密钥已加密，请输入当前口令", 400);
    bool unused = false;
    DecryptedPrivate d = decrypt_payload(c, encrypted ? old_passphrase : "", unused);
    return build_pem(c.pub_blobs[0], d.payload, new_passphrase);
}

namespace {

struct PkeyDeleter {
    void operator()(EVP_PKEY* p) const { EVP_PKEY_free(p); }
};
using PkeyPtr = std::unique_ptr<EVP_PKEY, PkeyDeleter>;

BnPtr bn_from_mpint(std::string_view raw) {
    size_t off = 0;
    while (off + 1 < raw.size() && raw[off] == '\0') ++off;
    BIGNUM* bn = BN_bin2bn(reinterpret_cast<const unsigned char*>(raw.data() + off),
                           static_cast<int>(raw.size() - off), nullptr);
    if (!bn) throw Error("internal", "无法读取密钥大整数", 500);
    return BnPtr(bn);
}

PkeyPtr evp_from_data(const char* name, OSSL_PARAM_BLD* bld, int selection) {
    OSSL_PARAM* params = OSSL_PARAM_BLD_to_param(bld);
    if (!params) {
        OSSL_PARAM_BLD_free(bld);
        throw Error("internal", "无法构造密钥参数", 500);
    }
    EVP_PKEY_CTX* ctx = EVP_PKEY_CTX_new_from_name(nullptr, name, nullptr);
    EVP_PKEY* raw = nullptr;
    bool ok = ctx && EVP_PKEY_fromdata_init(ctx) == 1 &&
              EVP_PKEY_fromdata(ctx, &raw, selection, params) == 1 && raw != nullptr;
    EVP_PKEY_CTX_free(ctx);
    OSSL_PARAM_free(params);
    OSSL_PARAM_BLD_free(bld);
    if (!ok) {
        if (raw) EVP_PKEY_free(raw);
        throw Error("unsupported_key", "无法从 OpenSSH 私钥构建签名密钥", 400);
    }
    return PkeyPtr(raw);
}

PkeyPtr pkey_from_payload(const DecryptedPrivate& d, const std::string& expected_ssh_type) {
    Reader r(d.payload);
    std::string key_type(r.str());
    if (key_type != expected_ssh_type) bad_key("私钥类型与公钥不一致");
    if (key_type == "ssh-ed25519") {
        r.str(); // public key
        std::string sk(r.str());
        if (sk.size() != 64) {
            crypto::secure_zero(sk);
            bad_key("Ed25519 私钥数据无效");
        }
        EVP_PKEY* raw = EVP_PKEY_new_raw_private_key(EVP_PKEY_ED25519, nullptr,
                                                     reinterpret_cast<const unsigned char*>(sk.data()), 32);
        crypto::secure_zero(sk);
        if (!raw) throw Error("internal", "无法加载 Ed25519 私钥", 500);
        return PkeyPtr(raw);
    }
    if (key_type == "ssh-rsa") {
        BnPtr n = bn_from_mpint(r.str());
        BnPtr e = bn_from_mpint(r.str());
        BnPtr dd = bn_from_mpint(r.str());
        bn_from_mpint(r.str()); // iqmp, recomputed by OpenSSL
        BnPtr p = bn_from_mpint(r.str());
        BnPtr q = bn_from_mpint(r.str());
        OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
        if (!bld) throw Error("internal", "无法创建密钥参数", 500);
        bool ok = OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_N, n.get()) == 1 &&
                  OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_E, e.get()) == 1 &&
                  OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_D, dd.get()) == 1 &&
                  OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR1, p.get()) == 1 &&
                  OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_RSA_FACTOR2, q.get()) == 1;
        if (!ok) {
            OSSL_PARAM_BLD_free(bld);
            throw Error("internal", "无法设置 RSA 密钥参数", 500);
        }
        return evp_from_data("RSA", bld, EVP_PKEY_KEYPAIR);
    }
    if (key_type.rfind("ecdsa-sha2-", 0) == 0) {
        std::string curve(r.str());
        std::string point(r.str());
        BnPtr priv = bn_from_mpint(r.str());
        std::string group;
        if (curve == "nistp256") group = "prime256v1";
        else if (curve == "nistp384") group = "secp384r1";
        else if (curve == "nistp521") group = "secp521r1";
        else throw Error("unsupported_key", "不支持的椭圆曲线: " + curve, 400);
        OSSL_PARAM_BLD* bld = OSSL_PARAM_BLD_new();
        if (!bld) throw Error("internal", "无法创建密钥参数", 500);
        bool ok = OSSL_PARAM_BLD_push_utf8_string(bld, OSSL_PKEY_PARAM_GROUP_NAME, group.c_str(), 0) == 1 &&
                  OSSL_PARAM_BLD_push_octet_string(bld, OSSL_PKEY_PARAM_PUB_KEY, point.data(), point.size()) == 1 &&
                  OSSL_PARAM_BLD_push_BN(bld, OSSL_PKEY_PARAM_PRIV_KEY, priv.get()) == 1;
        if (!ok) {
            OSSL_PARAM_BLD_free(bld);
            throw Error("internal", "无法设置椭圆曲线密钥参数", 500);
        }
        return evp_from_data("EC", bld, EVP_PKEY_KEYPAIR);
    }
    throw Error("unsupported_key", "不支持的密钥类型: " + key_type, 400);
}

std::string evp_sign_der(EVP_PKEY* pkey, const EVP_MD* md, std::string_view data) {
    EVP_MD_CTX* ctx = EVP_MD_CTX_new();
    if (!ctx) throw Error("internal", "无法创建签名上下文", 500);
    EVP_PKEY_CTX* pctx = nullptr;
    bool ok = EVP_DigestSignInit(ctx, &pctx, md, nullptr, pkey) == 1;
    if (ok && md && EVP_PKEY_get_base_id(pkey) == EVP_PKEY_RSA) {
        ok = EVP_PKEY_CTX_set_rsa_padding(pctx, RSA_PKCS1_PADDING) == 1;
    }
    if (ok) ok = EVP_DigestSignUpdate(ctx, data.data(), data.size()) == 1;
    size_t len = 0;
    if (ok) ok = EVP_DigestSignFinal(ctx, nullptr, &len) == 1;
    std::string sig;
    if (ok) {
        sig.resize(len);
        ok = EVP_DigestSignFinal(ctx, reinterpret_cast<unsigned char*>(sig.data()), &len) == 1;
        sig.resize(len);
    }
    EVP_MD_CTX_free(ctx);
    if (!ok) throw Error("internal", "SSH 签名失败", 500);
    return sig;
}

} // namespace

std::string sign_ssh(const std::string& pem, const std::string& passphrase, std::string_view data, uint32_t flags) {
    bool legacy = false;
    std::string normalized = normalize_to_openssh(pem, legacy);
    std::string raw = extract_pem_body(normalized, "OPENSSH PRIVATE KEY");
    Container c = parse_container(raw);
    const bool encrypted = c.cipher != "none";
    if (encrypted && passphrase.empty()) throw Error("passphrase_required", "该密钥已加密，请输入口令", 400);
    bool unused = false;
    DecryptedPrivate d = decrypt_payload(c, encrypted ? passphrase : "", unused);
    PkeyPtr pkey;
    try {
        pkey = pkey_from_payload(d, d.key_type);
    } catch (...) {
        crypto::secure_zero(d.payload);
        throw;
    }
    crypto::secure_zero(d.payload);

    std::string alg;
    std::string sig_blob_body;
    if (d.key_type == "ssh-ed25519") {
        alg = "ssh-ed25519";
        EVP_MD_CTX* ctx = EVP_MD_CTX_new();
        if (!ctx) throw Error("internal", "无法创建签名上下文", 500);
        std::string sig(64, '\0');
        size_t len = sig.size();
        bool ok = EVP_DigestSignInit(ctx, nullptr, nullptr, nullptr, pkey.get()) == 1 &&
                  EVP_DigestSign(ctx, reinterpret_cast<unsigned char*>(sig.data()), &len,
                                 reinterpret_cast<const unsigned char*>(data.data()), data.size()) == 1;
        EVP_MD_CTX_free(ctx);
        if (!ok || len != 64) throw Error("internal", "Ed25519 签名失败", 500);
        sig_blob_body = std::move(sig);
    } else if (d.key_type == "ssh-rsa") {
        const EVP_MD* md = EVP_sha1();
        alg = "ssh-rsa";
        if (flags & 4) {
            md = EVP_sha512();
            alg = "rsa-sha2-512";
        } else if (flags & 2) {
            md = EVP_sha256();
            alg = "rsa-sha2-256";
        }
        sig_blob_body = evp_sign_der(pkey.get(), md, data);
    } else if (d.key_type.rfind("ecdsa-sha2-", 0) == 0) {
        alg = d.key_type;
        const EVP_MD* md = EVP_sha256();
        if (d.key_type == "ecdsa-sha2-nistp384") md = EVP_sha384();
        else if (d.key_type == "ecdsa-sha2-nistp521") md = EVP_sha512();
        std::string der = evp_sign_der(pkey.get(), md, data);
        const unsigned char* p = reinterpret_cast<const unsigned char*>(der.data());
        ECDSA_SIG* esig = d2i_ECDSA_SIG(nullptr, &p, static_cast<long>(der.size()));
        if (!esig) throw Error("internal", "ECDSA 签名编码失败", 500);
        const BIGNUM* r_bn = nullptr;
        const BIGNUM* s_bn = nullptr;
        ECDSA_SIG_get0(esig, &r_bn, &s_bn);
        Writer sigw;
        write_mpint(sigw, r_bn);
        write_mpint(sigw, s_bn);
        ECDSA_SIG_free(esig);
        sig_blob_body = std::move(sigw.buf);
    } else {
        throw Error("unsupported_key", "不支持的密钥类型: " + d.key_type, 400);
    }

    Writer out;
    out.str(alg);
    out.str(sig_blob_body);
    return out.buf;
}

std::string make_public_line(const std::string& ssh_type, const std::string& public_blob) {
    return ssh_type + " " + crypto::b64_encode(public_blob);
}

std::string make_pub_file_content(const std::string& public_line, const std::string& comment) {
    std::string out = public_line;
    if (!comment.empty()) {
        out += " ";
        out += comment;
    }
    out += "\n";
    return out;
}

std::string comment_from_pub_file(const std::string& pub_content) {
    size_t start = pub_content.find_first_not_of(" \t\r\n");
    if (start == std::string::npos) return {};
    size_t end = pub_content.find('\n', start);
    std::string line = pub_content.substr(start, end == std::string::npos ? std::string::npos : end - start);
    while (!line.empty() && (line.back() == '\r' || line.back() == ' ' || line.back() == '\t')) line.pop_back();
    // "<type> <base64> [comment...]"
    size_t p1 = line.find(' ');
    if (p1 == std::string::npos) return {};
    size_t p2 = line.find_first_not_of(' ', p1 + 1);
    if (p2 == std::string::npos) return {};
    size_t p3 = line.find(' ', p2);
    if (p3 == std::string::npos) return {};
    size_t p4 = line.find_first_not_of(' ', p3 + 1);
    if (p4 == std::string::npos) return {};
    return line.substr(p4);
}

} // namespace keybox::sshkey
