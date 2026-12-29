#include "service.h"

#include "error.h"
#include "fsutil.h"
#include "kubeconfig.h"
#include "platform_auth.h"
#include "redact.h"
#include "netprobe.h"
#include "sshconfig.h"
#include "sshkey.h"
#include "ssh_takeover.h"
#include "terminal.h"

#include <algorithm>
#include <cctype>
#include <chrono>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <set>
#include <sstream>
#include <thread>

#include <sqlite3.h>

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace keybox {
namespace {

const char* kKeyCols =
    "id, name, type_id, bits, comment, public_key, fingerprint, private_blob, passphrase_enc, has_passphrase, "
    "is_ephemeral, status, created_at, expires_at, rotate_after_days, rotated_from, last_used_at, revoked_at, notes";
const std::string kSelectKeys = std::string("SELECT ") + kKeyCols + " FROM keys ";
const char* kDeploymentCols = "id, key_id, path, public_path, exported_at, private_sha256, public_sha256";
const char* kHostCols =
    "id, name, hostname, port, username, auth_type, key_id, password_enc, notes, created_at, updated_at, "
    "last_connected_at, group_id, is_jump, jump_host_id, probe_status, last_probe_at, last_probe_error, "
    "last_probe_latency_ms, last_probe_banner, kind, sudo_password_enc, mac_address, extra_ips, address_probes, "
    "address_jumps, proxy_id, address_proxies, address_ports, ignore_known_hosts";
constexpr int64_t kHostActiveWindowSeconds = 30 * 86400;
constexpr size_t kMaxRequestLogRows = 5000;
constexpr size_t kMaxPendingRequestLogs = 1000;

int64_t now_ts() {
    return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

constexpr int64_t kDefaultAutoLockSeconds = 15 * 60;
constexpr int64_t kMaxAutoLockSeconds = 24 * 3600;

int64_t read_auto_lock_seconds(Database& db) {
    auto raw = db.get_meta("auto_lock_seconds");
    if (!raw) return kDefaultAutoLockSeconds;
    try {
        long long v = std::stoll(*raw);
        if (v == 0) return 0;
        if (v >= 1 && v <= kMaxAutoLockSeconds) return static_cast<int64_t>(v);
    } catch (...) {
    }
    return kDefaultAutoLockSeconds;
}

[[noreturn]] void invalid(const std::string& message) {
    throw Error("invalid_input", message, 400);
}

std::string trim(std::string s) {
    auto not_space = [](unsigned char c) { return !std::isspace(c); };
    s.erase(s.begin(), std::find_if(s.begin(), s.end(), not_space));
    s.erase(std::find_if(s.rbegin(), s.rend(), not_space).base(), s.end());
    return s;
}

std::string lower(std::string s) {
    for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return s;
}

bool has_control_chars(const std::string& s) {
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7f) return true;
    }
    return false;
}

void validate_master_password(const std::string& password, const std::string& label) {
    if (password.size() < 12) invalid(label + "至少需要 12 个字符");
    if (password.size() > 256) invalid(label + "过长（最多 256 个字符）");
    if (has_control_chars(password)) invalid(label + "不能包含控制字符");
    const std::string lowered = lower(password);
    static const std::set<std::string> weak = {
        "123456789012", "qwertyuiop", "qwertyuiopas", "password1234", "password12345",
        "administrator", "letmein12345", "iloveyou1234", "welcome12345", "changeme12345",
        "masterpassword", "keybox1234", "111111111111", "000000000000", "abcdefghijkl",
    };
    if (weak.count(lowered) > 0 || lowered.find("password") != std::string::npos ||
        lowered.find("qwerty") != std::string::npos || lowered.find("123456") != std::string::npos) {
        invalid(label + "强度不足，请使用更长的密码短语或混合字符");
    }
    bool all_same = true;
    for (size_t i = 1; i < password.size(); ++i) {
        if (password[i] != password[0]) {
            all_same = false;
            break;
        }
    }
    if (all_same) invalid(label + "强度不足，请使用更长的密码短语或混合字符");
}

int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::system_clock::now().time_since_epoch())
        .count();
}

// Legacy pre-Keybox vaults sealed a different check string. Recognise it by digest so the
// compatibility marker does not keep the old brand string in the source tree.
bool is_legacy_vault_check_text(const std::string& text) {
    static const std::string kLegacyCheckDigest = "34ed66a8cf08351e92941539c1ceb30c3fc125bc84605eaf160055bda1b75837";
    return crypto::constant_time_equal(crypto::hex_encode(crypto::sha256(text)), kLegacyCheckDigest);
}

bool verify_vault_verifier(const std::string& sealed, const crypto::Key256& key, bool* legacy_check = nullptr) {
    bool ok = false;
    bool legacy = false;
    try {
        std::string dec = crypto::unseal(sealed, key);
        ok = crypto::constant_time_equal(dec, "keybox-vault-v1");
        if (!ok) {
            legacy = is_legacy_vault_check_text(dec);
            ok = legacy;
        }
        crypto::secure_zero(dec);
    } catch (const Error&) {
        ok = false;
    }
    if (legacy_check) *legacy_check = ok && legacy;
    return ok;
}

constexpr const char* kUnlockFailuresMeta = "vault_unlock_failures";
constexpr const char* kUnlockBlockedUntilMeta = "vault_unlock_blocked_until_ms";

int read_unlock_failures(Database& db) {
    auto raw = db.get_meta(kUnlockFailuresMeta);
    if (!raw) return 0;
    try {
        long long v = std::stoll(*raw);
        if (v < 0) return 0;
        if (v > 1000) return 1000;
        return static_cast<int>(v);
    } catch (...) {
        return 0;
    }
}

void wait_unlock_backoff(Database& db) {
    auto raw = db.get_meta(kUnlockBlockedUntilMeta);
    if (!raw) return;
    try {
        const int64_t until = std::stoll(*raw);
        const int64_t now = now_ms();
        if (until > now) {
            const int64_t remaining = std::min<int64_t>(until - now, 30000);
            if (remaining > 0) std::this_thread::sleep_for(std::chrono::milliseconds(remaining));
        }
    } catch (...) {
    }
}

void record_failed_unlock(Database& db) {
    const int count = read_unlock_failures(db) + 1;
    db.set_meta(kUnlockFailuresMeta, std::to_string(count));
    const int shift = std::min(count - 1, 7);
    const int64_t delay = std::min<int64_t>(30000, 300LL << shift);
    db.set_meta(kUnlockBlockedUntilMeta, std::to_string(now_ms() + delay));
    std::this_thread::sleep_for(std::chrono::milliseconds(delay));
}

void clear_unlock_failures(Database& db) {
    db.set_meta(kUnlockFailuresMeta, "0");
    db.set_meta(kUnlockBlockedUntilMeta, "0");
}

struct VaultKdfMeta {
    bool scrypt = false;
    std::string salt;
    uint32_t iterations = 600000;
    uint64_t n = 0;
    uint64_t r = 8;
    uint64_t p = 1;
};

uint64_t parse_uint_meta(Database& db, const char* key, uint64_t fallback, uint64_t lo, uint64_t hi) {
    auto raw = db.get_meta(key);
    if (!raw) return fallback;
    try {
        unsigned long long v = std::stoull(*raw);
        if (v < lo || v > hi) throw Error("vault_corrupt", "保险库 KDF 参数无效", 500);
        return static_cast<uint64_t>(v);
    } catch (const Error&) {
        throw;
    } catch (...) {
        throw Error("vault_corrupt", "保险库 KDF 参数无效", 500);
    }
}

VaultKdfMeta read_vault_kdf_meta(Database& db, uint32_t fallback_iterations) {
    VaultKdfMeta meta;
    auto salt_b64 = db.get_meta("vault_salt");
    if (!salt_b64) throw Error("not_initialized", "尚未设置主密码", 409);
    meta.salt = crypto::b64_decode(*salt_b64);
    auto kdf = db.get_meta("vault_kdf");
    if (kdf && *kdf == "scrypt") {
        meta.scrypt = true;
        meta.n = parse_uint_meta(db, "vault_scrypt_n", 0, 2, 1ull << 20);
        meta.r = parse_uint_meta(db, "vault_scrypt_r", 8, 1, 32);
        meta.p = parse_uint_meta(db, "vault_scrypt_p", 1, 1, 16);
        if ((meta.n & (meta.n - 1)) != 0) throw Error("vault_corrupt", "保险库 scrypt N 必须为 2 的幂", 500);
        if (128ull * meta.n * meta.r > (512ull << 20)) throw Error("vault_corrupt", "保险库 scrypt 内存参数过大", 500);
    } else if (kdf && *kdf != "pbkdf2") {
        throw Error("vault_corrupt", "不支持的保险库 KDF 类型", 500);
    } else {
        meta.scrypt = false;
        auto raw_iters = db.get_meta("vault_iterations");
        if (raw_iters) {
            try {
                long long v = std::stoll(*raw_iters);
                if (v >= 1 && v <= 10000000) meta.iterations = static_cast<uint32_t>(v);
            } catch (...) {
            }
        } else {
            meta.iterations = fallback_iterations;
        }
    }
    return meta;
}

crypto::Key256 derive_vault_key(const std::string& password, const VaultKdfMeta& kdf) {
    if (kdf.scrypt) return crypto::derive_key_scrypt(password, kdf.salt, kdf.n, kdf.r, kdf.p);
    return crypto::derive_key(password, kdf.salt, kdf.iterations);
}

void choose_scrypt_params(uint32_t configured_iterations, uint64_t& n, uint64_t& r, uint64_t& p) {
    if (configured_iterations < 10000) {
        n = 1024;
        r = 8;
        p = 1;
    } else {
        n = 1ull << 17; // 131072, 128 MiB memory cost
        r = 8;
        p = 1;
    }
}

void write_scrypt_meta(Database& db, const std::string& salt_b64, const std::string& verifier,
                       uint64_t n, uint64_t r, uint64_t p, uint32_t legacy_iterations) {
    db.set_meta("vault_kdf", "scrypt");
    db.set_meta("vault_salt", salt_b64);
    db.set_meta("vault_scrypt_n", std::to_string(n));
    db.set_meta("vault_scrypt_r", std::to_string(r));
    db.set_meta("vault_scrypt_p", std::to_string(p));
    db.set_meta("vault_iterations", std::to_string(legacy_iterations));
    db.set_meta("vault_verifier", verifier);
}

std::string slugify(const std::string& input) {
    std::string out;
    for (unsigned char c : lower(input)) {
        if (std::isalnum(c)) {
            out.push_back(static_cast<char>(c));
        } else if (!out.empty() && out.back() != '_') {
            out.push_back('_');
        }
        if (out.size() >= 24) break;
    }
    while (!out.empty() && out.back() == '_') out.pop_back();
    if (out.empty()) out = "key";
    return out;
}

bool parse_bool(const json& p, const char* key, bool fallback) {
    if (!p.contains(key) || p[key].is_null()) return fallback;
    if (!p[key].is_boolean()) invalid(std::string("参数 ") + key + " 必须为布尔值");
    return p[key].get<bool>();
}

std::string require_string(const json& p, const char* key) {
    if (!p.contains(key) || !p[key].is_string()) invalid(std::string("缺少字符串参数 ") + key);
    return p[key].get<std::string>();
}

std::optional<std::string> optional_string(const json& p, const char* key) {
    if (!p.contains(key) || p[key].is_null()) return std::nullopt;
    if (!p[key].is_string()) invalid(std::string("参数 ") + key + " 必须为字符串");
    return p[key].get<std::string>();
}

std::optional<int64_t> optional_int(const json& p, const char* key) {
    if (!p.contains(key) || p[key].is_null()) return std::nullopt;
    if (!p[key].is_number_integer() && !p[key].is_number_unsigned()) {
        invalid(std::string("参数 ") + key + " 必须为整数");
    }
    return p[key].get<int64_t>();
}

json opt_json(const std::optional<int64_t>& v) {
    return v ? json(*v) : json(nullptr);
}

KeyRow read_key_row(Service& svc, Statement& st) {
    KeyRow k;
    k.id = st.integer(0);
    k.name = svc.db_decrypt_text(st.text(1));
    k.type_id = svc.db_decrypt_text(st.text(2));
    k.bits = static_cast<int>(st.integer(3));
    k.comment = svc.db_decrypt_text(st.text(4));
    k.public_key = svc.db_decrypt_text(st.text(5));
    k.fingerprint = svc.db_decrypt_text(st.text(6));
    k.private_blob = st.blob(7);
    if (!st.is_null(8)) k.passphrase_enc = st.text(8);
    k.has_passphrase = st.integer(9) != 0;
    k.is_ephemeral = st.integer(10) != 0;
    k.status = st.text(11);
    k.created_at = st.integer(12);
    if (!st.is_null(13)) k.expires_at = st.integer(13);
    if (!st.is_null(14)) k.rotate_after_days = st.integer(14);
    if (!st.is_null(15)) k.rotated_from = st.integer(15);
    if (!st.is_null(16)) k.last_used_at = st.integer(16);
    if (!st.is_null(17)) k.revoked_at = st.integer(17);
    k.notes = svc.db_decrypt_text(st.text(18));
    return k;
}

DeploymentRow read_deployment_row(Service& svc, Statement& st) {
    DeploymentRow d;
    d.id = st.integer(0);
    d.key_id = st.integer(1);
    d.path = svc.db_decrypt_text(st.text(2));
    d.public_path = svc.db_decrypt_text(st.text(3));
    d.exported_at = st.integer(4);
    d.private_sha256 = st.text(5);
    d.public_sha256 = st.text(6);
    return d;
}

std::vector<std::string> parse_extra_ips_stored(const std::string& raw) {
    std::vector<std::string> out;
    if (raw.empty()) return out;
    try {
        const json parsed = json::parse(raw);
        if (!parsed.is_array()) return out;
        for (const auto& item : parsed) {
            if (!item.is_string()) continue;
            std::string value = trim(item.get<std::string>());
            if (value.empty() || value.size() > 253) continue;
            out.push_back(std::move(value));
        }
    } catch (const std::exception&) {
    }
    return out;
}

json parse_address_probes_stored(const std::string& raw) {
    if (raw.empty()) return json::object();
    try {
        const json parsed = json::parse(raw);
        if (parsed.is_object()) return parsed;
    } catch (const std::exception&) {
    }
    return json::object();
}

json parse_address_jumps_stored(const std::string& raw) {
    json out = json::object();
    if (raw.empty()) return out;
    try {
        const json parsed = json::parse(raw);
        if (!parsed.is_object()) return out;
        for (auto it = parsed.begin(); it != parsed.end(); ++it) {
            const std::string key = lower(trim(it.key()));
            if (key.empty() || key.size() > 253) continue;
            if (it->is_null()) {
                out[key] = nullptr;
            } else if (it->is_number_integer() || it->is_number_unsigned()) {
                const int64_t jid = it->get<int64_t>();
                out[key] = jid > 0 ? json(jid) : json(nullptr);
            }
        }
    } catch (const std::exception&) {
    }
    return out;
}

std::optional<int64_t> address_jump_override(const HostRow& host, const std::string& address) {
    if (!host.address_jumps.is_object()) return std::nullopt;
    const auto it = host.address_jumps.find(lower(trim(address)));
    if (it == host.address_jumps.end()) return std::nullopt;
    if (it->is_null()) return int64_t{0};
    if (it->is_number_integer() || it->is_number_unsigned()) {
        const int64_t value = it->get<int64_t>();
        return value > 0 ? value : int64_t{0};
    }
    return std::nullopt;
}

json parse_address_proxies_stored(const std::string& raw) {
    json out = json::object();
    if (raw.empty()) return out;
    try {
        const json parsed = json::parse(raw);
        if (!parsed.is_object()) return out;
        for (auto it = parsed.begin(); it != parsed.end(); ++it) {
            const std::string key = lower(trim(it.key()));
            if (key.empty() || key.size() > 253) continue;
            if (it->is_number_integer() || it->is_number_unsigned()) {
                const int64_t pid = it->get<int64_t>();
                if (pid > 0) out[key] = pid;
            }
        }
    } catch (const std::exception&) {
    }
    return out;
}

json parse_address_ports_stored(const std::string& raw) {
    json out = json::object();
    if (raw.empty()) return out;
    try {
        const json parsed = json::parse(raw);
        if (!parsed.is_object()) return out;
        for (auto it = parsed.begin(); it != parsed.end(); ++it) {
            const std::string key = lower(trim(it.key()));
            if (key.empty() || key.size() > 253) continue;
            if (it->is_number_integer() || it->is_number_unsigned()) {
                const int64_t port = it->get<int64_t>();
                if (port >= 1 && port <= 65535) out[key] = port;
            }
        }
    } catch (const std::exception&) {
    }
    return out;
}

int effective_port_for_address(const HostRow& host, const std::string& address) {
    if (host.address_ports.is_object()) {
        const auto it = host.address_ports.find(lower(trim(address)));
        if (it != host.address_ports.end() && (it->is_number_integer() || it->is_number_unsigned())) {
            const int64_t port = it->get<int64_t>();
            if (port >= 1 && port <= 65535) return static_cast<int>(port);
        }
    }
    return host.port;
}

std::optional<int64_t> explicit_proxy_id_for_address(const HostRow& host, const std::string& address) {
    const std::string key = lower(trim(address));
    if (host.address_proxies.is_object()) {
        const auto it = host.address_proxies.find(key);
        if (it != host.address_proxies.end() && (it->is_number_integer() || it->is_number_unsigned())) {
            const int64_t value = it->get<int64_t>();
            if (value > 0) return value;
        }
    }
    if (address_jump_override(host, address).has_value()) return std::nullopt;
    return host.proxy_id;
}

HostRow read_host_row(Service& svc, Statement& st) {
    HostRow h;
    h.id = st.integer(0);
    h.name = svc.db_decrypt_text(st.text(1));
    h.hostname = svc.db_decrypt_text(st.text(2));
    h.port = static_cast<int>(st.integer(3));
    h.username = svc.db_decrypt_text(st.text(4));
    h.auth_type = st.text(5);
    if (!st.is_null(6)) h.key_id = st.integer(6);
    if (!st.is_null(7)) h.password_enc = st.text(7);
    h.notes = svc.db_decrypt_text(st.text(8));
    h.created_at = st.integer(9);
    h.updated_at = st.integer(10);
    if (!st.is_null(11)) h.last_connected_at = st.integer(11);
    if (!st.is_null(12)) h.group_id = st.integer(12);
    h.is_jump = !st.is_null(13) && st.integer(13) != 0;
    if (!st.is_null(14)) h.jump_host_id = st.integer(14);
    h.probe_status = st.is_null(15) ? "unknown" : st.text(15);
    if (!st.is_null(16)) h.last_probe_at = st.integer(16);
    h.last_probe_error = svc.db_decrypt_text(st.text(17));
    if (!st.is_null(18)) h.last_probe_latency_ms = st.integer(18);
    h.last_probe_banner = svc.db_decrypt_text(st.text(19));
    const std::string raw_kind = st.text(20);
    h.kind = (raw_kind == "kubernetes" || raw_kind == "kubenet") ? "kubernetes" : "standard";
    if (!st.is_null(21)) h.sudo_password_enc = st.text(21);
    h.mac_address = svc.db_decrypt_text(st.text(22));
    h.extra_ips = parse_extra_ips_stored(svc.db_decrypt_text(st.text(23)));
    h.address_probes = parse_address_probes_stored(svc.db_decrypt_text(st.text(24)));
    h.address_jumps = parse_address_jumps_stored(svc.db_decrypt_text(st.text(25)));
    if (!st.is_null(26)) h.proxy_id = st.integer(26);
    h.address_proxies = parse_address_proxies_stored(svc.db_decrypt_text(st.text(27)));
    h.address_ports = parse_address_ports_stored(svc.db_decrypt_text(st.text(28)));
    h.ignore_known_hosts = !st.is_null(29) && st.integer(29) != 0;
    return h;
}

const char* kPasswordEntryCols =
    "id, name, account, password_enc, url, category, group_id, notes, auth_policy, created_at, updated_at";

PasswordEntryRow read_password_entry_row(Service& svc, Statement& st) {
    PasswordEntryRow e;
    e.id = st.integer(0);
    e.name = svc.db_decrypt_text(st.text(1));
    e.account = svc.db_decrypt_text(st.text(2));
    e.password_enc = st.text(3);
    e.url = svc.db_decrypt_text(st.text(4));
    e.category = svc.db_decrypt_text(st.text(5));
    if (!st.is_null(6)) e.group_id = st.integer(6);
    e.notes = svc.db_decrypt_text(st.text(7));
    e.auth_policy = st.text(8);
    if (e.auth_policy != "allow" && e.auth_policy != "approve") e.auth_policy = "deny";
    e.created_at = st.integer(9);
    e.updated_at = st.integer(10);
    return e;
}

json password_entry_json(const PasswordEntryRow& e) {
    json j;
    j["id"] = e.id;
    j["name"] = e.name;
    j["account"] = e.account;
    j["url"] = e.url;
    j["category"] = e.category;
    j["group_id"] = e.group_id ? json(*e.group_id) : json(nullptr);
    j["group"] = nullptr;
    j["notes"] = e.notes;
    j["auth_policy"] = e.auth_policy;
    j["has_password"] = !e.password_enc.empty();
    j["created_at"] = e.created_at;
    j["updated_at"] = e.updated_at;
    return j;
}

int64_t insert_key_row(Service& svc, Database& db, const KeyRow& k) {
    Statement st(db.raw(),
                 "INSERT INTO keys(name, type_id, bits, comment, public_key, fingerprint, private_blob, "
                 "passphrase_enc, has_passphrase, is_ephemeral, status, created_at, expires_at, rotate_after_days, "
                 "rotated_from, last_used_at, revoked_at, notes) "
                 "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18)");
    st.bind(1, svc.db_encrypt_text(k.name, false))
        .bind(2, svc.db_encrypt_text(k.type_id, false))
        .bind(3, k.bits)
        .bind(4, svc.db_encrypt_text(k.comment, false))
        .bind(5, svc.db_encrypt_text(k.public_key, false));
    st.bind(6, svc.db_encrypt_text(k.fingerprint, true)).bind_blob(7, k.private_blob);
    if (k.passphrase_enc) st.bind(8, *k.passphrase_enc);
    else st.bind_null(8);
    st.bind(9, k.has_passphrase ? 1 : 0).bind(10, k.is_ephemeral ? 1 : 0).bind(11, k.status).bind(12, k.created_at);
    if (k.expires_at) st.bind(13, *k.expires_at);
    else st.bind_null(13);
    if (k.rotate_after_days) st.bind(14, *k.rotate_after_days);
    else st.bind_null(14);
    if (k.rotated_from) st.bind(15, *k.rotated_from);
    else st.bind_null(15);
    if (k.last_used_at) st.bind(16, *k.last_used_at);
    else st.bind_null(16);
    if (k.revoked_at) st.bind(17, *k.revoked_at);
    else st.bind_null(17);
    st.bind(18, svc.db_encrypt_text(k.notes, false));
    st.exec();
    return sqlite3_last_insert_rowid(db.raw());
}

// "ok" | "modified" | "missing"; symlinks and directories count as modified.
std::string deployment_file_state(const std::string& path, const std::string& expected_sha256) {
    std::error_code ec;
    auto st = fs::symlink_status(path, ec);
    if (ec || st.type() == fs::file_type::not_found) return "missing";
    if (st.type() != fs::file_type::regular) return "modified";
    auto content = fsutil::read_text_file(path, 4u << 20);
    if (!content) return "modified";
    return fsutil::sha256_hex(*content) == expected_sha256 ? "ok" : "modified";
}

struct ZeroString {
    std::string& s;
    ~ZeroString() { crypto::secure_zero(s); }
};

void validate_export_filename(const std::string& name) {
    if (name.empty() || name.size() > 100) invalid("文件名长度需在 1 到 100 个字符之间");
    if (name == "." || name == "..") invalid("文件名无效");
    unsigned char first = static_cast<unsigned char>(name[0]);
    if (!(std::isalnum(first) || first == '_')) invalid("文件名需以字母、数字或下划线开头");
    for (unsigned char c : name) {
        if (!(std::isalnum(c) || c == '.' || c == '_' || c == '-')) invalid("文件名只能包含字母、数字、点、下划线和连字符");
    }
    if (name.size() >= 4 && lower(name.substr(name.size() - 4)) == ".pub") invalid("文件名不能以 .pub 结尾");
}

void validate_host_fields(const std::string& name, const std::string& hostname, int port, const std::string& username,
                          const std::string& auth_type, const std::string& notes) {
    if (name.empty() || name.size() > 80) invalid("主机名称长度需在 1 到 80 个字符之间");
    if (has_control_chars(name)) invalid("主机名称不能包含控制字符");
    std::string host = hostname;
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
    if (host.empty() || host.size() > 253) invalid("主机地址无效");
    if (host[0] == '-') invalid("主机地址不能以 - 开头");
    for (unsigned char c : host) {
        if (std::isspace(c) || c < 0x20 || c == 0x7f || c == '/' || c == '\\') invalid("主机地址包含无效字符");
    }
    if (port < 1 || port > 65535) invalid("端口号需在 1 到 65535 之间");
    if (username.empty() || username.size() > 64) invalid("用户名长度需在 1 到 64 个字符之间");
    if (has_control_chars(username) || username.find_first_of(" \t@/:") != std::string::npos) {
        invalid("用户名包含无效字符");
    }
    if (auth_type != "key" && auth_type != "password") invalid("认证方式必须为 key 或 password");
    if (notes.size() > 2000) invalid("备注过长（最多 2000 个字符）");
}

constexpr size_t kMaxHostExtraIps = 16;

std::string validate_host_address_value(const std::string& raw, const char* label) {
    std::string value = trim(raw);
    std::string host = value;
    if (host.size() >= 2 && host.front() == '[' && host.back() == ']') host = host.substr(1, host.size() - 2);
    if (host.empty() || host.size() > 253) invalid(std::string(label) + "无效");
    if (host[0] == '-') invalid(std::string(label) + "不能以 - 开头");
    for (unsigned char c : host) {
        if (std::isspace(c) || c < 0x20 || c == 0x7f || c == '/' || c == '\\') {
            invalid(std::string(label) + "包含无效字符");
        }
    }
    return value;
}

std::vector<std::string> normalize_extra_ips_param(const json& value, const std::string& primary) {
    std::vector<std::string> out;
    if (value.is_null()) return out;
    if (!value.is_array()) invalid("其他 IP 参数必须为数组");
    if (value.size() > kMaxHostExtraIps) invalid("其他 IP 最多 16 个");
    std::set<std::string> seen;
    auto key_of = [](const std::string& v) { return lower(trim(v)); };
    seen.insert(key_of(primary));
    for (const auto& item : value) {
        if (!item.is_string()) invalid("其他 IP 必须为字符串");
        const std::string trimmed = trim(item.get<std::string>());
        if (trimmed.empty()) invalid("其他 IP 不能为空");
        const std::string validated = validate_host_address_value(trimmed, "其他 IP");
        if (!seen.insert(key_of(validated)).second) invalid("其他 IP 不能与主机地址或其他 IP 重复");
        out.push_back(validated);
    }
    return out;
}

std::vector<std::string> host_address_list(const HostRow& host) {
    std::vector<std::string> out;
    std::set<std::string> seen;
    auto add = [&](const std::string& raw) {
        const std::string value = trim(raw);
        if (value.empty()) return;
        if (seen.insert(lower(value)).second) out.push_back(value);
    };
    add(host.hostname);
    for (const auto& ip : host.extra_ips) add(ip);
    return out;
}

json normalize_address_jumps_param(const json& value, const std::vector<std::string>& addresses) {
    if (value.is_null()) return json::object();
    if (!value.is_object()) invalid("各 IP 跳板机参数必须为对象");
    std::set<std::string> allowed;
    for (const auto& address : addresses) allowed.insert(lower(trim(address)));
    json out = json::object();
    for (auto it = value.begin(); it != value.end(); ++it) {
        const std::string key = lower(trim(it.key()));
        if (!allowed.count(key)) invalid("各 IP 跳板设置包含不属于该主机的地址：" + it.key());
        if (it->is_null()) {
            out[key] = nullptr;
            continue;
        }
        if (!it->is_number_integer() && !it->is_number_unsigned()) {
            invalid("各 IP 跳板机 ID 必须为正整数或 null");
        }
        const int64_t jid = it->get<int64_t>();
        if (jid <= 0) invalid("各 IP 跳板机 ID 必须为正整数或 null");
        out[key] = jid;
    }
    return out;
}

json filter_address_jumps_to_addresses(const json& map, const std::vector<std::string>& addresses) {
    json out = json::object();
    if (!map.is_object()) return out;
    std::set<std::string> allowed;
    for (const auto& address : addresses) allowed.insert(lower(trim(address)));
    for (auto it = map.begin(); it != map.end(); ++it) {
        const std::string key = lower(trim(it.key()));
        if (allowed.count(key)) out[key] = *it;
    }
    return out;
}

json normalize_address_proxies_param(const json& value, const std::vector<std::string>& addresses) {
    if (value.is_null()) return json::object();
    if (!value.is_object()) invalid("各 IP 代理参数必须为对象");
    std::set<std::string> allowed;
    for (const auto& address : addresses) allowed.insert(lower(trim(address)));
    json out = json::object();
    for (auto it = value.begin(); it != value.end(); ++it) {
        const std::string key = lower(trim(it.key()));
        if (!allowed.count(key)) invalid("各 IP 代理设置包含不属于该主机的地址：" + it.key());
        if (it->is_null()) continue;
        if (!it->is_number_integer() && !it->is_number_unsigned()) invalid("各 IP 代理 ID 必须为正整数");
        const int64_t pid = it->get<int64_t>();
        if (pid <= 0) invalid("各 IP 代理 ID 必须为正整数");
        out[key] = pid;
    }
    return out;
}

json filter_address_proxies_to_addresses(const json& map, const std::vector<std::string>& addresses) {
    json out = json::object();
    if (!map.is_object()) return out;
    std::set<std::string> allowed;
    for (const auto& address : addresses) allowed.insert(lower(trim(address)));
    for (auto it = map.begin(); it != map.end(); ++it) {
        const std::string key = lower(trim(it.key()));
        if (allowed.count(key)) out[key] = *it;
    }
    return out;
}

json normalize_address_ports_param(const json& value, const std::vector<std::string>& addresses) {
    if (value.is_null()) return json::object();
    if (!value.is_object()) invalid("各 IP 端口参数必须为对象");
    std::set<std::string> allowed;
    for (const auto& address : addresses) allowed.insert(lower(trim(address)));
    json out = json::object();
    for (auto it = value.begin(); it != value.end(); ++it) {
        const std::string key = lower(trim(it.key()));
        if (!allowed.count(key)) invalid("各 IP 端口设置包含不属于该主机的地址：" + it.key());
        if (it->is_null()) continue;
        if (!it->is_number_integer() && !it->is_number_unsigned()) invalid("各 IP 端口必须为 1 到 65535 之间的整数");
        const int64_t port = it->get<int64_t>();
        if (port < 1 || port > 65535) invalid("各 IP 端口必须为 1 到 65535 之间的整数");
        out[key] = port;
    }
    return out;
}

json filter_address_ports_to_addresses(const json& map, const std::vector<std::string>& addresses) {
    json out = json::object();
    if (!map.is_object()) return out;
    std::set<std::string> allowed;
    for (const auto& address : addresses) allowed.insert(lower(trim(address)));
    for (auto it = map.begin(); it != map.end(); ++it) {
        const std::string key = lower(trim(it.key()));
        if (allowed.count(key)) out[key] = *it;
    }
    return out;
}

void ensure_address_routes_disjoint(const json& address_jumps, const json& address_proxies) {
    if (!address_jumps.is_object() || !address_proxies.is_object()) return;
    for (auto it = address_proxies.begin(); it != address_proxies.end(); ++it) {
        if (address_jumps.contains(it.key())) {
            invalid("同一 IP 不能同时设置跳板机和代理：" + it.key());
        }
    }
}

void validate_host_addresses_list(const std::vector<std::string>& extras, const std::string& primary) {
    if (extras.size() > kMaxHostExtraIps) invalid("其他 IP 最多 16 个");
    std::set<std::string> seen;
    seen.insert(lower(trim(primary)));
    for (const auto& raw : extras) {
        const std::string value = validate_host_address_value(raw, "其他 IP");
        if (!seen.insert(lower(value)).second) invalid("其他 IP 不能与主机地址或其他 IP 重复");
    }
}

json host_probe_state_json(const HostRow& host, const std::string& address) {
    json p = {{"status", "unknown"}, {"at", nullptr}, {"latency_ms", nullptr}, {"error", ""}, {"banner", ""}, {"via_proxy", false}};
    if (host.address_probes.is_object() && host.address_probes.contains(address) &&
        host.address_probes[address].is_object()) {
        const auto& stored = host.address_probes[address];
        const std::string status = stored.value("status", "unknown");
        p["status"] = (status == "ok" || status == "failed") ? status : "unknown";
        if (stored.contains("at") && stored["at"].is_number_integer()) p["at"] = stored["at"].get<int64_t>();
        if (stored.contains("latency_ms") && stored["latency_ms"].is_number_integer()) {
            p["latency_ms"] = stored["latency_ms"].get<int64_t>();
        }
        if (stored.contains("error") && stored["error"].is_string()) p["error"] = stored["error"].get<std::string>();
        if (stored.contains("banner") && stored["banner"].is_string()) p["banner"] = stored["banner"].get<std::string>();
        if (stored.contains("via_proxy") && stored["via_proxy"].is_boolean()) {
            p["via_proxy"] = stored["via_proxy"].get<bool>();
        }
        return p;
    }
    if (address == host.hostname) {
        const std::string status = (host.probe_status == "ok" || host.probe_status == "failed") ? host.probe_status : "unknown";
        p["status"] = status;
        p["at"] = host.last_probe_at ? json(*host.last_probe_at) : json(nullptr);
        p["latency_ms"] = host.last_probe_latency_ms ? json(*host.last_probe_latency_ms) : json(nullptr);
        p["error"] = host.last_probe_error;
        p["banner"] = host.last_probe_banner;
    }
    return p;
}

json host_addresses_json(const HostRow& host) {
    json out = json::array();
    std::set<std::string> seen;
    auto add = [&](const std::string& raw) {
        const std::string value = trim(raw);
        if (value.empty() || !seen.insert(lower(value)).second) return;
        out.push_back({{"address", value},
                       {"port", effective_port_for_address(host, value)},
                       {"primary", value == host.hostname},
                       {"probe", host_probe_state_json(host, value)}});
    };
    add(host.hostname);
    for (const auto& ip : host.extra_ips) add(ip);
    return out;
}

json host_aggregate_probe_json(const HostRow& host) {
    bool any_ok = false;
    bool any_failed = false;
    json best_ok;
    int64_t best_latency = -1;
    json latest_failed;
    int64_t latest_failed_at = -1;
    for (const auto& address : host_address_list(host)) {
        const json p = host_probe_state_json(host, address);
        const std::string status = p.value("status", "unknown");
        if (status == "ok") {
            const int64_t latency = p.contains("latency_ms") && p["latency_ms"].is_number_integer()
                                        ? p["latency_ms"].get<int64_t>()
                                        : 0;
            if (!any_ok || latency < best_latency) {
                any_ok = true;
                best_latency = latency;
                best_ok = p;
            }
        } else if (status == "failed") {
            any_failed = true;
            const int64_t at = p.contains("at") && p["at"].is_number_integer() ? p["at"].get<int64_t>() : 0;
            if (latest_failed.is_null() || at >= latest_failed_at) {
                latest_failed_at = at;
                latest_failed = p;
            }
        }
    }
    if (any_ok) {
        best_ok["status"] = "ok";
        best_ok["error"] = "";
        return best_ok;
    }
    if (any_failed) {
        latest_failed["status"] = "failed";
        latest_failed["latency_ms"] = nullptr;
        latest_failed["banner"] = "";
        return latest_failed;
    }
    return {{"status", "unknown"}, {"at", nullptr}, {"latency_ms", nullptr}, {"error", ""}, {"banner", ""}, {"via_proxy", false}};
}

std::string choose_connection_address(const HostRow& host, const std::optional<std::string>& preferred,
                                      bool require_choice) {
    const auto all = host_address_list(host);
    if (preferred && !preferred->empty()) {
        const std::string wanted = lower(trim(*preferred));
        for (const auto& address : all) {
            if (lower(address) == wanted) return address;
        }
        throw Error("host_address_not_found", "所选地址不属于该主机", 400);
    }
    struct AliveAddress {
        std::string address;
        int64_t latency = 0;
        size_t order = 0;
    };
    std::vector<AliveAddress> alive;
    for (size_t i = 0; i < all.size(); ++i) {
        const json p = host_probe_state_json(host, all[i]);
        if (p.value("status", "unknown") != "ok") continue;
        const int64_t latency = p.contains("latency_ms") && p["latency_ms"].is_number_integer()
                                    ? p["latency_ms"].get<int64_t>()
                                    : 0;
        alive.push_back({all[i], latency, i});
    }
    if (alive.empty()) return host.hostname;
    if (alive.size() == 1) return alive[0].address;
    if (require_choice) {
        std::string list;
        for (size_t i = 0; i < alive.size(); ++i) {
            if (i) list += "、";
            list += alive[i].address;
        }
        throw Error("multiple_addresses_alive", "多个 IP 均探测存活，请选择要连接的地址：" + list, 409);
    }
    std::sort(alive.begin(), alive.end(), [](const AliveAddress& a, const AliveAddress& b) {
        if (a.latency != b.latency) return a.latency < b.latency;
        return a.order < b.order;
    });
    return alive[0].address;
}

void apply_connection_address(HostRow& host, const std::string& address) {
    const int port = effective_port_for_address(host, address);
    host.hostname = address;
    host.port = port;
}

int64_t read_global_jump_host_id(Database& db) {
    auto raw = db.get_meta("global_jump_host_id");
    if (!raw || raw->empty()) return 0;
    try {
        long long v = std::stoll(*raw);
        return v > 0 ? static_cast<int64_t>(v) : 0;
    } catch (...) {
        return 0;
    }
}

bool read_skip_proxy_for_local_network(Database& db) {
    auto raw = db.get_meta("skip_proxy_for_local_network");
    if (!raw) return false;
    std::string v = *raw;
    for (char& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    return v == "1" || v == "true" || v == "yes";
}

bool read_use_system_proxy(Database& db) {
    auto raw = db.get_meta("use_system_proxy");
    return !raw || *raw != "0";
}

bool host_bypasses_global_proxy(Database& db, const HostRow& host) {
    if (!read_skip_proxy_for_local_network(db)) return false;
    const auto networks = local_ipv4_networks();
    if (networks.empty()) return false;
    for (const auto& address : host_address_list(host)) {
        if (host_in_local_networks(address, networks)) return true;
    }
    return false;
}

std::string normalize_mac_address(const std::string& raw) {
    const std::string s = trim(raw);
    if (s.empty()) return "";
    std::string hex;
    for (unsigned char c : s) {
        if (c == ':' || c == '-' || c == '.') continue;
        if (std::isxdigit(c)) {
            hex.push_back(static_cast<char>(std::tolower(c)));
        } else {
            invalid("MAC 地址格式无效（示例：aa:bb:cc:dd:ee:ff）");
        }
    }
    if (hex.size() != 12) invalid("MAC 地址格式无效（需包含 12 位十六进制字符）");
    if (hex == "000000000000") invalid("MAC 地址不能为全零");
    std::string out;
    for (size_t i = 0; i < 12; i += 2) {
        if (!out.empty()) out.push_back(':');
        out.append(hex, i, 2);
    }
    return out;
}

} // namespace

// ---------------------------------------------------------------------------
// Construction & paths
// ---------------------------------------------------------------------------

std::string Service::expand_home(const std::string& path) {
    if (path.empty()) return path;
    if (path == "~") return fsutil::home_dir();
    if (path.rfind("~/", 0) == 0 || path.rfind("~\\", 0) == 0) {
        return (fs::path(fsutil::home_dir()) / path.substr(2)).string();
    }
    return path;
}

std::string Service::default_ssh_dir() {
    return (fs::path(fsutil::home_dir()) / ".ssh").string();
}

std::string Service::default_kube_dir() {
    return (fs::path(fsutil::home_dir()) / ".kube").string();
}

std::string Service::default_data_dir() {
#ifdef __APPLE__
    return (fs::path(fsutil::home_dir()) / "Library" / "Application Support" / "Keybox").string();
#elif defined(_WIN32)
    const char* appdata = std::getenv("APPDATA");
    if (appdata && *appdata) return (fs::path(appdata) / "Keybox").string();
    return (fs::path(fsutil::home_dir()) / "AppData" / "Roaming" / "Keybox").string();
#else
    const char* xdg = std::getenv("XDG_DATA_HOME");
    if (xdg && *xdg) return (fs::path(xdg) / "keybox").string();
    return (fs::path(fsutil::home_dir()) / ".local" / "share" / "keybox").string();
#endif
}

Service::Service(ServiceOptions options) {
    if (options.data_dir.empty()) options.data_dir = default_data_dir();
    options.data_dir = expand_home(options.data_dir);
    if (options.ssh_dir.empty()) options.ssh_dir = default_ssh_dir();
    options.ssh_dir = expand_home(options.ssh_dir);
    if (options.kube_dir.empty()) options.kube_dir = default_kube_dir();
    options.kube_dir = expand_home(options.kube_dir);
    if (options.kdf_iterations < 1) options.kdf_iterations = 600000;
    if (options.sweeper_interval_ms < 50) options.sweeper_interval_ms = 50;
    if (options.host_probe_interval_ms > 0 && options.host_probe_interval_ms < 50) options.host_probe_interval_ms = 50;

    std::string err;
    if (!fsutil::ensure_private_dir(options.data_dir, err)) {
        throw Error("io_error", "无法初始化数据目录: " + err, 500);
    }
    options_ = std::move(options);
    fs::path db_path = fs::path(options_.data_dir) / "keybox.db";
    db_ = std::make_unique<Database>(db_path.string());
    db_->exec("PRAGMA secure_delete = ON;");
    // Normalize stored ssh_dir (no trailing slash) once.
    options_.ssh_dir = fs::path(options_.ssh_dir).lexically_normal().string();
    while (options_.ssh_dir.size() > 1 && (options_.ssh_dir.back() == '/' || options_.ssh_dir.back() == '\\')) {
        options_.ssh_dir.pop_back();
    }
    options_.kube_dir = fs::path(options_.kube_dir).lexically_normal().string();
    while (options_.kube_dir.size() > 1 && (options_.kube_dir.back() == '/' || options_.kube_dir.back() == '\\')) {
        options_.kube_dir.pop_back();
    }
}

Service::~Service() {
    stop_sweeper();
    crypto::secure_zero(vault_key_.data(), vault_key_.size());
}

void Service::start_sweeper() {
    if (sweeper_.joinable()) return;
    sweep_stop_ = false;
    host_probe_stop_.store(false);
    next_host_probe_at_ = std::chrono::steady_clock::now();
    sweeper_ = std::thread([this] {
        std::unique_lock<std::mutex> lk(sweep_mu_);
        while (!sweep_stop_) {
            sweep_cv_.wait_for(lk, std::chrono::milliseconds(options_.sweeper_interval_ms),
                               [this] { return sweep_stop_; });
            if (sweep_stop_) break;
            lk.unlock();
            try {
                enforce_lifecycle();
            } catch (...) {
            }
            try {
                if (options_.host_probe_interval_ms > 0) {
                    bool due = false;
                    {
                        std::lock_guard<std::recursive_mutex> lk(mu_);
                        due = unlocked_ && host_probe_enabled_locked() &&
                              std::chrono::steady_clock::now() >= next_host_probe_at_;
                    }
                    if (due) probe_hosts_cycle();
                }
            } catch (...) {
            }
            lk.lock();
        }
    });
}

void Service::stop_sweeper() {
    {
        std::lock_guard<std::mutex> lk(sweep_mu_);
        sweep_stop_ = true;
    }
    host_probe_stop_.store(true);
    sweep_cv_.notify_all();
    if (sweeper_.joinable()) sweeper_.join();
    host_probe_stop_.store(false);
}

// ---------------------------------------------------------------------------
// Vault
// ---------------------------------------------------------------------------

void Service::require_unlocked() const {
    if (!unlocked_) throw Error("vault_locked", "保险库已锁定，请先解锁", 401);
}

std::string Service::biometric_keychain_account() const {
    std::string account = "vault-" + crypto::hex_encode(crypto::sha256(options_.data_dir));
    const std::string identity = platform_auth::vault_keychain_code_identity();
    if (!identity.empty()) account += "-" + identity.substr(0, 24);
    return account;
}

std::string Service::biometric_keychain_path() const {
    return (fs::path(options_.data_dir) / "vault.keychain-db").string();
}

bool Service::refresh_biometric_keychain_locked() {
    if (db_->get_meta("biometric_vault_enabled").value_or("0") != "1") return false;
    const std::string existing_blob = db_->get_meta("biometric_vault_blob").value_or("");
    if (existing_blob.empty()) return false;
    if (!platform_auth::biometric_available()) return false;
    const std::string identity = platform_auth::vault_keychain_code_identity();
    if (identity.empty()) return false;
    const std::string path = biometric_keychain_path();
    const std::string account = biometric_keychain_account();
    if (db_->get_meta("biometric_keychain_identity").value_or("") == identity) {
        bool exists = false;
        std::string check_err;
        if (platform_auth::vault_keychain_has_item(path, account, exists, check_err) && exists) return false;
        // Older builds stored the wrapping key in the login keychain; migrate it into the
        // app-local keychain on the next master-password unlock so later Touch ID unlocks
        // never hit the login-keychain partition_id cdhash prompt.
    }

    std::string wrapper = crypto::random_bytes(32);
    std::string raw_vault_key(reinterpret_cast<const char*>(vault_key_.data()), vault_key_.size());
    crypto::Key256 wrap_key{};
    std::memcpy(wrap_key.data(), wrapper.data(), wrap_key.size());
    const std::string blob = crypto::seal(raw_vault_key, wrap_key);
    crypto::secure_zero(raw_vault_key);
    crypto::secure_zero(wrap_key.data(), wrap_key.size());
    std::string err;
    const bool ok = platform_auth::vault_keychain_store(path, account, wrapper, err);
    crypto::secure_zero(wrapper);
    if (!ok) {
        db_->set_meta("biometric_vault_enabled", "0");
        db_->set_meta("biometric_vault_blob", "");
        db_->set_meta("biometric_keychain_identity", "");
        return false;
    }
    db_->set_meta("biometric_vault_blob", blob);
    db_->set_meta("biometric_keychain_identity", identity);
    db_->set_meta("biometric_vault_enabled", "1");
    return true;
}

void Service::audit(const std::string& action, const std::string& entity_type, std::optional<int64_t> entity_id,
                    const std::string& subject, const std::string& detail) {
    const std::string safe_action = redact::text(action, 120);
    const std::string safe_entity = redact::text(entity_type, 80);
    const std::string safe_subject = redact::text(subject, 240);
    const std::string safe_detail = redact::text(detail, 4000);
    Statement st(db_->raw(),
                 "INSERT INTO audit_log(ts, action, entity_type, entity_id, subject, detail) VALUES(?1,?2,?3,?4,?5,?6)");
    st.bind(1, now_ts())
        .bind(2, db_encrypt_text(safe_action, false))
        .bind(3, db_encrypt_text(safe_entity, false));
    if (entity_id) st.bind(4, *entity_id);
    else st.bind_null(4);
    st.bind(5, db_encrypt_text(safe_subject, false)).bind(6, db_encrypt_text(safe_detail, false));
    st.exec();
}

std::string Service::encrypt_blob(const std::string& plaintext) const {
    if (!unlocked_) throw Error("vault_locked", "保险库已锁定，请先解锁", 401);
    return crypto::seal(plaintext, vault_key_);
}

std::string Service::decrypt_blob(const std::string& sealed) const {
    if (!unlocked_) throw Error("vault_locked", "保险库已锁定，请先解锁", 401);
    return crypto::unseal(sealed, vault_key_);
}

std::string Service::db_encrypt_text(const std::string& plaintext, bool deterministic) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    if (plaintext.empty()) return "";
    if (!unlocked_) throw Error("vault_locked", "保险库已锁定，请先解锁", 401);
    return deterministic ? crypto::seal_deterministic(plaintext, vault_key_) : crypto::seal(plaintext, vault_key_);
}

std::string Service::db_decrypt_text(const std::string& stored) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    if (stored.rfind("v1d:", 0) == 0) {
        if (!unlocked_) throw Error("vault_locked", "保险库已锁定，请先解锁", 401);
        return crypto::unseal_deterministic(stored, vault_key_);
    }
    if (stored.rfind("v1:", 0) == 0) {
        if (!unlocked_) throw Error("vault_locked", "保险库已锁定，请先解锁", 401);
        return crypto::unseal(stored, vault_key_);
    }
    return stored; // legacy plaintext compatibility
}

json Service::known_host_verify(const std::string& hostname, int port, const std::string& key_type,
                                const std::string& key_blob_b64) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    const std::string host_key = lower(trim(hostname));
    if (host_key.empty() || port < 1 || port > 65535 || key_type.empty() || key_blob_b64.empty()) {
        throw Error("invalid_input", "known_hosts 校验参数无效", 400);
    }
    Statement st(db_->raw(),
                 "SELECT id, hostname, port, key_type, key_blob, fingerprint, added_at, updated_at FROM known_hosts "
                 "WHERE hostname = ?1 AND port = ?2 ORDER BY id ASC");
    st.bind(1, db_encrypt_text(host_key, true)).bind(2, port);
    bool any = false;
    std::string stored_fp;
    std::string stored_type;
    while (st.step()) {
        any = true;
        const std::string row_type = st.text(3);
        const std::string row_blob = st.text(4);
        const std::string row_fp = st.text(5);
        if (stored_fp.empty()) {
            stored_fp = row_fp;
            stored_type = row_type;
        }
        if (row_type == key_type) {
            if (crypto::constant_time_equal(row_blob, key_blob_b64)) {
                return {{"status", "match"},
                        {"id", st.integer(0)},
                        {"hostname", host_key},
                        {"port", port},
                        {"key_type", row_type},
                        {"fingerprint", row_fp}};
            }
            return {{"status", "mismatch"},
                    {"hostname", host_key},
                    {"port", port},
                    {"key_type", row_type},
                    {"stored_fingerprint", row_fp}};
        }
    }
    if (any) {
        return {{"status", "mismatch"},
                {"hostname", host_key},
                {"port", port},
                {"key_type", stored_type},
                {"stored_fingerprint", stored_fp}};
    }
    return {{"status", "unknown"}, {"hostname", host_key}, {"port", port}};
}

json Service::known_host_trust(const std::string& hostname, int port, const std::string& key_type,
                               const std::string& key_blob_b64, const std::string& fingerprint) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    const std::string host_key = lower(trim(hostname));
    const std::string type = trim(key_type);
    const std::string blob = trim(key_blob_b64);
    const std::string fp = trim(fingerprint);
    if (host_key.empty() || host_key.size() > 253 || port < 1 || port > 65535 || type.empty() || type.size() > 64 ||
        blob.empty() || blob.size() > 32768 || fp.empty() || fp.size() > 256) {
        throw Error("invalid_input", "known_hosts 记录参数无效", 400);
    }
    const int64_t now = now_ts();
    const std::string enc_host = db_encrypt_text(host_key, true);
    bool created = false;
    {
        Statement q(db_->raw(), "SELECT COUNT(*) FROM known_hosts WHERE hostname = ?1 AND port = ?2");
        q.bind(1, enc_host).bind(2, port);
        created = !q.step() || q.integer(0) == 0;
    }
    {
        // One trusted key per hostname+port; accepting a new key replaces the previous record (including key type changes).
        Statement del(db_->raw(), "DELETE FROM known_hosts WHERE hostname = ?1 AND port = ?2");
        del.bind(1, enc_host).bind(2, port);
        del.exec();
    }
    int64_t id = 0;
    {
        Statement ins(db_->raw(),
                      "INSERT INTO known_hosts(hostname, port, key_type, key_blob, fingerprint, added_at, updated_at) "
                      "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7)");
        ins.bind(1, enc_host).bind(2, port).bind(3, type).bind(4, blob).bind(5, fp).bind(6, now).bind(7, now);
        ins.exec();
        id = sqlite3_last_insert_rowid(db_->raw());
    }
    audit("ssh.host_key_trust", "known_host", id, host_key + ":" + std::to_string(port),
          std::string("信任主机密钥并保存到 Keybox known_hosts 数据库（") + type + "，" + fp + "）");
    return {{"trusted", true}, {"id", id}, {"hostname", host_key}, {"port", port}, {"key_type", type},
            {"fingerprint", fp}, {"created", created}};
}

json Service::list_known_hosts() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    json arr = json::array();
    Statement st(db_->raw(),
                 "SELECT id, hostname, port, key_type, key_blob, fingerprint, added_at, updated_at FROM known_hosts ORDER BY id ASC");
    while (st.step()) {
        arr.push_back({{"id", st.integer(0)},
                       {"hostname", db_decrypt_text(st.text(1))},
                       {"port", st.integer(2)},
                       {"key_type", st.text(3)},
                       {"key_blob", st.text(4)},
                       {"fingerprint", st.text(5)},
                       {"added_at", st.integer(6)},
                       {"updated_at", st.integer(7)}});
    }
    return {{"known_hosts", arr}, {"count", arr.size()}, {"now", now_ts()}};
}

json Service::delete_known_host(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    std::string hostname;
    int port = 0;
    std::string key_type;
    {
        Statement q(db_->raw(), "SELECT hostname, port, key_type FROM known_hosts WHERE id = ?1");
        q.bind(1, id);
        if (!q.step()) throw Error("not_found", "known_hosts 记录不存在", 404);
        hostname = db_decrypt_text(q.text(0));
        port = static_cast<int>(q.integer(1));
        key_type = q.text(2);
    }
    Statement del(db_->raw(), "DELETE FROM known_hosts WHERE id = ?1");
    del.bind(1, id);
    del.exec();
    audit("ssh.host_key_delete", "known_host", id, hostname + ":" + std::to_string(port),
          "删除 Keybox known_hosts 主机密钥记录（" + key_type + "）");
    return {{"deleted", true}, {"id", id}};
}

bool Service::ssh_takeover_enabled() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    return db_->get_meta("ssh_takeover_enabled").value_or("0") == "1";
}

json Service::ssh_takeover_apply(bool enable, const std::string& agent_socket_dir, std::vector<std::string>& warnings,
                                 std::vector<std::string>& removed_paths) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();

    std::vector<std::string> purge_identity_paths;
    if (enable) {
        std::vector<DeploymentRow> deps;
        {
            Statement st(db_->raw(), std::string("SELECT ") + kDeploymentCols + " FROM deployments ORDER BY id");
            while (st.step()) deps.push_back(read_deployment_row(*this, st));
        }
        for (const auto& dep : deps) {
            purge_identity_paths.push_back(dep.path);
            std::vector<std::string> dep_warnings;
            if (cleanup_deployment(dep, true, dep_warnings)) {
                removed_paths.push_back(dep.path);
            }
            for (const auto& w : dep_warnings) warnings.push_back(w);
        }
    }

    std::vector<HostRow> hosts;
    {
        Statement st(db_->raw(), std::string("SELECT ") + kHostCols + " FROM hosts ORDER BY id ASC");
        while (st.step()) hosts.push_back(read_host_row(*this, st));
    }
    std::vector<sshconfig::TakeoverHostIdentity> targets;
    for (const auto& h : hosts) {
        sshconfig::TakeoverHostIdentity t;
        t.host_id = h.id;
        t.name = h.name;
        t.hostname = h.hostname;
        t.port = h.port;
        t.username = h.username;
        t.ignore_known_hosts = h.ignore_known_hosts;
        if (h.auth_type == "password") {
            t.auth_type = "password";
        } else {
            t.auth_type = "key";
            t.agent_socket = sshtakeover::agent_socket_path(agent_socket_dir, h.id);
        }
        targets.push_back(std::move(t));
    }
    const std::string config_path = fsutil::join_path(options_.ssh_dir, "config");
    sshconfig::ConfigTakeoverResult res = sshconfig::apply_takeover_config(
        config_path, options_.ssh_dir, targets, purge_identity_paths, enable, fsutil::home_dir(), "");
    for (const auto& w : res.warnings) warnings.push_back(w);

    db_->set_meta("ssh_takeover_enabled", enable ? "1" : "0");
    json entries = json::array();
    for (const auto& e : res.entries) {
        entries.push_back({{"host_id", e.host_id}, {"host_name", e.host_name}, {"alias", e.alias}, {"action", e.action}});
    }
    std::string detail = enable ? "已启用系统 ssh 接管（配置仅包含非敏感路由与 Keybox agent 路径，已清理导出私钥）"
                                : "已停用系统 ssh 接管并移除 Keybox 配置指令";
    if (enable && !removed_paths.empty()) detail += "，已清理 " + std::to_string(removed_paths.size()) + " 个导出私钥文件";
    audit("ssh_takeover.apply", "ssh_takeover", std::nullopt, enable ? "启用" : "停用", detail);

    json out;
    out["enabled"] = enable;
    out["updated"] = res.updated;
    out["path"] = config_path;
    out["entries"] = entries;
    out["removed_paths"] = removed_paths;
    out["warnings"] = warnings;
    return out;
}

json Service::ssh_takeover_rebind(const std::string& agent_socket_dir) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    std::vector<HostRow> hosts;
    {
        Statement st(db_->raw(), std::string("SELECT ") + kHostCols + " FROM hosts ORDER BY id ASC");
        while (st.step()) hosts.push_back(read_host_row(*this, st));
    }
    std::vector<sshconfig::TakeoverHostIdentity> targets;
    for (const auto& h : hosts) {
        sshconfig::TakeoverHostIdentity t;
        t.host_id = h.id;
        t.name = h.name;
        t.hostname = h.hostname;
        t.port = h.port;
        t.username = h.username;
        t.ignore_known_hosts = h.ignore_known_hosts;
        if (h.auth_type == "password") {
            t.auth_type = "password";
        } else {
            t.auth_type = "key";
            t.agent_socket = sshtakeover::agent_socket_path(agent_socket_dir, h.id);
        }
        targets.push_back(std::move(t));
    }
    const std::string config_path = fsutil::join_path(options_.ssh_dir, "config");
    sshconfig::ConfigTakeoverResult res =
        sshconfig::apply_takeover_config(config_path, options_.ssh_dir, targets, {}, true, fsutil::home_dir(), "");
    json entries = json::array();
    for (const auto& e : res.entries) {
        entries.push_back({{"host_id", e.host_id}, {"host_name", e.host_name}, {"alias", e.alias}, {"action", e.action}});
    }
    json out;
    out["updated"] = res.updated;
    out["path"] = config_path;
    out["entries"] = entries;
    out["warnings"] = res.warnings;
    return out;
}

std::optional<SshTakeoverHostInfo> Service::ssh_takeover_host_info(int64_t host_id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    if (!unlocked_) return std::nullopt;
    try {
        enforce_lifecycle();
        HostRow host = load_host(host_id);
        SshTakeoverHostInfo info;
        info.id = host.id;
        info.name = host.name;
        info.hostname = host.hostname;
        info.port = host.port;
        info.username = host.username;
        info.auth_type = host.auth_type == "password" ? "password" : "key";
        if (info.auth_type == "key" && host.key_id) {
            KeyRow key = load_key(*host.key_id);
            if (key.status == "active") {
                std::istringstream iss(key.public_key);
                std::string ssh_type;
                std::string b64;
                if (iss >> ssh_type >> b64) {
                    try {
                        std::string blob = crypto::b64_decode(b64);
                        if (!blob.empty()) {
                            info.has_key = true;
                            info.key_name = key.name;
                            info.key_fingerprint = key.fingerprint;
                            info.public_blob = blob;
                            info.public_line = ssh_type + " " + b64;
                        }
                    } catch (const Error&) {
                    }
                }
            }
        }
        return info;
    } catch (const Error&) {
        return std::nullopt;
    }
}

std::string Service::ssh_takeover_sign(int64_t host_id, const std::string& key_blob, const std::string& data,
                                       uint32_t flags) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    HostRow host = load_host(host_id);
    if (host.auth_type != "key" || !host.key_id) {
        throw Error("credentials_missing", "主机「" + host.name + "」未配置密钥认证", 409);
    }
    KeyRow key = load_key(*host.key_id);
    if (key.status != "active") {
        throw Error("credentials_missing", "主机「" + host.name + "」绑定的密钥已失效", 409);
    }
    std::string expected_blob;
    {
        std::istringstream iss(key.public_key);
        std::string ssh_type;
        std::string b64;
        if (iss >> ssh_type >> b64) {
            try {
                expected_blob = crypto::b64_decode(b64);
            } catch (const Error&) {
            }
        }
    }
    if (expected_blob.empty() || !crypto::constant_time_equal(expected_blob, key_blob)) {
        throw Error("key_mismatch", "请求签名的公钥与主机绑定密钥不一致", 403);
    }
    auto material = open_key_material(key);
    ZeroString pem_guard{material.first};
    ZeroString pass_guard{material.second};
    std::string sig = sshkey::sign_ssh(material.first, material.second, data, flags);
    {
        Statement up(db_->raw(), "UPDATE keys SET last_used_at = ?1 WHERE id = ?2");
        up.bind(1, now_ts()).bind(2, key.id);
        up.exec();
    }
    audit("ssh_takeover.sign", "host", host.id, host.name,
          "系统 ssh 使用密钥「" + key.name + "」完成公钥签名（" + key.fingerprint + "）");
    return sig;
}

std::string Service::ssh_takeover_password(int64_t host_id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    HostRow host = load_host(host_id);
    if (host.auth_type != "password" || !host.password_enc) {
        throw Error("credentials_missing", "主机「" + host.name + "」未保存登录密码", 409);
    }
    return decrypt_blob(*host.password_enc);
}

namespace {

struct SqlEncCol {
    const char* table;
    const char* column;
    bool deterministic;
};

// Every user-data text column stored encrypted in SQLite. Deterministic columns are equality-indexed
// (fingerprint / hostname / deployment path / kubeconfig filename); the rest use random-nonce GCM.
const SqlEncCol kSqlEncCols[] = {
    {"keys", "type_id", false},
    {"keys", "private_blob", false},
    {"keys", "passphrase_enc", false},
    {"keys", "name", false},
    {"keys", "comment", false},
    {"keys", "public_key", false},
    {"keys", "fingerprint", true},
    {"keys", "notes", false},
    {"hosts", "password_enc", false},
    {"hosts", "sudo_password_enc", false},
    {"hosts", "name", true},
    {"hosts", "hostname", true},
    {"hosts", "username", true},
    {"hosts", "notes", false},
    {"hosts", "mac_address", true},
    {"hosts", "extra_ips", false},
    {"hosts", "address_probes", false},
    {"hosts", "address_jumps", false},
    {"hosts", "address_proxies", false},
    {"hosts", "address_ports", false},
    {"hosts", "last_probe_error", false},
    {"hosts", "last_probe_banner", false},
    {"known_hosts", "hostname", true},
    {"host_groups", "name", false},
    {"deployments", "path", true},
    {"deployments", "public_path", false},
    {"password_groups", "name", false},
    {"password_entries", "name", false},
    {"password_entries", "account", false},
    {"password_entries", "password_enc", false},
    {"password_entries", "url", false},
    {"password_entries", "category", false},
    {"password_entries", "notes", false},
    {"proxies", "name", false},
    {"proxies", "host", false},
    {"proxies", "username", false},
    {"proxies", "password_enc", false},
    {"port_forwards", "name", false},
    {"port_forwards", "remote_host", false},
    {"port_forwards", "creator_fingerprint_hash", false},
    {"kube_configs", "content_enc", false},
    {"kube_configs", "name", false},
    {"kube_configs", "filename", true},
    {"kube_configs", "current_context", false},
    {"kube_configs", "server", false},
    {"audit_log", "action", false},
    {"audit_log", "entity_type", false},
    {"audit_log", "subject", false},
    {"audit_log", "detail", false},
    {"ai_config", "base_url", false},
    {"ai_config", "api_key_enc", false},
    {"ai_config", "model", false},
    {"request_log", "source", false},
    {"request_log", "method", false},
    {"request_log", "path", false},
    {"request_log", "query", false},
    {"request_log", "operation", false},
    {"request_log", "client", false},
    {"request_log", "payload", false},
    {"request_log", "error_code", false},
    {"request_log", "error_message", false},
    {"mcp_grants", "token_hash", false},
    {"mcp_grants", "token_enc", false},
    {"mcp_grants", "client_name", false},
    {"mcp_grants", "client_version", false},
    {"mcp_grants", "scopes_json", false},
    {"mcp_grants", "commands_json", false},
    {"mcp_grants", "request_id", false},
    {"mcp_grants", "fingerprint_hash", false},
    {"mcp_auto_rules", "fingerprint_hash", false},
    {"mcp_auto_rules", "client_name", false},
    {"mcp_auto_rules", "client_version", false},
    {"mcp_auto_rules", "device_scope", false},
    {"mcp_auto_rules", "commands_json", false},
    {"mcp_auto_rules", "approval_key_hash", false},
};

// Re-encrypts selected columns from old_key to new_key, or (when only_plaintext) encrypts legacy plaintext
// values with the current key without touching already-sealed values.
void transform_sql_fields(Database& db, const crypto::Key256& old_key, const crypto::Key256& new_key,
                          bool only_plaintext) {
    for (const auto& c : kSqlEncCols) {
        const std::string select_sql = std::string("SELECT rowid, ") + c.column + " FROM " + c.table +
                                       " WHERE " + c.column + " IS NOT NULL";
        std::vector<std::pair<int64_t, std::string>> updates;
        {
            Statement sel(db.raw(), select_sql);
            while (sel.step()) {
                const int64_t rowid = sel.integer(0);
                const std::string stored = sel.text(1);
                if (stored.empty()) continue;
                const bool sealed = stored.rfind("v1:", 0) == 0 || stored.rfind("v1d:", 0) == 0;
                if (only_plaintext && sealed) continue;
                std::string plain;
                bool deterministic = c.deterministic;
                try {
                    if (stored.rfind("v1d:", 0) == 0) {
                        plain = crypto::unseal_deterministic(stored, old_key);
                        deterministic = true;
                    } else if (stored.rfind("v1:", 0) == 0) {
                        plain = crypto::unseal(stored, old_key);
                        deterministic = false;
                    } else {
                        plain = stored;
                    }
                    std::string out = deterministic ? crypto::seal_deterministic(plain, new_key) : crypto::seal(plain, new_key);
                    crypto::secure_zero(plain);
                    updates.emplace_back(rowid, std::move(out));
                } catch (const std::exception&) {
                    crypto::secure_zero(plain);
                    // Unreadable legacy/corrupt ciphertext is left untouched rather than overwritten.
                }
            }
        }
        if (updates.empty()) continue;
        const std::string update_sql = std::string("UPDATE ") + c.table + " SET " + c.column + " = ?1 WHERE rowid = ?2";
        for (const auto& u : updates) {
            Statement up(db.raw(), update_sql);
            up.bind(1, u.second).bind(2, u.first);
            up.exec();
        }
    }
}

void encrypt_legacy_sql_fields_locked(Database& db, const crypto::Key256& key) {
    try {
        Transaction tx(db);
        transform_sql_fields(db, key, key, true);
        tx.commit();
    } catch (...) {
    }
}

// One-time migration for vaults created by older pre-Keybox builds:
// - re-seal the legacy password verifier with the current marker,
// - re-encrypt deterministic columns with the current nonce domain so equality lookups work,
// - disable biometric unlock because its keychain service/identity changed (UI re-enables it on unlock).
bool migrate_legacy_keybox_vault_locked(Database& db, const crypto::Key256& key) {
    try {
        Transaction tx(db);
        transform_sql_fields(db, key, key, false);
        db.set_meta("vault_verifier", crypto::seal("keybox-vault-v1", key));
        db.set_meta("biometric_vault_enabled", "0");
        db.set_meta("biometric_vault_blob", "");
        db.set_meta("biometric_keychain_identity", "");
        tx.commit();
        return true;
    } catch (...) {
        return false;
    }
}

} // namespace

nlohmann::json Service::mcp_load_state() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    json grants = json::array();
    {
        Statement st(db_->raw(),
                     "SELECT id, token_hash, token_enc, client_name, client_version, scopes_json, commands_json, "
                     "duration_seconds, created_at, expires_at, last_used_at, request_id, auto_approved, fingerprint_hash FROM mcp_grants");
        while (st.step()) {
            try {
                json g;
                g["id"] = st.text(0);
                g["token_hash"] = db_decrypt_text(st.text(1));
                g["token"] = db_decrypt_text(st.text(2));
                g["client_name"] = db_decrypt_text(st.text(3));
                g["client_version"] = db_decrypt_text(st.text(4));
                const std::string scopes_json = db_decrypt_text(st.text(5));
                const std::string commands_json = db_decrypt_text(st.text(6));
                g["scopes"] = json::parse(scopes_json);
                g["commands"] = json::parse(commands_json);
                g["duration_seconds"] = st.integer(7);
                g["created_at"] = st.integer(8);
                g["expires_at"] = st.integer(9);
                g["last_used_at"] = st.is_null(10) ? json(nullptr) : json(st.integer(10));
                g["request_id"] = db_decrypt_text(st.text(11));
                g["auto_approved"] = st.integer(12) != 0;
                g["fingerprint_hash"] = db_decrypt_text(st.text(13));
                grants.push_back(std::move(g));
            } catch (const std::exception&) {
            }
        }
    }
    json rules = json::array();
    {
        Statement st(db_->raw(),
                     "SELECT id, fingerprint_hash, client_name, client_version, allow_low_risk, allow_high_risk, "
                     "device_scope, commands_json, approval_key_hash, created_at, expires_at FROM mcp_auto_rules");
        while (st.step()) {
            try {
                json r;
                r["id"] = st.text(0);
                r["fingerprint_hash"] = db_decrypt_text(st.text(1));
                r["client_name"] = db_decrypt_text(st.text(2));
                r["client_version"] = db_decrypt_text(st.text(3));
                r["allow_low_risk"] = st.integer(4) != 0;
                r["allow_high_risk"] = st.integer(5) != 0;
                try {
                    r["device_scope"] = json::parse(db_decrypt_text(st.text(6)));
                    if (!r["device_scope"].is_array()) r["device_scope"] = json::array();
                } catch (const std::exception&) {
                    r["device_scope"] = json::array();
                }
                try {
                    r["commands"] = json::parse(db_decrypt_text(st.text(7)));
                    if (!r["commands"].is_array()) r["commands"] = json::array();
                } catch (const std::exception&) {
                    r["commands"] = json::array();
                }
                r["approval_key_hash"] = db_decrypt_text(st.text(8));
                r["created_at"] = st.integer(9);
                r["expires_at"] = st.integer(10);
                rules.push_back(std::move(r));
            } catch (const std::exception&) {
            }
        }
    }
    return {{"grants", grants}, {"auto_rules", rules}};
}

std::string Service::mcp_encrypt_secret(const std::string& plaintext) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    return encrypt_blob(plaintext);
}

std::string Service::mcp_decrypt_secret(const std::string& sealed) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    return decrypt_blob(sealed);
}

void Service::mcp_persist_grant(const nlohmann::json& grant) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    Statement st(db_->raw(),
                 "INSERT OR REPLACE INTO mcp_grants(id, token_hash, token_enc, client_name, client_version, scopes_json, "
                 "commands_json, duration_seconds, created_at, expires_at, last_used_at, request_id, auto_approved, fingerprint_hash) "
                 "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14)");
    st.bind(1, grant.value("id", ""));
    st.bind(2, db_encrypt_text(grant.value("token_hash", ""), false));
    std::string token_enc = grant.value("token_enc", "");
    if (!token_enc.empty() && token_enc.rfind("v1:", 0) != 0 && token_enc.rfind("v1d:", 0) != 0) {
        token_enc = encrypt_blob(token_enc);
    }
    st.bind(3, token_enc);
    st.bind(4, db_encrypt_text(grant.value("client_name", ""), false));
    st.bind(5, db_encrypt_text(grant.value("client_version", ""), false));
    st.bind(6, db_encrypt_text(grant.value("scopes", json::array()).dump(), false));
    st.bind(7, db_encrypt_text(grant.value("commands", json::array()).dump(), false));
    st.bind(8, grant.value("duration_seconds", 0LL));
    st.bind(9, grant.value("created_at", 0LL));
    st.bind(10, grant.value("expires_at", 0LL));
    if (grant.contains("last_used_at") && !grant["last_used_at"].is_null() && grant["last_used_at"].is_number_integer()) {
        st.bind(11, grant["last_used_at"].get<int64_t>());
    } else {
        st.bind_null(11);
    }
    st.bind(12, db_encrypt_text(grant.value("request_id", ""), false));
    st.bind(13, grant.value("auto_approved", false) ? 1 : 0);
    st.bind(14, db_encrypt_text(grant.value("fingerprint_hash", ""), false));
    st.exec();
}

void Service::mcp_persist_auto_rule(const nlohmann::json& rule) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    Statement st(db_->raw(),
                 "INSERT OR REPLACE INTO mcp_auto_rules(id, fingerprint_hash, client_name, client_version, "
                 "allow_low_risk, allow_high_risk, device_scope, commands_json, approval_key_hash, created_at, expires_at) "
                 "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11)");
    st.bind(1, rule.value("id", ""));
    st.bind(2, db_encrypt_text(rule.value("fingerprint_hash", ""), false));
    st.bind(3, db_encrypt_text(rule.value("client_name", ""), false));
    st.bind(4, db_encrypt_text(rule.value("client_version", ""), false));
    st.bind(5, rule.value("allow_low_risk", true) ? 1 : 0);
    st.bind(6, rule.value("allow_high_risk", false) ? 1 : 0);
    st.bind(7, db_encrypt_text(rule.contains("device_scope") ? rule["device_scope"].dump() : "[]", false));
    st.bind(8, db_encrypt_text(rule.contains("commands") ? rule["commands"].dump() : "[]", false));
    st.bind(9, db_encrypt_text(rule.value("approval_key_hash", ""), false));
    st.bind(10, rule.value("created_at", 0LL));
    st.bind(11, rule.value("expires_at", 0LL));
    st.exec();
}

void Service::mcp_delete_grant_row(const std::string& id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    Statement st(db_->raw(), "DELETE FROM mcp_grants WHERE id = ?1");
    st.bind(1, id);
    st.exec();
}

void Service::mcp_delete_auto_rule_row(const std::string& id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    Statement st(db_->raw(), "DELETE FROM mcp_auto_rules WHERE id = ?1");
    st.bind(1, id);
    st.exec();
}

void Service::mcp_touch_grant_row(const std::string& id, int64_t last_used_at) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    if (!unlocked_) return;
    Statement st(db_->raw(), "UPDATE mcp_grants SET last_used_at = ?1 WHERE id = ?2");
    st.bind(1, last_used_at).bind(2, id);
    st.exec();
}

void Service::mcp_clear_persisted() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    Transaction tx(*db_);
    db_->exec("DELETE FROM mcp_grants;");
    db_->exec("DELETE FROM mcp_auto_rules;");
    tx.commit();
}

json Service::status() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    json j;
    j["version"] = "1.0.0";
    j["initialized"] = db_->get_meta("vault_salt").has_value();
    j["unlocked"] = unlocked_;
    j["ui_locked"] = unlocked_ && ui_locked_;
    j["auto_lock_seconds"] = read_auto_lock_seconds(*db_);
    j["host_probe_interval_seconds"] = options_.host_probe_interval_ms / 1000;
    j["host_probe_enabled"] = unlocked_ && host_probe_enabled_locked();
    const bool biometric_available = platform_auth::biometric_available();
    const std::string current_identity = platform_auth::vault_keychain_code_identity();
    const bool biometric_identity_matches =
        current_identity.empty() ||
        db_->get_meta("biometric_keychain_identity").value_or("") == current_identity;
    j["biometric_available"] = biometric_available;
    j["biometric_vault_enabled"] = biometric_available && biometric_identity_matches &&
                                   db_->get_meta("biometric_vault_enabled").value_or("0") == "1" &&
                                   !db_->get_meta("biometric_vault_blob").value_or("").empty();
    j["ssh_dir"] = options_.ssh_dir;
    j["kube_dir"] = options_.kube_dir;
    j["data_dir"] = options_.data_dir;
    j["ssh_takeover_enabled"] = db_->get_meta("ssh_takeover_enabled").value_or("0") == "1";
    j["now"] = now_ts();
    Statement st(db_->raw(),
                 "SELECT (SELECT COUNT(*) FROM keys), "
                 "(SELECT COUNT(*) FROM keys WHERE status = 'active'), "
                 "(SELECT COUNT(*) FROM keys WHERE status = 'active' AND is_ephemeral = 1), "
                 "(SELECT COUNT(*) FROM hosts), (SELECT COUNT(*) FROM deployments)");
    if (st.step()) {
        j["counts"] = {{"keys", st.integer(0)},
                       {"active_keys", st.integer(1)},
                       {"ephemeral_active", st.integer(2)},
                       {"hosts", st.integer(3)},
                       {"deployments", st.integer(4)}};
    }
    return j;
}

json Service::setup_vault(const std::string& password) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    if (db_->get_meta("vault_salt").has_value()) {
        throw Error("already_initialized", "主密码已设置，请直接解锁", 409);
    }
    validate_master_password(password, "主密码");

    uint64_t scrypt_n = 0, scrypt_r = 8, scrypt_p = 1;
    choose_scrypt_params(options_.kdf_iterations, scrypt_n, scrypt_r, scrypt_p);
    std::string salt = crypto::random_bytes(16);
    crypto::Key256 key = crypto::derive_key_scrypt(password, salt, scrypt_n, scrypt_r, scrypt_p);
    std::string verifier = crypto::seal("keybox-vault-v1", key);
    {
        Transaction tx(*db_);
        db_->set_meta("schema_version", "2");
        write_scrypt_meta(*db_, crypto::b64_encode(salt), verifier, scrypt_n, scrypt_r, scrypt_p,
                          options_.kdf_iterations);
        db_->set_meta("vault_created_at", std::to_string(now_ts()));
        db_->set_meta("biometric_vault_enabled", "0");
        db_->set_meta("biometric_vault_blob", "");
        db_->set_meta("biometric_keychain_identity", "");
        clear_unlock_failures(*db_);
        tx.commit();
    }
    crypto::secure_zero(salt);
    crypto::secure_zero(vault_key_.data(), vault_key_.size());
    vault_key_ = key;
    crypto::secure_zero(key.data(), key.size());
    unlocked_ = true;
    ui_locked_ = false;
    encrypt_legacy_sql_fields_locked(*db_, vault_key_);
    flush_pending_request_logs_locked();
    migrate_manual_connect_history_locked();
    audit("vault.setup", "vault", std::nullopt, "主密码", "已设置主密码并初始化保险库");
    return status();
}

json Service::unlock_vault(const std::string& password) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    auto verifier = db_->get_meta("vault_verifier");
    if (!verifier) {
        if (!db_->get_meta("vault_salt")) throw Error("not_initialized", "尚未设置主密码", 409);
        throw Error("vault_corrupt", "保险库元数据不完整", 500);
    }
    wait_unlock_backoff(*db_);
    const VaultKdfMeta kdf = read_vault_kdf_meta(*db_, options_.kdf_iterations);
    crypto::Key256 key = derive_vault_key(password, kdf);
    bool legacy_check = false;
    bool ok = verify_vault_verifier(*verifier, key, &legacy_check);
    if (!ok) {
        crypto::secure_zero(key.data(), key.size());
        record_failed_unlock(*db_);
        throw Error("bad_password", "主密码错误", 401);
    }

    std::string audit_detail = "保险库已解锁";
    if (!kdf.scrypt) {
        // Legacy PBKDF2 vault: transparently upgrade to memory-hard scrypt and re-encrypt all fields.
        try {
            uint64_t new_n = 0, new_r = 8, new_p = 1;
            choose_scrypt_params(options_.kdf_iterations, new_n, new_r, new_p);
            std::string new_salt = crypto::random_bytes(16);
            crypto::Key256 new_key = crypto::derive_key_scrypt(password, new_salt, new_n, new_r, new_p);
            std::string new_verifier = crypto::seal("keybox-vault-v1", new_key);
            {
                Transaction tx(*db_);
                transform_sql_fields(*db_, key, new_key, false);
                write_scrypt_meta(*db_, crypto::b64_encode(new_salt), new_verifier, new_n, new_r, new_p,
                                  options_.kdf_iterations);
                db_->set_meta("biometric_vault_enabled", "0");
                db_->set_meta("biometric_vault_blob", "");
                db_->set_meta("biometric_keychain_identity", "");
                tx.commit();
            }
            crypto::secure_zero(new_salt.data(), new_salt.size());
            crypto::secure_zero(key.data(), key.size());
            key = new_key;
            crypto::secure_zero(new_key.data(), new_key.size());
            audit_detail = "保险库已解锁（主密码 KDF 已从 PBKDF2 升级为 scrypt，Touch ID 需重新启用）";
            legacy_check = false;
        } catch (...) {
            // Keep using the legacy key if an in-place upgrade fails; unlock still succeeds.
        }
    }
    if (legacy_check) {
        if (migrate_legacy_keybox_vault_locked(*db_, key)) {
            audit_detail += "；已迁移旧版保险库加密格式";
        } else {
            audit_detail += "；旧版保险库格式迁移将在下次解锁重试";
        }
    }

    clear_unlock_failures(*db_);
    crypto::secure_zero(vault_key_.data(), vault_key_.size());
    vault_key_ = key;
    crypto::secure_zero(key.data(), key.size());
    unlocked_ = true;
    ui_locked_ = false;
    encrypt_legacy_sql_fields_locked(*db_, vault_key_);
    if (refresh_biometric_keychain_locked()) {
        audit_detail += "；已按当前应用签名刷新 Touch ID 钥匙串授权";
    }
    flush_pending_request_logs_locked();
    migrate_manual_connect_history_locked();
    audit("vault.unlock", "vault", std::nullopt, "主密码", audit_detail);
    return status();
}

json Service::unlock_vault_biometric(const std::string& attestation) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    auto salt_b64 = db_->get_meta("vault_salt");
    if (!salt_b64) throw Error("not_initialized", "尚未设置主密码", 409);
    if (unlocked_) throw Error("invalid_state", "保险库已解锁，无需指纹解锁", 409);
    auto verifier = db_->get_meta("vault_verifier");
    if (!verifier) throw Error("vault_corrupt", "保险库元数据不完整", 500);
    if (!platform_auth::biometric_available()) {
        throw Error("biometric_unavailable", "当前设备不支持或未启用 macOS Touch ID 指纹解锁", 409);
    }
    const std::string blob = db_->get_meta("biometric_vault_blob").value_or("");
    if (db_->get_meta("biometric_vault_enabled").value_or("0") != "1" || blob.empty()) {
        throw Error("biometric_vault_not_enabled", "尚未启用 Touch ID 解锁保险库，请先使用主密码解锁一次", 409);
    }
    const std::string account = biometric_keychain_account();
    const std::string current_identity = platform_auth::vault_keychain_code_identity();
    if (!current_identity.empty() &&
        db_->get_meta("biometric_keychain_identity").value_or("") != current_identity) {
        throw Error("biometric_failed", "应用已更新，请先使用主密码解锁一次以刷新 Touch ID 授权", 401);
    }
    auto clear_biometric_locked = [&]() {
        db_->set_meta("biometric_vault_enabled", "0");
        db_->set_meta("biometric_vault_blob", "");
        db_->set_meta("biometric_keychain_identity", "");
    };

    if (!attestation.empty()) {
        std::string attestation_error;
        if (!platform_auth::consume_biometric_attestation(attestation, attestation_error)) {
            throw Error("biometric_failed", attestation_error, 401);
        }
    } else {
        auto auth = platform_auth::authenticate_biometric("使用 Touch ID 解锁 Keybox 保险库");
        if (!auth.ok) {
            if (auth.cancelled) throw Error("biometric_cancelled", "已取消指纹验证", 401);
            throw Error("biometric_failed", auth.error.empty() ? "指纹验证失败，请重试" : "指纹验证失败：" + auth.error, 401);
        }
    }

    std::string wrapper;
    bool not_found = false;
    std::string key_err;
    const bool loaded = platform_auth::vault_keychain_load(biometric_keychain_path(), account, wrapper, not_found, key_err);
    if (!loaded) {
        crypto::secure_zero(wrapper);
        if (not_found) {
            // Keep the wrapped blob so the next master-password unlock can migrate it into the
            // app-local Touch ID keychain without another login-keychain password prompt.
            throw Error("biometric_failed", "Touch ID 钥匙串已升级，请先使用主密码解锁一次完成迁移", 401);
        }
        throw Error("biometric_failed", key_err.empty() ? "无法读取独立钥匙串中的指纹解锁密钥，请重试" : key_err, 401);
    }
    if (wrapper.size() != 32) {
        crypto::secure_zero(wrapper);
        clear_biometric_locked();
        throw Error("biometric_failed", "指纹解锁密钥无效，请使用主密码解锁后重新启用", 401);
    }
    crypto::Key256 wrap_key{};
    std::memcpy(wrap_key.data(), wrapper.data(), wrap_key.size());
    crypto::secure_zero(wrapper);
    std::string raw_vault_key;
    try {
        raw_vault_key = crypto::unseal(blob, wrap_key);
    } catch (const Error&) {
        crypto::secure_zero(raw_vault_key);
        crypto::secure_zero(wrap_key.data(), wrap_key.size());
        clear_biometric_locked();
        throw Error("biometric_failed", "已保存的指纹解锁密钥与当前保险库不匹配，请使用主密码解锁后重新启用", 401);
    }
    crypto::secure_zero(wrap_key.data(), wrap_key.size());
    if (raw_vault_key.size() != 32) {
        crypto::secure_zero(raw_vault_key);
        clear_biometric_locked();
        throw Error("biometric_failed", "已保存的指纹解锁密钥无效，请使用主密码解锁后重新启用", 401);
    }
    crypto::Key256 candidate{};
    std::memcpy(candidate.data(), raw_vault_key.data(), candidate.size());
    crypto::secure_zero(raw_vault_key);
    bool legacy_check = false;
    bool valid = verify_vault_verifier(*verifier, candidate, &legacy_check);
    if (!valid) {
        crypto::secure_zero(candidate.data(), candidate.size());
        clear_biometric_locked();
        throw Error("biometric_failed", "已保存的指纹解锁密钥与当前保险库不匹配，请使用主密码解锁后重新启用", 401);
    }
    if (legacy_check) migrate_legacy_keybox_vault_locked(*db_, candidate);
    crypto::secure_zero(vault_key_.data(), vault_key_.size());
    vault_key_ = candidate;
    crypto::secure_zero(candidate.data(), candidate.size());
    unlocked_ = true;
    ui_locked_ = false;
    clear_unlock_failures(*db_);
    encrypt_legacy_sql_fields_locked(*db_, vault_key_);
    flush_pending_request_logs_locked();
    migrate_manual_connect_history_locked();
    audit("vault.unlock", "vault", std::nullopt, "Touch ID", "通过 macOS 指纹解锁保险库");
    return status();
}

json Service::vault_biometric_enable() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    if (!platform_auth::biometric_available()) {
        throw Error("biometric_unavailable", "当前设备不支持或未启用 macOS Touch ID 指纹解锁", 409);
    }
    std::string wrapper = crypto::random_bytes(32);
    std::string raw_vault_key(reinterpret_cast<const char*>(vault_key_.data()), vault_key_.size());
    crypto::Key256 wrap_key{};
    std::memcpy(wrap_key.data(), wrapper.data(), wrap_key.size());
    const std::string blob = crypto::seal(raw_vault_key, wrap_key);
    crypto::secure_zero(raw_vault_key);
    crypto::secure_zero(wrap_key.data(), wrap_key.size());
    std::string err;
    const bool ok = platform_auth::vault_keychain_store(biometric_keychain_path(), biometric_keychain_account(), wrapper, err);
    crypto::secure_zero(wrapper);
    if (!ok) {
        throw Error("biometric_failed", err.empty() ? "无法启用 Touch ID 解锁保险库" : err, 500);
    }
    db_->set_meta("biometric_vault_blob", blob);
    db_->set_meta("biometric_keychain_identity", platform_auth::vault_keychain_code_identity());
    db_->set_meta("biometric_vault_enabled", "1");
    audit("vault.biometric_enabled", "vault", std::nullopt, "Touch ID",
          "已启用 Touch ID 指纹解锁保险库（保险库密钥经包装后保存，包装密钥保存在本机钥匙串）");
    return status();
}

json Service::vault_biometric_disable() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    std::string err;
    if (!platform_auth::vault_keychain_delete(biometric_keychain_path(), biometric_keychain_account(), err)) {
        throw Error("biometric_failed", err.empty() ? "无法停用 Touch ID 解锁保险库" : err, 500);
    }
    db_->set_meta("biometric_vault_blob", "");
    db_->set_meta("biometric_vault_enabled", "0");
    db_->set_meta("biometric_keychain_identity", "");
    audit("vault.biometric_disabled", "vault", std::nullopt, "Touch ID", "已停用 Touch ID 指纹解锁保险库并删除钥匙串中的包装密钥");
    return status();
}

json Service::lock_vault() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    if (unlocked_) {
        audit("vault.lock", "vault", std::nullopt, "主密码", "保险库已锁定");
        crypto::secure_zero(vault_key_.data(), vault_key_.size());
        vault_key_.fill(0);
        unlocked_ = false;
    }
    host_merge_requests_.clear();
    dismissed_host_merges_.clear();
    ui_locked_ = false;
    return status();
}

bool Service::is_ui_locked() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    return unlocked_ && ui_locked_;
}

json Service::lock_ui() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    if (!ui_locked_) {
        ui_locked_ = true;
        audit("ui.lock", "ui", std::nullopt, "主界面",
              "主界面已锁定（保险库保持解锁，已授权的 MCP 调用保持运行；新的 MCP 授权需解锁后处理）");
    }
    return status();
}

json Service::unlock_ui(const std::string& password) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    if (!ui_locked_) return status();
    if (password.empty()) invalid("请输入主密码");
    auto verifier = db_->get_meta("vault_verifier");
    if (!verifier || !db_->get_meta("vault_salt")) throw Error("vault_corrupt", "保险库元数据不完整", 500);
    wait_unlock_backoff(*db_);
    const VaultKdfMeta kdf = read_vault_kdf_meta(*db_, options_.kdf_iterations);
    crypto::Key256 key = derive_vault_key(password, kdf);
    bool ok = verify_vault_verifier(*verifier, key);
    crypto::secure_zero(key.data(), key.size());
    if (!ok) {
        record_failed_unlock(*db_);
        throw Error("bad_password", "主密码错误", 401);
    }
    clear_unlock_failures(*db_);
    ui_locked_ = false;
    audit("ui.unlock", "ui", std::nullopt, "主界面", "通过主密码解锁主界面");
    return status();
}

json Service::unlock_ui_biometric(const std::string& attestation) {
    {
        std::lock_guard<std::recursive_mutex> lk(mu_);
        require_unlocked();
        if (!ui_locked_) throw Error("invalid_state", "主界面未锁定，无需解锁", 409);
        if (!platform_auth::biometric_available()) {
            throw Error("biometric_unavailable", "当前设备不支持或未启用 macOS Touch ID 指纹解锁", 409);
        }
    }
    if (!attestation.empty()) {
        std::string attestation_error;
        if (!platform_auth::consume_biometric_attestation(attestation, attestation_error)) {
            throw Error("biometric_failed", attestation_error, 401);
        }
    } else {
        auto result = platform_auth::authenticate_biometric("解锁 Keybox 主界面");
        if (!result.ok) {
            if (result.cancelled) throw Error("biometric_cancelled", "已取消指纹验证", 401);
            throw Error("biometric_failed", "指纹验证失败：" + (result.error.empty() ? std::string("未通过验证") : result.error), 401);
        }
    }
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    if (ui_locked_) {
        ui_locked_ = false;
        audit("ui.unlock", "ui", std::nullopt, "主界面", "通过 macOS 指纹解锁主界面");
    }
    return status();
}

json Service::set_auto_lock_seconds(const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    if (!params.contains("auto_lock_seconds") || !params["auto_lock_seconds"].is_number_integer()) {
        invalid("缺少整数参数 auto_lock_seconds（0 表示关闭，1–86400 秒）");
    }
    const int64_t seconds = params["auto_lock_seconds"].get<int64_t>();
    if (seconds != 0 && (seconds < 1 || seconds > kMaxAutoLockSeconds)) {
        invalid("自动锁定时间需为 0（关闭）或 1–86400 秒");
    }
    db_->set_meta("auto_lock_seconds", std::to_string(seconds));
    std::string label = seconds == 0 ? "关闭" : (std::to_string(seconds) + " 秒");
    audit("ui.settings", "ui", std::nullopt, "主界面", "设置自动锁定主界面时间：" + label);
    return status();
}

json Service::get_host_probe_settings() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    const bool persisted = db_->get_meta("host_probe_enabled").value_or("1") != "0";
    const bool configured = options_.host_probe_interval_ms > 0;
    json out;
    out["enabled"] = persisted;
    out["active"] = persisted && configured;
    out["disabled_by_cli"] = !configured;
    out["interval_seconds"] = options_.host_probe_interval_ms / 1000;
    out["single_threaded"] = true;
    return out;
}

json Service::set_host_probe_settings(const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object() || !params.contains("enabled") || !params["enabled"].is_boolean()) {
        invalid("缺少布尔参数 enabled");
    }
    const bool enabled = params["enabled"].get<bool>();
    if (enabled && options_.host_probe_interval_ms == 0) {
        throw Error("invalid_state", "启动参数 --probe-interval 0 已禁用后台扫描，无法在设置中开启", 409);
    }
    const bool was = db_->get_meta("host_probe_enabled").value_or("1") != "0";
    db_->set_meta("host_probe_enabled", enabled ? "1" : "0");
    if (enabled && !was) next_host_probe_at_ = std::chrono::steady_clock::now();
    if (enabled != was) {
        audit("settings.host_probe_update", "settings", std::nullopt, "主机在线状态扫描",
              enabled ? "开启后台定时扫描主机在线状态（单线程顺序扫描）" : "关闭后台定时扫描主机在线状态");
    }
    return get_host_probe_settings();
}

json Service::get_network_settings() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    const int64_t gid = read_global_jump_host_id(*db_);
    json out;
    out["global_jump_host_id"] = gid > 0 ? json(gid) : json(nullptr);
    out["global_jump_host"] = nullptr;
    if (gid > 0) {
        try {
            HostRow h = load_host(gid);
            out["global_jump_host"] = {{"id", h.id},
                                       {"name", h.name},
                                       {"hostname", h.hostname},
                                       {"port", h.port},
                                       {"username", h.username},
                                       {"is_jump", h.is_jump}};
        } catch (const Error&) {
            out["global_jump_host"] = nullptr;
        }
    }
    out["skip_proxy_for_local_network"] = read_skip_proxy_for_local_network(*db_);
    const bool use_system_proxy = read_use_system_proxy(*db_);
    const ProxySettings detected_proxy = detect_system_proxy();
    out["use_system_proxy"] = use_system_proxy;
    out["system_proxy"] = {{"enabled", use_system_proxy},
                           {"detected", detected_proxy.endpoint.valid()},
                           {"type", detected_proxy.endpoint.type_label()},
                           {"host", detected_proxy.endpoint.host},
                           {"port", detected_proxy.endpoint.port}};
    json nets = json::array();
    json addresses = json::array();
    for (const auto& net : local_ipv4_networks()) {
        nets.push_back({{"interface", net.interface_name},
                        {"address", net.address},
                        {"netmask", net.netmask},
                        {"cidr", net.cidr}});
        addresses.push_back(net.address);
    }
    out["local_networks"] = std::move(nets);
    out["local_addresses"] = std::move(addresses);
    out["now"] = now_ts();
    return out;
}

json Service::set_network_settings(const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    if (!params.contains("global_jump_host_id") && !params.contains("skip_proxy_for_local_network") &&
        !params.contains("use_system_proxy")) {
        invalid("至少需要提供 global_jump_host_id、skip_proxy_for_local_network 或 use_system_proxy");
    }
    const bool old_skip = read_skip_proxy_for_local_network(*db_);
    const bool old_use_proxy = read_use_system_proxy(*db_);
    const int64_t old_gid = read_global_jump_host_id(*db_);
    int64_t new_gid = old_gid;
    bool new_skip = old_skip;
    bool new_use_proxy = old_use_proxy;
    std::string jump_name;
    if (params.contains("global_jump_host_id")) {
        auto gid = optional_int(params, "global_jump_host_id");
        if (gid && *gid < 0) invalid("全局跳板机参数无效");
        if (gid && *gid > 0) {
            HostRow h = load_host(*gid);
            if (!h.is_jump) {
                throw Error("invalid_jump", "所选主机「" + h.name + "」尚未设为跳板机，请先开启它的跳板机角色", 409);
            }
            new_gid = *gid;
            jump_name = h.name;
        } else {
            new_gid = 0;
        }
    }
    if (params.contains("skip_proxy_for_local_network")) {
        if (!params["skip_proxy_for_local_network"].is_boolean()) {
            invalid("skip_proxy_for_local_network 必须为布尔值");
        }
        new_skip = params["skip_proxy_for_local_network"].get<bool>();
    }
    if (params.contains("use_system_proxy")) {
        if (!params["use_system_proxy"].is_boolean()) {
            invalid("use_system_proxy 必须为布尔值");
        }
        new_use_proxy = params["use_system_proxy"].get<bool>();
    }
    if (new_gid != old_gid) {
        if (new_gid > 0) db_->set_meta("global_jump_host_id", std::to_string(new_gid));
        else db_->set_meta("global_jump_host_id", "");
    }
    if (new_skip != old_skip) {
        db_->set_meta("skip_proxy_for_local_network", new_skip ? "1" : "0");
    }
    if (new_use_proxy != old_use_proxy) {
        db_->set_meta("use_system_proxy", new_use_proxy ? "1" : "0");
    }
    if (new_gid != old_gid || new_skip != old_skip || new_use_proxy != old_use_proxy) {
        std::string detail = "更新网络与全局跳板机设置：";
        if (new_gid != old_gid) {
            if (new_gid > 0) detail += "全局跳板机=" + (jump_name.empty() ? load_host(new_gid).name : jump_name);
            else detail += "清除全局跳板机";
            detail += "；";
        }
        if (new_skip != old_skip) detail += std::string("内网设备跳过代理=") + (new_skip ? "开启" : "关闭") + "；";
        if (new_use_proxy != old_use_proxy) {
            detail += std::string("使用系统代理=") + (new_use_proxy ? "开启" : "关闭") + "；";
        }
        if (detail.size() >= 3 && detail.compare(detail.size() - 3, 3, "；") == 0) detail.erase(detail.size() - 3);
        audit("settings.network_update", "settings", std::nullopt, "网络设置", detail);
    }
    return get_network_settings();
}

namespace {
std::string normalize_proxy_type(const std::string& raw, bool validate_only = false) {
    std::string value = lower(trim(raw));
    if (value == "socks5" || value == "socks5h" || value == "socks") return "socks5";
    if (value == "socks4") return "socks4";
    if (value == "socks4a") return "socks4a";
    if (value == "http" || value == "https" || value == "http-connect" || value == "https-connect") return "http";
    if (!validate_only) invalid("代理协议必须为 http / socks5 / socks4 / socks4a");
    return {};
}

void validate_proxy_text_field(const std::string& value, const char* label, size_t max_len) {
    if (value.size() > max_len) invalid(std::string(label) + "过长（最多 " + std::to_string(max_len) + " 个字符）");
    if (value.find('\n') != std::string::npos || value.find('\r') != std::string::npos ||
        value.find('\0') != std::string::npos) {
        invalid(std::string(label) + "不能包含换行或控制字符");
    }
}
} // namespace

ProxyRow Service::load_proxy(int64_t id) {
    Statement st(db_->raw(),
                 "SELECT id, name, type, host, port, username, password_enc, created_at, updated_at FROM proxies WHERE id = ?1");
    st.bind(1, id);
    if (!st.step()) throw Error("not_found", "代理不存在", 404);
    ProxyRow row;
    row.id = st.integer(0);
    row.name = db_decrypt_text(st.text(1));
    row.type = st.text(2);
    row.host = db_decrypt_text(st.text(3));
    row.port = static_cast<int>(st.integer(4));
    row.username = db_decrypt_text(st.text(5));
    row.password_enc = st.text(6);
    row.created_at = st.integer(7);
    row.updated_at = st.integer(8);
    return row;
}

json Service::proxy_to_json(const ProxyRow& proxy) {
    return {{"id", proxy.id},
            {"name", proxy.name},
            {"type", proxy.type},
            {"host", proxy.host},
            {"port", proxy.port},
            {"username", proxy.username},
            {"has_password", !proxy.password_enc.empty()},
            {"created_at", proxy.created_at},
            {"updated_at", proxy.updated_at}};
}

ProxyEndpoint Service::proxy_endpoint_from_row(const ProxyRow& proxy) {
    ProxyEndpoint ep;
    if (proxy.type == "socks5") ep.type = ProxyType::Socks5;
    else if (proxy.type == "socks4") ep.type = ProxyType::Socks4;
    else if (proxy.type == "socks4a") ep.type = ProxyType::Socks4a;
    else if (proxy.type == "http") ep.type = ProxyType::HttpConnect;
    else ep.type = ProxyType::None;
    ep.host = proxy.host;
    ep.port = proxy.port;
    ep.username = proxy.username;
    if (!proxy.password_enc.empty()) {
        try {
            ep.password = db_decrypt_text(proxy.password_enc);
        } catch (...) {
            ep.password.clear();
        }
    }
    return ep;
}

json Service::list_proxies() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    json arr = json::array();
    Statement st(db_->raw(), "SELECT id FROM proxies ORDER BY id ASC");
    std::vector<int64_t> ids;
    while (st.step()) ids.push_back(st.integer(0));
    for (int64_t id : ids) arr.push_back(proxy_to_json(load_proxy(id)));
    return {{"proxies", arr}, {"count", arr.size()}, {"now", now_ts()}};
}

json Service::create_proxy(const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    const std::string name = trim(require_string(params, "name"));
    if (name.empty() || name.size() > 80) invalid("代理名称长度需在 1 到 80 个字符之间");
    const std::string type = normalize_proxy_type(require_string(params, "type"));
    const std::string host_raw = trim(require_string(params, "host"));
    if (host_raw.empty()) invalid("请填写代理服务器地址");
    const std::string host = validate_host_address_value(host_raw, "代理服务器地址");
    auto port_opt = optional_int(params, "port");
    if (!port_opt || *port_opt < 1 || *port_opt > 65535) invalid("代理端口需为 1 到 65535 之间的整数");
    std::string username = optional_string(params, "username").value_or("");
    username = trim(username);
    validate_proxy_text_field(username, "代理用户名", 200);
    std::string password = optional_string(params, "password").value_or("");
    validate_proxy_text_field(password, "代理密码", 1024);
    for (const auto& row : [&] {
             json list = list_proxies()["proxies"];
             std::vector<ProxyRow> rows;
             for (const auto& p : list) rows.push_back(load_proxy(p["id"].get<int64_t>()));
             return rows;
         }()) {
        if (lower(row.name) == lower(name)) throw Error("proxy_exists", "已存在同名代理「" + name + "」", 409);
    }
    const int64_t now = now_ts();
    Statement ins(db_->raw(),
                  "INSERT INTO proxies(name, type, host, port, username, password_enc, created_at, updated_at) "
                  "VALUES(?1,?2,?3,?4,?5,?6,?7,?8)");
    ins.bind(1, db_encrypt_text(name, false))
        .bind(2, type)
        .bind(3, db_encrypt_text(host, false))
        .bind(4, *port_opt)
        .bind(5, db_encrypt_text(username, false))
        .bind(6, password.empty() ? std::string() : db_encrypt_text(password, false))
        .bind(7, now)
        .bind(8, now);
    ins.exec();
    const int64_t id = sqlite3_last_insert_rowid(db_->raw());
    audit("proxy.create", "proxy", id, name,
          "新增代理「" + name + "」（" + type + " " + host + ":" + std::to_string(*port_opt) + "）");
    return {{"proxy", proxy_to_json(load_proxy(id))}};
}

json Service::update_proxy(int64_t id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    ProxyRow current = load_proxy(id);
    std::string name = current.name;
    std::string type = current.type;
    std::string host = current.host;
    int port = current.port;
    std::string username = current.username;
    std::string password_enc = current.password_enc;
    if (params.contains("name") && !params["name"].is_null()) {
        name = trim(require_string(params, "name"));
        if (name.empty() || name.size() > 80) invalid("代理名称长度需在 1 到 80 个字符之间");
    }
    if (params.contains("type") && !params["type"].is_null()) type = normalize_proxy_type(require_string(params, "type"));
    if (params.contains("host") && !params["host"].is_null()) host = validate_host_address_value(trim(require_string(params, "host")), "代理服务器地址");
    if (params.contains("port") && !params["port"].is_null()) {
        auto p = optional_int(params, "port");
        if (!p || *p < 1 || *p > 65535) invalid("代理端口需为 1 到 65535 之间的整数");
        port = static_cast<int>(*p);
    }
    if (params.contains("username") && !params["username"].is_null()) {
        username = trim(require_string(params, "username"));
        validate_proxy_text_field(username, "代理用户名", 200);
    }
    if (params.contains("password") && !params["password"].is_null()) {
        const std::string pwd = require_string(params, "password");
        validate_proxy_text_field(pwd, "代理密码", 1024);
        if (!pwd.empty()) password_enc = db_encrypt_text(pwd, false);
    }
    const int64_t proxy_id = id;
    {
        Statement check(db_->raw(), "SELECT id, name FROM proxies WHERE id <> ?1");
        check.bind(1, proxy_id);
        while (check.step()) {
            if (lower(db_decrypt_text(check.text(1))) == lower(name)) {
                throw Error("proxy_exists", "已存在同名代理「" + name + "」", 409);
            }
        }
    }
    const int64_t now = now_ts();
    Statement up(db_->raw(),
                 "UPDATE proxies SET name = ?1, type = ?2, host = ?3, port = ?4, username = ?5, password_enc = ?6, updated_at = ?7 WHERE id = ?8");
    up.bind(1, db_encrypt_text(name, false))
        .bind(2, type)
        .bind(3, db_encrypt_text(host, false))
        .bind(4, port)
        .bind(5, db_encrypt_text(username, false))
        .bind(6, password_enc)
        .bind(7, now)
        .bind(8, id);
    up.exec();
    audit("proxy.update", "proxy", id, name,
          "更新代理「" + name + "」（" + type + " " + host + ":" + std::to_string(port) + "）");
    return {{"proxy", proxy_to_json(load_proxy(id))}};
}

void Service::remap_address_proxy_references_locked(int64_t proxy_id, std::optional<int64_t> to_id) {
    std::vector<std::pair<int64_t, json>> updates;
    {
        Statement st(db_->raw(), std::string("SELECT ") + kHostCols + " FROM hosts");
        while (st.step()) {
            HostRow h = read_host_row(*this, st);
            if (!h.address_proxies.is_object() || h.address_proxies.empty()) continue;
            json next = h.address_proxies;
            bool changed = false;
            for (auto it = next.begin(); it != next.end();) {
                if ((it->is_number_integer() || it->is_number_unsigned()) && it->get<int64_t>() == proxy_id) {
                    changed = true;
                    if (to_id && *to_id > 0 && *to_id != proxy_id) {
                        *it = *to_id;
                        ++it;
                    } else {
                        it = next.erase(it);
                    }
                } else {
                    ++it;
                }
            }
            if (changed) updates.emplace_back(h.id, next);
        }
    }
    if (updates.empty()) return;
    const int64_t now = now_ts();
    for (const auto& item : updates) {
        const std::string plain = item.second.empty() ? std::string() : item.second.dump();
        Statement up(db_->raw(), "UPDATE hosts SET address_proxies = ?1, updated_at = ?2 WHERE id = ?3");
        up.bind(1, plain.empty() ? std::string() : db_encrypt_text(plain, false)).bind(2, now).bind(3, item.first);
        up.exec();
    }
}

json Service::delete_proxy(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    ProxyRow proxy = load_proxy(id);
    remap_address_proxy_references_locked(id, std::nullopt);
    {
        Statement clear_hosts(db_->raw(), "UPDATE hosts SET proxy_id = NULL, updated_at = ?1 WHERE proxy_id = ?2");
        clear_hosts.bind(1, now_ts()).bind(2, id);
        clear_hosts.exec();
    }
    Statement del(db_->raw(), "DELETE FROM proxies WHERE id = ?1");
    del.bind(1, id);
    del.exec();
    audit("proxy.delete", "proxy", id, proxy.name, "删除代理「" + proxy.name + "」");
    return {{"deleted", true}, {"id", id}};
}

ProxyEndpoint Service::effective_proxy_endpoint_for_host_row_locked(const HostRow& host) {
    if (const auto pid = explicit_proxy_id_for_address(host, host.hostname)) {
        ProxyRow row = load_proxy(*pid);
        ProxyEndpoint ep = proxy_endpoint_from_row(row);
        if (!ep.valid()) throw Error("proxy_unavailable", "所选代理「" + row.name + "」配置无效", 409);
        return ep;
    }
    return proxy_endpoint_for_host_locked(host.hostname);
}

std::optional<int64_t> Service::global_jump_host_for_address(const std::string& address) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    const int64_t gid = read_global_jump_host_id(*db_);
    if (gid <= 0) return std::nullopt;
    if (read_skip_proxy_for_local_network(*db_) && host_in_local_networks(address, local_ipv4_networks())) {
        return std::nullopt;
    }
    try {
        HostRow h = load_host(gid);
        if (!h.is_jump) return std::nullopt;
    } catch (const Error&) {
        return std::nullopt;
    }
    return gid;
}

json Service::change_master_password(const std::string& current_password, const std::string& new_password) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    validate_master_password(new_password, "新主密码");

    auto verifier = db_->get_meta("vault_verifier");
    if (!verifier || !db_->get_meta("vault_salt")) throw Error("vault_corrupt", "保险库元数据不完整", 500);
    const VaultKdfMeta old_kdf = read_vault_kdf_meta(*db_, options_.kdf_iterations);
    crypto::Key256 old_check = derive_vault_key(current_password, old_kdf);
    bool ok = verify_vault_verifier(*verifier, old_check);
    crypto::secure_zero(old_check.data(), old_check.size());
    if (!ok) {
        record_failed_unlock(*db_);
        throw Error("bad_password", "当前主密码错误", 401);
    }

    uint64_t new_n = 0, new_r = 8, new_p = 1;
    choose_scrypt_params(options_.kdf_iterations, new_n, new_r, new_p);
    std::string new_salt = crypto::random_bytes(16);
    crypto::Key256 new_key = crypto::derive_key_scrypt(new_password, new_salt, new_n, new_r, new_p);
    std::string new_verifier = crypto::seal("keybox-vault-v1", new_key);

    // Re-encrypt every encrypted SQLite field (existing + metadata + MCP approval data) with the new vault key.
    {
        Transaction tx(*db_);
        transform_sql_fields(*db_, vault_key_, new_key, false);
        write_scrypt_meta(*db_, crypto::b64_encode(new_salt), new_verifier, new_n, new_r, new_p,
                          options_.kdf_iterations);
        tx.commit();
    }
    clear_unlock_failures(*db_);
    crypto::secure_zero(new_salt.data(), new_salt.size());
    crypto::secure_zero(vault_key_.data(), vault_key_.size());
    vault_key_ = new_key;
    crypto::secure_zero(new_key.data(), new_key.size());
    std::string detail = "主密码已更换，全部密文已重新加密";
    if (db_->get_meta("biometric_vault_enabled").value_or("0") == "1") {
        std::string wrapper = crypto::random_bytes(32);
        std::string raw_vault_key(reinterpret_cast<const char*>(vault_key_.data()), vault_key_.size());
        crypto::Key256 wrap_key{};
        std::memcpy(wrap_key.data(), wrapper.data(), wrap_key.size());
        const std::string blob = crypto::seal(raw_vault_key, wrap_key);
        crypto::secure_zero(raw_vault_key);
        crypto::secure_zero(wrap_key.data(), wrap_key.size());
        std::string key_err;
        if (platform_auth::vault_keychain_store(biometric_keychain_path(), biometric_keychain_account(), wrapper, key_err)) {
            db_->set_meta("biometric_vault_blob", blob);
            db_->set_meta("biometric_keychain_identity", platform_auth::vault_keychain_code_identity());
            detail += "；已同步更新 Touch ID 指纹解锁密钥";
        } else {
            db_->set_meta("biometric_vault_enabled", "0");
            db_->set_meta("biometric_vault_blob", "");
            db_->set_meta("biometric_keychain_identity", "");
            detail += "；更新 Touch ID 指纹解锁密钥失败，已停用指纹解锁";
        }
        crypto::secure_zero(wrapper);
    }
    audit("vault.change_password", "vault", std::nullopt, "主密码", detail);
    return status();
}

// ---------------------------------------------------------------------------
// Keys: read helpers
// ---------------------------------------------------------------------------

KeyRow Service::load_key(int64_t id) {
    Statement st(db_->raw(), kSelectKeys + "WHERE id = ?1");
    st.bind(1, id);
    if (!st.step()) throw Error("not_found", "密钥不存在", 404);
    return read_key_row(*this, st);
}

std::optional<KeyRow> Service::find_key_by_fingerprint(const std::string& fingerprint) {
    {
        Statement st(db_->raw(), kSelectKeys + "WHERE fingerprint = ?1");
        st.bind(1, db_encrypt_text(fingerprint, true));
        if (st.step()) return read_key_row(*this, st);
    }
    // Legacy plaintext / mixed rows fallback.
    Statement all(db_->raw(), kSelectKeys + "ORDER BY id ASC");
    while (all.step()) {
        KeyRow k = read_key_row(*this, all);
        if (k.fingerprint == fingerprint) return k;
    }
    return std::nullopt;
}

std::vector<DeploymentRow> Service::deployments_for_key(int64_t key_id) {
    std::vector<DeploymentRow> out;
    Statement st(db_->raw(), std::string("SELECT ") + kDeploymentCols + " FROM deployments WHERE key_id = ?1 ORDER BY exported_at DESC, id DESC");
    st.bind(1, key_id);
    while (st.step()) out.push_back(read_deployment_row(*this, st));
    return out;
}

json Service::deployment_to_json(const DeploymentRow& dep) {
    json j;
    j["id"] = dep.id;
    j["key_id"] = dep.key_id;
    j["path"] = dep.path;
    j["public_path"] = dep.public_path;
    j["exported_at"] = dep.exported_at;
    j["state"] = deployment_file_state(dep.path, dep.private_sha256);
    return j;
}

json Service::key_to_json(const KeyRow& key) {
    const int64_t now = now_ts();
    json j;
    j["id"] = key.id;
    j["name"] = key.name;
    j["type_id"] = key.type_id;
    j["type_label"] = sshkey::key_type_label(key.type_id);
    j["bits"] = key.bits;
    j["comment"] = key.comment;
    j["public_key"] = key.public_key;
    j["fingerprint"] = key.fingerprint;
    j["has_passphrase"] = key.has_passphrase;
    j["passphrase_known"] = key.has_passphrase && key.passphrase_enc.has_value();
    j["is_ephemeral"] = key.is_ephemeral;
    j["status"] = key.status;
    j["created_at"] = key.created_at;
    j["expires_at"] = opt_json(key.expires_at);
    j["rotate_after_days"] = opt_json(key.rotate_after_days);
    std::optional<int64_t> rotate_due_at;
    if (key.status == "active" && key.rotate_after_days) {
        rotate_due_at = key.created_at + *key.rotate_after_days * 86400;
    }
    j["rotate_due_at"] = opt_json(rotate_due_at);
    j["rotation_due"] = rotate_due_at.has_value() && now >= *rotate_due_at;
    j["rotated_from"] = opt_json(key.rotated_from);
    j["last_used_at"] = opt_json(key.last_used_at);
    j["revoked_at"] = opt_json(key.revoked_at);
    j["notes"] = key.notes;
    j["deployments"] = json::array();
    for (const auto& dep : deployments_for_key(key.id)) j["deployments"].push_back(deployment_to_json(dep));
    {
        Statement st(db_->raw(), "SELECT id FROM keys WHERE rotated_from = ?1 ORDER BY id DESC LIMIT 1");
        st.bind(1, key.id);
        if (st.step()) j["replaced_by"] = st.integer(0);
        else j["replaced_by"] = nullptr;
    }
    return j;
}

std::pair<std::string, std::string> Service::open_key_material(const KeyRow& key) {
    std::string pem = decrypt_blob(key.private_blob);
    if (!sshkey::is_encrypted(pem)) return {pem, ""};
    if (!key.passphrase_enc) {
        throw Error("passphrase_required", "该密钥已加密，请先验证并保存密钥口令", 400);
    }
    std::string pass = decrypt_blob(*key.passphrase_enc);
    try {
        sshkey::unlock_and_inspect(pem, pass);
    } catch (const Error& e) {
        crypto::secure_zero(pass);
        if (e.code == "bad_passphrase") {
            throw Error("passphrase_mismatch", "保险库中保存的口令无法解锁该私钥，请重新验证口令", 409);
        }
        throw;
    }
    return {pem, pass};
}

void Service::validate_key_name(const std::string& name) {
    if (name.empty() || name.size() > 80) invalid("密钥名称长度需在 1 到 80 个字符之间");
    if (has_control_chars(name)) invalid("密钥名称不能包含控制字符");
}

// ---------------------------------------------------------------------------
// Keys: CRUD & lifecycle
// ---------------------------------------------------------------------------

json Service::list_keys() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    json arr = json::array();
    Statement st(db_->raw(), kSelectKeys +
                                 "ORDER BY CASE status WHEN 'active' THEN 0 ELSE 1 END, "
                                 "CASE WHEN is_ephemeral = 1 THEN 0 ELSE 1 END, created_at DESC, id DESC");
    while (st.step()) arr.push_back(key_to_json(read_key_row(*this, st)));
    return {{"keys", arr}, {"now", now_ts()}};
}

json Service::get_key(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    return key_to_json(load_key(id));
}

json Service::create_key(const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");

    std::string name = trim(require_string(params, "name"));
    validate_key_name(name);

    std::string type_id = optional_string(params, "type").value_or("ed25519");
    auto key_type = sshkey::key_type_from_id(type_id);
    if (!key_type) invalid("不支持的密钥类型: " + type_id);

    const bool generate = parse_bool(params, "generate_passphrase", false);
    std::string passphrase = optional_string(params, "passphrase").value_or("");
    if (generate) passphrase = crypto::generate_passphrase();
    if (passphrase.size() > 1024) invalid("口令过长（最多 1024 个字符）");

    std::string comment = trim(optional_string(params, "comment").value_or(""));
    if (comment.size() > 200) invalid("注释过长（最多 200 个字符）");
    if (has_control_chars(comment)) invalid("注释不能包含控制字符");

    auto expires_in = optional_int(params, "expires_in_seconds");
    if (expires_in && (*expires_in < 1 || *expires_in > 315360000)) invalid("有效期需在 1 秒到 10 年之间");
    auto rotate_days = optional_int(params, "rotate_after_days");
    if (rotate_days && (*rotate_days < 1 || *rotate_days > 3650)) invalid("轮换周期需在 1 到 3650 天之间");
    std::string notes = optional_string(params, "notes").value_or("");
    if (notes.size() > 2000) invalid("备注过长（最多 2000 个字符）");

    const int64_t now = now_ts();
    sshkey::KeyMaterial mat = sshkey::generate({*key_type, comment, passphrase});

    KeyRow row;
    row.name = name;
    row.type_id = mat.type_id;
    row.bits = mat.bits;
    row.comment = mat.comment;
    row.public_key = mat.public_line;
    row.fingerprint = mat.fingerprint;
    row.private_blob = encrypt_blob(mat.pem);
    row.has_passphrase = !passphrase.empty();
    if (row.has_passphrase) row.passphrase_enc = encrypt_blob(passphrase);
    row.is_ephemeral = expires_in.has_value();
    row.status = "active";
    row.created_at = now;
    if (expires_in) row.expires_at = now + *expires_in;
    row.rotate_after_days = rotate_days;
    row.notes = notes;

    crypto::secure_zero(mat.pem);
    {
        Transaction tx(*db_);
        row.id = insert_key_row(*this, *db_, row);
        tx.commit();
    }
    audit("key.create", "key", row.id, row.name,
          row.type_id + " · " + row.fingerprint + (row.has_passphrase ? " · 已设置口令" : " · 无口令") +
              (row.is_ephemeral ? " · 临时密钥" : ""));

    json out;
    out["key"] = get_key(row.id);
    if (generate) out["generated_passphrase"] = passphrase;
    crypto::secure_zero(passphrase);
    return out;
}

json Service::update_key(int64_t id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    KeyRow key = load_key(id);
    const int64_t now = now_ts();

    std::string name = key.name;
    if (params.contains("name") && !params["name"].is_null()) {
        name = trim(require_string(params, "name"));
        validate_key_name(name);
    }
    std::string notes = key.notes;
    if (params.contains("notes") && !params["notes"].is_null()) {
        notes = require_string(params, "notes");
        if (notes.size() > 2000) invalid("备注过长（最多 2000 个字符）");
    }
    std::optional<int64_t> rotate_days = key.rotate_after_days;
    if (params.contains("rotate_after_days")) {
        if (key.status != "active") throw Error("invalid_state", "只有活跃状态的密钥可以调整轮换周期", 409);
        rotate_days = optional_int(params, "rotate_after_days");
        if (rotate_days && (*rotate_days < 1 || *rotate_days > 3650)) invalid("轮换周期需在 1 到 3650 天之间");
    }
    std::optional<int64_t> expires_at = key.expires_at;
    bool ephemeral = key.is_ephemeral;
    if (params.contains("expires_at")) {
        if (key.status != "active") throw Error("invalid_state", "只有活跃状态的密钥可以调整有效期", 409);
        expires_at = optional_int(params, "expires_at");
        if (expires_at) {
            if (*expires_at <= now) invalid("有效期必须晚于当前时间");
            if (*expires_at > now + 315360000) invalid("有效期过长（最多 10 年）");
            ephemeral = true;
        } else {
            ephemeral = false;
        }
    }

    Statement st(db_->raw(),
                 "UPDATE keys SET name = ?1, notes = ?2, rotate_after_days = ?3, expires_at = ?4, is_ephemeral = ?5 "
                 "WHERE id = ?6");
    st.bind(1, db_encrypt_text(name, false)).bind(2, db_encrypt_text(notes, false));
    if (rotate_days) st.bind(3, *rotate_days);
    else st.bind_null(3);
    if (expires_at) st.bind(4, *expires_at);
    else st.bind_null(4);
    st.bind(5, ephemeral ? 1 : 0).bind(6, id);
    st.exec();
    audit("key.update", "key", id, name, "已更新密钥属性");
    return get_key(id);
}

json Service::delete_key(int64_t id, bool force) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    KeyRow key = load_key(id);
    if (key.status == "active" && !force) {
        throw Error("key_active", "该密钥仍处于活跃状态，请先撤销后再删除", 409);
    }
    std::vector<std::string> warnings;
    for (const auto& dep : deployments_for_key(id)) {
        cleanup_deployment(dep, false, warnings);
    }
    std::string subject = key.name;
    std::string fp = key.fingerprint;
    {
        Transaction tx(*db_);
        Statement st(db_->raw(), "DELETE FROM keys WHERE id = ?1");
        st.bind(1, id);
        st.exec();
        tx.commit();
    }
    audit("key.delete", "key", id, subject, "已删除密钥 " + fp + "（关联主机已解除绑定）");
    json out;
    out["deleted"] = true;
    out["warnings"] = warnings;
    return out;
}

json Service::passphrase_action(int64_t id, const std::string& action, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    KeyRow key = load_key(id);
    const auto deps = deployments_for_key(id);
    std::vector<std::string> warnings;
    if (!deps.empty() && action != "clear") {
        warnings.push_back("已部署的密钥文件不会被自动改写；修改口令后请重新导出并覆盖，以保持文件口令一致");
    }

    if (action == "verify") {
        if (!key.has_passphrase) throw Error("invalid_state", "该密钥未设置口令，无需验证", 409);
        std::string pem = decrypt_blob(key.private_blob);
        std::string pass = require_string(params, "passphrase");
        if (pass.empty()) invalid("请输入密钥口令");
        try {
            sshkey::unlock_and_inspect(pem, pass);
        } catch (const Error& e) {
            crypto::secure_zero(pem);
            crypto::secure_zero(pass);
            if (e.code == "bad_passphrase") throw Error("bad_passphrase", "口令错误，无法解锁私钥", 400);
            throw;
        }
        crypto::secure_zero(pem);
        std::string sealed = encrypt_blob(pass);
        crypto::secure_zero(pass);
        Statement st(db_->raw(), "UPDATE keys SET passphrase_enc = ?1, has_passphrase = 1 WHERE id = ?2");
        st.bind(1, sealed).bind(2, id);
        st.exec();
        audit("key.passphrase_saved", "key", id, key.name, "口令验证通过并已加密保存");
        json out;
        out["key"] = get_key(id);
        out["warnings"] = warnings;
        return out;
    }

    if (action != "set" && action != "generate" && action != "clear") {
        invalid("未知的口令操作: " + action);
    }

    auto [pem, old_pass] = open_key_material(key);
    std::string new_pass;
    if (action == "set") {
        new_pass = require_string(params, "passphrase");
        if (new_pass.empty()) invalid("新口令不能为空；如需移除口令请选择清除口令");
        if (new_pass.size() > 1024) invalid("口令过长（最多 1024 个字符）");
    } else if (action == "generate") {
        new_pass = crypto::generate_passphrase();
    } else {
        new_pass.clear();
    }

    std::string new_pem;
    try {
        new_pem = sshkey::change_passphrase(pem, old_pass, new_pass);
    } catch (const Error& e) {
        crypto::secure_zero(pem);
        crypto::secure_zero(old_pass);
        crypto::secure_zero(new_pass);
        if (e.code == "bad_passphrase") throw Error("bad_passphrase", "当前口令错误，无法修改口令", 400);
        throw;
    }
    crypto::secure_zero(pem);
    crypto::secure_zero(old_pass);

    std::string sealed_pem = encrypt_blob(new_pem);
    std::optional<std::string> sealed_pass;
    if (!new_pass.empty()) sealed_pass = encrypt_blob(new_pass);

    Statement st(db_->raw(), "UPDATE keys SET private_blob = ?1, passphrase_enc = ?2, has_passphrase = ?3 WHERE id = ?4");
    st.bind_blob(1, sealed_pem);
    if (sealed_pass) st.bind(2, *sealed_pass);
    else st.bind_null(2);
    st.bind(3, new_pass.empty() ? 0 : 1).bind(4, id);
    st.exec();

    int updated_deployments = 0;
    if (action == "clear") {
        // Clearing the passphrase makes the vault key unencrypted; keep untouched exported private key files in
        // sync so external `ssh -i <deployment>` does not keep prompting for the old passphrase.
        const std::string new_sha = fsutil::sha256_hex(new_pem);
        const int64_t now = now_ts();
        for (const auto& dep : deps) {
            const std::string state = deployment_file_state(dep.path, dep.private_sha256);
            if (state == "ok") {
                auto ws = fsutil::write_secure_file(dep.path, new_pem, 0600, true);
                if (ws == fsutil::WriteStatus::Ok) {
                    Statement up_dep(db_->raw(),
                                     "UPDATE deployments SET private_sha256 = ?1, exported_at = ?2 WHERE id = ?3");
                    up_dep.bind(1, new_sha).bind(2, now).bind(3, dep.id);
                    up_dep.exec();
                    ++updated_deployments;
                } else {
                    warnings.push_back("已部署文件 " + dep.path + " 自动更新为无口令版本失败，请重新导出并覆盖");
                }
            } else if (state == "modified") {
                warnings.push_back("已部署文件 " + dep.path + " 已被修改或不是普通文件，未自动更新，请重新导出并覆盖以保持口令一致");
            } else {
                warnings.push_back("已部署文件 " + dep.path + " 已缺失，未自动更新");
            }
        }
    }
    crypto::secure_zero(new_pem);

    if (action == "clear") {
        std::string detail = "已移除密钥口令（私钥改为无口令存储）";
        if (updated_deployments > 0) {
            detail += "，并自动同步更新 " + std::to_string(updated_deployments) + " 个已部署的私钥文件";
        }
        audit("key.passphrase_cleared", "key", id, key.name, detail);
    } else if (action == "generate") {
        audit("key.passphrase_changed", "key", id, key.name, "已自动生成新口令并重新加密私钥");
    } else {
        audit("key.passphrase_changed", "key", id, key.name, "已更换密钥口令并重新加密私钥");
    }

    json out;
    out["key"] = get_key(id);
    out["warnings"] = warnings;
    out["updated_deployments"] = updated_deployments;
    if (action == "generate") out["generated_passphrase"] = new_pass;
    crypto::secure_zero(new_pass);
    return out;
}

json Service::reveal_passphrase(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    KeyRow key = load_key(id);
    if (!key.passphrase_enc) {
        if (key.has_passphrase) throw Error("passphrase_not_stored", "口令尚未验证保存，请先验证并保存口令", 404);
        throw Error("passphrase_not_stored", "该密钥未设置口令", 404);
    }
    std::string pass = decrypt_blob(*key.passphrase_enc);
    audit("key.passphrase_revealed", "key", id, key.name, "已查看保存的密钥口令");
    json out;
    out["passphrase"] = pass;
    crypto::secure_zero(pass);
    return out;
}

json Service::rotate_key(int64_t id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    KeyRow old = load_key(id);
    if (old.status != "active") throw Error("invalid_state", "只有活跃状态的密钥可以轮换", 409);

    auto old_type = sshkey::key_type_from_id(old.type_id);
    if (!old_type) throw Error("unsupported_key", "无法轮换该类型的密钥", 400);

    std::string mode = optional_string(params, "passphrase_mode").value_or("preserve");
    auto [old_pem, old_pass] = open_key_material(old);
    crypto::secure_zero(old_pem);

    std::string new_pass;
    if (mode == "preserve") {
        new_pass = old_pass;
    } else if (mode == "generate") {
        new_pass = crypto::generate_passphrase();
    } else if (mode == "none") {
        new_pass.clear();
    } else if (mode == "custom") {
        new_pass = require_string(params, "passphrase");
        if (new_pass.empty()) invalid("自定义口令不能为空");
        if (new_pass.size() > 1024) invalid("口令过长（最多 1024 个字符）");
    } else {
        crypto::secure_zero(old_pass);
        invalid("未知的口令策略: " + mode);
    }

    const int64_t now = now_ts();
    std::string new_name = old.name;
    if (params.contains("name") && !params["name"].is_null()) {
        new_name = trim(require_string(params, "name"));
        validate_key_name(new_name);
    }
    std::optional<int64_t> rotate_days = old.rotate_after_days;
    if (params.contains("rotate_after_days")) {
        rotate_days = optional_int(params, "rotate_after_days");
        if (rotate_days && (*rotate_days < 1 || *rotate_days > 3650)) invalid("轮换周期需在 1 到 3650 天之间");
    }
    std::optional<int64_t> expires_at;
    bool ephemeral = false;
    if (params.contains("expires_in_seconds")) {
        auto exp = optional_int(params, "expires_in_seconds");
        if (exp) {
            if (*exp < 1 || *exp > 315360000) invalid("有效期需在 1 秒到 10 年之间");
            expires_at = now + *exp;
            ephemeral = true;
        }
    } else if (old.is_ephemeral && old.expires_at && old.created_at && *old.expires_at > old.created_at) {
        expires_at = now + (*old.expires_at - old.created_at);
        ephemeral = true;
    }

    sshkey::KeyMaterial mat = sshkey::generate({*old_type, old.comment, new_pass});

    KeyRow fresh;
    fresh.name = new_name;
    fresh.type_id = mat.type_id;
    fresh.bits = mat.bits;
    fresh.comment = mat.comment;
    fresh.public_key = mat.public_line;
    fresh.fingerprint = mat.fingerprint;
    fresh.private_blob = encrypt_blob(mat.pem);
    crypto::secure_zero(mat.pem);
    fresh.has_passphrase = !new_pass.empty();
    if (fresh.has_passphrase) fresh.passphrase_enc = encrypt_blob(new_pass);
    fresh.is_ephemeral = ephemeral;
    fresh.status = "active";
    fresh.created_at = now;
    fresh.expires_at = expires_at;
    fresh.rotate_after_days = rotate_days;
    fresh.rotated_from = old.id;
    fresh.notes = old.notes;

    const bool migrate_hosts = parse_bool(params, "migrate_hosts", true);
    const bool replace_deployments = parse_bool(params, "replace_deployments", true);
    int migrated_hosts = 0;

    {
        Transaction tx(*db_);
        fresh.id = insert_key_row(*this, *db_, fresh);
        Statement up(db_->raw(), "UPDATE keys SET status = 'rotated', revoked_at = ?1 WHERE id = ?2 AND status = 'active'");
        up.bind(1, now).bind(2, old.id);
        up.exec();
        if (migrate_hosts) {
            Statement mh(db_->raw(), "UPDATE hosts SET key_id = ?1, updated_at = ?2 WHERE key_id = ?3");
            mh.bind(1, fresh.id).bind(2, now).bind(3, old.id);
            mh.exec();
            migrated_hosts = sqlite3_changes(db_->raw());
        }
        tx.commit();
    }

    const auto old_deps = deployments_for_key(old.id);
    std::vector<std::string> warnings;
    json replaced_paths = json::array();
    if (!old_deps.empty()) {
        if (replace_deployments) {
            KeyRow new_row = load_key(fresh.id);
            for (const auto& dep : old_deps) {
                std::string state = deployment_file_state(dep.path, dep.private_sha256);
                if (state == "modified") {
                    warnings.push_back("文件自导出后被修改，已保留旧文件未覆盖: " + dep.path);
                    continue;
                }
                std::string filename = fs::path(dep.path).filename().string();
                try {
                    std::vector<std::string> export_warnings;
                    json new_dep = export_key_locked(new_row, filename, true, export_warnings);
                    replaced_paths.push_back(new_dep["path"]);
                    for (const auto& w : export_warnings) warnings.push_back(w);
                } catch (const Error& e) {
                    warnings.push_back("无法替换部署文件 " + dep.path + ": " + e.what());
                }
            }
        } else {
            for (const auto& dep : old_deps) {
                warnings.push_back("旧密钥文件仍保留在磁盘上（未替换）: " + dep.path);
            }
        }
    }
    {
        Statement del(db_->raw(), "DELETE FROM deployments WHERE key_id = ?1");
        del.bind(1, old.id);
        del.exec();
    }

    audit("key.rotate", "key", fresh.id, fresh.name,
          "密钥轮换：旧密钥 #" + std::to_string(old.id) + " (" + old.fingerprint + ") → 新密钥 #" +
              std::to_string(fresh.id) + " (" + fresh.fingerprint + ")" +
              (migrated_hosts > 0 ? "；迁移主机 " + std::to_string(migrated_hosts) + " 台" : "") +
              (replace_deployments && !old_deps.empty() ? "；替换部署文件 " + std::to_string(replaced_paths.size()) + " 个" : ""));

    json out;
    out["key"] = get_key(fresh.id);
    out["replaced_paths"] = replaced_paths;
    out["warnings"] = warnings;
    out["migrated_hosts"] = migrated_hosts;
    if (mode == "generate") out["generated_passphrase"] = new_pass;
    crypto::secure_zero(old_pass);
    crypto::secure_zero(new_pass);
    return out;
}

json Service::revoke_key(int64_t id, bool remove_deployments) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    KeyRow key = load_key(id);
    if (key.status != "active") {
        throw Error("invalid_state", key.status == "revoked" ? "密钥已被撤销" : "只有活跃状态的密钥可以撤销", 409);
    }
    const int64_t now = now_ts();
    Statement up(db_->raw(), "UPDATE keys SET status = 'revoked', revoked_at = ?1 WHERE id = ?2");
    up.bind(1, now).bind(2, id);
    up.exec();

    std::vector<std::string> warnings;
    std::vector<std::string> removed_paths;
    if (remove_deployments) {
        for (const auto& dep : deployments_for_key(id)) {
            if (cleanup_deployment(dep, false, warnings)) removed_paths.push_back(dep.path);
        }
    } else {
        for (const auto& dep : deployments_for_key(id)) {
            warnings.push_back("已部署的密钥文件仍保留在磁盘上: " + dep.path);
        }
    }
    audit("key.revoke", "key", id, key.name,
          "已撤销密钥" + std::string(removed_paths.empty() ? "" : "，并清理 " + std::to_string(removed_paths.size()) + " 个部署文件"));
    json out;
    out["key"] = get_key(id);
    out["warnings"] = warnings;
    out["removed_paths"] = removed_paths;
    return out;
}

// ---------------------------------------------------------------------------
// ~/.ssh export
// ---------------------------------------------------------------------------

std::string Service::ensure_ssh_dir() {
    std::string err;
    if (!fsutil::ensure_private_dir(options_.ssh_dir, err)) {
        throw Error("io_error", "无法准备 SSH 目录: " + err, 500);
    }
    return options_.ssh_dir;
}

std::string Service::default_export_filename(const KeyRow& key) {
    std::string algo = "ecdsa";
    if (key.type_id == "ed25519") algo = "ed25519";
    else if (key.type_id.rfind("rsa-", 0) == 0) algo = "rsa";
    const std::string base = "id_" + algo + "_" + slugify(key.name);
    for (int i = 1; i < 10000; ++i) {
        std::string candidate = base + (i == 1 ? "" : "_" + std::to_string(i));
        std::string path = fsutil::join_path(options_.ssh_dir, candidate);
        Statement st(db_->raw(), "SELECT 1 FROM deployments WHERE path = ?1 LIMIT 1");
        st.bind(1, db_encrypt_text(path, true));
        bool used_in_db = st.step();
        if (!used_in_db) {
            Statement all(db_->raw(), "SELECT path FROM deployments");
            while (all.step()) {
                if (db_decrypt_text(all.text(0)) == path) {
                    used_in_db = true;
                    break;
                }
            }
        }
        if (!used_in_db && !fsutil::path_exists(path) && !fsutil::path_exists(path + ".pub")) return candidate;
    }
    throw Error("internal", "无法生成唯一的导出文件名", 500);
}

json Service::export_key_locked(const KeyRow& key, const std::optional<std::string>& filename, bool overwrite,
                                std::vector<std::string>& warnings) {
    ensure_ssh_dir();
    std::string chosen;
    if (filename) {
        std::string trimmed = trim(*filename);
        validate_export_filename(trimmed);
        chosen = trimmed;
    } else {
        chosen = default_export_filename(key);
    }
    const std::string path = fsutil::join_path(options_.ssh_dir, chosen);
    const std::string pub_path = path + ".pub";

    for (const std::string& p : {path, pub_path}) {
        std::error_code ec;
        auto st = fs::symlink_status(p, ec);
        if (!ec && st.type() != fs::file_type::not_found) {
            if (st.type() != fs::file_type::regular) {
                throw Error("unsafe_path", "目标路径不是普通文件（可能是符号链接或目录），拒绝写入: " + p, 409);
            }
            if (!overwrite) throw Error("file_exists", "目标文件已存在: " + p, 409);
        }
    }

    std::string pem = decrypt_blob(key.private_blob);
    ZeroString pem_guard{pem};
    const std::string pub_content = sshkey::make_pub_file_content(key.public_key, key.comment);

    auto fail = [&](fsutil::WriteStatus ws, const std::string& target) {
        if (ws == fsutil::WriteStatus::Exists) throw Error("file_exists", "目标文件已存在: " + target, 409);
        if (ws == fsutil::WriteStatus::Unsafe) throw Error("unsafe_path", "目标路径不是普通文件，拒绝写入: " + target, 409);
        throw Error("io_error", "写入文件失败: " + target, 500);
    };

    fsutil::WriteStatus ws = fsutil::write_secure_file(path, pem, 0600, overwrite);
    if (ws != fsutil::WriteStatus::Ok) fail(ws, path);
    ws = fsutil::write_secure_file(pub_path, pub_content, 0644, overwrite);
    if (ws != fsutil::WriteStatus::Ok) {
        if (!overwrite) fsutil::remove_regular_file(path);
        fail(ws, pub_path);
    }
    const std::string priv_sha = fsutil::sha256_hex(pem);
    const std::string pub_sha = fsutil::sha256_hex(pub_content);
    crypto::secure_zero(pem);
    const int64_t now = now_ts();
    {
        Transaction tx(*db_);
        const std::string enc_path = db_encrypt_text(path, true);
        const std::string enc_pub_path = db_encrypt_text(pub_path, false);
        {
            Statement all(db_->raw(), "SELECT id, key_id, path FROM deployments");
            std::vector<int64_t> to_delete;
            while (all.step()) {
                if (all.integer(1) != key.id && db_decrypt_text(all.text(2)) == path) to_delete.push_back(all.integer(0));
            }
            for (int64_t did : to_delete) {
                Statement del(db_->raw(), "DELETE FROM deployments WHERE id = ?1");
                del.bind(1, did);
                del.exec();
            }
        }
        Statement existing(db_->raw(), "SELECT id FROM deployments WHERE key_id = ?1 AND path = ?2");
        existing.bind(1, key.id).bind(2, enc_path);
        if (existing.step()) {
            Statement up(db_->raw(),
                         "UPDATE deployments SET path = ?2, public_path = ?3, exported_at = ?4, private_sha256 = ?5, "
                         "public_sha256 = ?6 WHERE id = ?1");
            up.bind(1, existing.integer(0)).bind(2, enc_path).bind(3, enc_pub_path).bind(4, now).bind(5, priv_sha).bind(6, pub_sha);
            up.exec();
        } else {
            Statement up(db_->raw(),
                         "INSERT INTO deployments(key_id, path, public_path, exported_at, private_sha256, public_sha256) "
                         "VALUES(?1,?2,?3,?4,?5,?6)");
            up.bind(1, key.id).bind(2, enc_path).bind(3, enc_pub_path).bind(4, now).bind(5, priv_sha).bind(6, pub_sha);
            up.exec();
        }
        tx.commit();
    }
    Statement q(db_->raw(),
                std::string("SELECT ") + kDeploymentCols + " FROM deployments WHERE key_id = ?1 AND path = ?2");
    q.bind(1, key.id).bind(2, db_encrypt_text(path, true));
    if (!q.step()) throw Error("internal", "部署记录写入失败", 500);
    return deployment_to_json(read_deployment_row(*this, q));
}

std::vector<HostRow> Service::hosts_bound_to_key(int64_t key_id) {
    std::vector<int64_t> ids;
    Statement st(db_->raw(), "SELECT id FROM hosts WHERE key_id = ?1 ORDER BY id");
    st.bind(1, key_id);
    while (st.step()) ids.push_back(st.integer(0));
    std::vector<HostRow> rows;
    rows.reserve(ids.size());
    for (const int64_t hid : ids) rows.push_back(load_host(hid));
    return rows;
}

json Service::bind_key_config(const KeyRow& key, const std::string& identity_path, std::vector<std::string>& warnings) {
    std::vector<sshconfig::BindHostIdentity> targets;
    for (const auto& h : hosts_bound_to_key(key.id)) {
        if (h.hostname.empty() || h.username.empty()) continue;
        sshconfig::BindHostIdentity t;
        t.name = h.name;
        t.hostname = h.hostname;
        t.port = h.port;
        t.username = h.username;
        targets.push_back(std::move(t));
    }
    const std::string config_path = fsutil::join_path(options_.ssh_dir, "config");
    sshconfig::ConfigBindResult res = sshconfig::bind_identity_in_config(
        config_path, options_.ssh_dir, targets, identity_path, fsutil::home_dir(), "");
    json entries = json::array();
    for (const auto& e : res.entries) {
        entries.push_back({{"host_name", e.host_name}, {"alias", e.alias}, {"action", e.action}});
    }
    for (const auto& w : res.warnings) warnings.push_back(w);
    json out;
    out["path"] = config_path;
    out["updated"] = res.updated;
    out["entries"] = entries;
    out["warnings"] = res.warnings;
    return out;
}

json Service::export_key(int64_t id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    KeyRow key = load_key(id);
    if (key.status != "active") {
        throw Error("key_inactive", "只有活跃状态的密钥可以导出到 ~/.ssh", 409);
    }
    auto filename = optional_string(params, "filename");
    if (filename) {
        std::string t = trim(*filename);
        if (t.empty()) filename.reset();
        else filename = t;
    }
    bool overwrite = parse_bool(params, "overwrite", false);
    bool config_only = parse_bool(params, "config_only", false);
    std::vector<std::string> warnings;

    if (config_only) {
        // Re-bind hosts in ~/.ssh/config using an existing untouched deployment, without rewriting key files.
        std::optional<DeploymentRow> selected;
        for (const auto& dep : deployments_for_key(key.id)) {
            if (deployment_file_state(dep.path, dep.private_sha256) == "ok") {
                selected = dep;
                break;
            }
        }
        if (!selected) {
            throw Error("not_exported", "该密钥尚未导出到 ~/.ssh，或导出文件已缺失 / 被修改，无法仅更新 SSH 配置", 409);
        }
        json cfg = bind_key_config(key, selected->path, warnings);
        std::string detail = "已更新 ~/.ssh/config";
        const auto& entries = cfg["entries"];
        if (entries.is_array() && !entries.empty()) {
            std::string names;
            for (const auto& e : entries) {
                if (!names.empty()) names += "、";
                names += e["alias"].get<std::string>();
            }
            detail += "：绑定主机 " + names;
        } else if (!cfg["updated"].get<bool>()) {
            detail += "（没有需要变更的主机绑定）";
        }
        if (cfg["updated"].get<bool>()) {
            audit("key.config_bind", "key", id, key.name, detail);
        }
        json out;
        out["key"] = get_key(id);
        out["deployment"] = deployment_to_json(*selected);
        out["warnings"] = warnings;
        out["config"] = cfg;
        return out;
    }

    json dep = export_key_locked(key, filename, overwrite, warnings);
    json cfg = bind_key_config(key, dep["path"].get<std::string>(), warnings);
    std::string detail = "已导出到 " + dep["path"].get<std::string>();
    if (cfg["entries"].is_array() && !cfg["entries"].empty()) {
        std::string names;
        bool changed = false;
        for (const auto& e : cfg["entries"]) {
            if (e.value("action", "") == "unchanged") continue;
            if (!names.empty()) names += "、";
            names += e["alias"].get<std::string>();
            changed = true;
        }
        if (changed) detail += "；已更新 ~/.ssh/config 绑定主机 " + names;
        else detail += "；~/.ssh/config 已绑定全部关联主机";
    }
    audit("key.export", "key", id, key.name, detail);
    json out;
    out["key"] = get_key(id);
    out["deployment"] = dep;
    out["warnings"] = warnings;
    out["config"] = cfg;
    return out;
}

bool Service::cleanup_deployment(const DeploymentRow& dep, bool force, std::vector<std::string>& warnings) {
    auto handle = [&](const std::string& path, const std::string& expected_sha, const char* label) -> bool {
        std::error_code ec;
        auto st = fs::symlink_status(path, ec);
        if (ec || st.type() == fs::file_type::not_found) return true;
        if (st.type() != fs::file_type::regular) {
            warnings.push_back(std::string(label) + "不是普通文件（可能是符号链接或目录），未删除: " + path);
            return false;
        }
        if (!force) {
            auto content = fsutil::read_text_file(path, 4u << 20);
            if (content && fsutil::sha256_hex(*content) != expected_sha) {
                warnings.push_back(std::string(label) + "在导出后被修改，未删除: " + path);
                return false;
            }
        }
        auto rs = fsutil::remove_regular_file(path);
        if (rs == fsutil::RemoveStatus::Removed || rs == fsutil::RemoveStatus::Missing) return true;
        warnings.push_back(std::string("无法删除") + label + ": " + path);
        return false;
    };

    bool ok = true;
    ok = handle(dep.path, dep.private_sha256, "私钥文件") && ok;
    ok = handle(dep.public_path, dep.public_sha256, "公钥文件") && ok;
    if (!ok) return false;
    Statement del(db_->raw(), "DELETE FROM deployments WHERE id = ?1");
    del.bind(1, dep.id);
    del.exec();
    return true;
}

json Service::remove_deployment(int64_t key_id, int64_t deployment_id, bool force) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    KeyRow key = load_key(key_id);
    DeploymentRow dep;
    {
        Statement st(db_->raw(), std::string("SELECT ") + kDeploymentCols + " FROM deployments WHERE id = ?1 AND key_id = ?2");
        st.bind(1, deployment_id).bind(2, key_id);
        if (!st.step()) throw Error("not_found", "部署记录不存在", 404);
        dep = read_deployment_row(*this, st);
    }
    std::vector<std::string> warnings;
    if (!force) {
        bool modified = deployment_file_state(dep.path, dep.private_sha256) == "modified" ||
                        deployment_file_state(dep.public_path, dep.public_sha256) == "modified";
        if (modified) throw Error("file_modified", "文件在导出后被修改，未删除；如仍要删除请确认强制清理", 409);
    }
    bool removed = cleanup_deployment(dep, force, warnings);
    if (!removed && !force) throw Error("unsafe_path", warnings.empty() ? "无法安全删除部署文件" : warnings.front(), 409);
    if (removed) audit("key.undeploy", "key", key_id, key.name, "已移除部署文件: " + dep.path);
    json out;
    out["removed"] = removed;
    out["warnings"] = warnings;
    out["key"] = get_key(key_id);
    return out;
}

// ---------------------------------------------------------------------------
// Lifecycle
// ---------------------------------------------------------------------------

json Service::expire_one(KeyRow& key, int64_t now) {
    {
        Statement up(db_->raw(), "UPDATE keys SET status = 'expired', revoked_at = ?1 WHERE id = ?2 AND status = 'active'");
        up.bind(1, now).bind(2, key.id);
        up.exec();
    }
    std::vector<std::string> warnings;
    std::vector<std::string> removed;
    for (const auto& dep : deployments_for_key(key.id)) {
        if (cleanup_deployment(dep, false, warnings)) removed.push_back(dep.path);
    }
    std::string detail = key.is_ephemeral ? "临时密钥已到期，自动失效" : "密钥已到期，自动失效";
    if (!removed.empty()) detail += "；已清理 " + std::to_string(removed.size()) + " 个 ~/.ssh 部署文件";
    if (!warnings.empty()) detail += "；" + warnings.front();
    audit("key.expire", "key", key.id, key.name, detail);
    key.status = "expired";
    key.revoked_at = now;
    json j;
    j["key_id"] = key.id;
    j["name"] = key.name;
    j["removed_paths"] = removed;
    j["warnings"] = warnings;
    return j;
}

void Service::enforce_lifecycle() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    const int64_t now = now_ts();
    std::vector<KeyRow> due;
    {
        Statement st(db_->raw(), kSelectKeys + "WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at <= ?1 ORDER BY expires_at ASC, id ASC");
        st.bind(1, now);
        while (st.step()) due.push_back(read_key_row(*this, st));
    }
    for (auto& key : due) expire_one(key, now);
}

// ---------------------------------------------------------------------------
// ~/.ssh scan & import
// ---------------------------------------------------------------------------

json Service::scan_ssh_dir() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    json candidates = json::array();
    const bool exists = fsutil::is_directory(options_.ssh_dir);
    if (exists) {
        std::error_code ec;
        std::vector<fs::directory_entry> entries;
        for (fs::directory_iterator it(options_.ssh_dir, fs::directory_options::skip_permission_denied, ec), end;
             !ec && it != end; it.increment(ec)) {
            entries.push_back(*it);
        }
        std::sort(entries.begin(), entries.end(), [](const fs::directory_entry& a, const fs::directory_entry& b) {
            return a.path().filename().string() < b.path().filename().string();
        });
        for (const auto& entry : entries) {
            const std::string filename = entry.path().filename().string();
            if (filename.empty() || filename[0] == '.') continue;
            if (filename.size() >= 4 && lower(filename.substr(filename.size() - 4)) == ".pub") continue;
            const std::string path = entry.path().string();
            auto content = fsutil::read_text_file(path, 512u << 10);
            if (!content || !sshkey::is_private_key_text(*content)) continue;
            sshkey::ParseResult parsed;
            try {
                parsed = sshkey::inspect(*content);
            } catch (const Error&) {
                continue;
            }
            std::string comment = parsed.comment;
            if (comment.empty()) {
                if (auto pub = fsutil::read_text_file(path + ".pub", 16u << 10)) {
                    comment = sshkey::comment_from_pub_file(*pub);
                }
            }
            json c;
            c["filename"] = filename;
            c["path"] = path;
            c["type_id"] = parsed.type_id;
            c["type_label"] = sshkey::key_type_label(parsed.type_id);
            c["bits"] = parsed.bits;
            c["fingerprint"] = parsed.fingerprint;
            c["public_key"] = parsed.public_line;
            c["encrypted"] = parsed.encrypted;
            c["cipher"] = parsed.cipher;
            c["comment"] = comment;
            auto existing = find_key_by_fingerprint(parsed.fingerprint);
            c["imported"] = existing.has_value();
            if (existing) {
                c["key_id"] = existing->id;
                c["key_name"] = existing->name;
                c["key_status"] = existing->status;
            } else {
                c["key_id"] = nullptr;
                c["key_name"] = nullptr;
                c["key_status"] = nullptr;
            }
            candidates.push_back(c);
        }
    }
    return {{"ssh_dir", options_.ssh_dir}, {"exists", exists}, {"candidates", candidates}};
}

json Service::import_keys(const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    if (!params.contains("paths") || !params["paths"].is_array()) invalid("缺少参数 paths");
    const auto& paths = params["paths"];
    if (paths.empty()) invalid("paths 不能为空");
    if (paths.size() > 64) invalid("单次最多导入 64 个密钥");
    const json names = (params.contains("names") && params["names"].is_object()) ? params["names"] : json::object();
    const json passphrases =
        (params.contains("passphrases") && params["passphrases"].is_object()) ? params["passphrases"] : json::object();

    json imported = json::array();
    json skipped = json::array();
    auto skip = [&](const std::string& path, const std::string& code, const std::string& message) {
        skipped.push_back({{"path", path}, {"code", code}, {"message", message}});
    };

    for (const auto& raw_item : paths) {
        if (!raw_item.is_string()) {
            skip("", "invalid_input", "路径必须为字符串");
            continue;
        }
        const std::string raw = raw_item.get<std::string>();
        const std::string filename = fs::path(raw).filename().string();
        const std::string target = fsutil::join_path(options_.ssh_dir, filename);
        if (filename.empty() || filename == "." || filename == ".." || filename[0] == '.' ||
            (filename.size() >= 4 && lower(filename.substr(filename.size() - 4)) == ".pub")) {
            skip(raw, "unsafe_path", "只能导入 ~/.ssh 目录下的私钥文件");
            continue;
        }
        auto content = fsutil::read_text_file(target, 512u << 10);
        if (!content) {
            skip(target, "unreadable", "无法读取密钥文件（仅支持 SSH 目录下的普通文件，不跟随符号链接）");
            continue;
        }
        if (!sshkey::is_private_key_text(*content)) {
            skip(target, "not_a_key", "不是受支持的私钥文件");
            continue;
        }
        sshkey::ParseResult parsed;
        try {
            parsed = sshkey::inspect(*content);
        } catch (const Error& e) {
            skip(target, e.code, e.what());
            continue;
        }

        auto lookup = [&](const json& table) -> std::optional<std::string> {
            for (const std::string& key : {raw, target, filename}) {
                if (table.contains(key) && table[key].is_string()) return table[key].get<std::string>();
            }
            return std::nullopt;
        };

        std::string passphrase;
        bool pass_known = false;
        std::string comment = parsed.comment;
        try {
            if (parsed.encrypted) {
                auto provided = lookup(passphrases);
                if (provided && !provided->empty()) {
                    sshkey::ParseResult unlocked = sshkey::unlock_and_inspect(parsed.pem, *provided);
                    comment = unlocked.comment;
                    passphrase = *provided;
                    pass_known = true;
                }
            } else {
                sshkey::unlock_and_inspect(parsed.pem, "");
            }
        } catch (const Error& e) {
            crypto::secure_zero(passphrase);
            if (e.code == "bad_passphrase") skip(target, "bad_passphrase", "口令错误，无法解锁私钥: " + filename);
            else skip(target, e.code, e.what());
            continue;
        }
        if (comment.empty()) {
            if (auto pub = fsutil::read_text_file(target + ".pub", 16u << 10)) {
                comment = sshkey::comment_from_pub_file(*pub);
            }
        }
        if (find_key_by_fingerprint(parsed.fingerprint)) {
            crypto::secure_zero(passphrase);
            skip(target, "already_imported", "该密钥已在保险库中: " + filename);
            continue;
        }

        std::string name = lookup(names).value_or(filename);
        name = trim(name);
        if (name.empty() || name.size() > 80 || has_control_chars(name)) name = filename;
        if (name.size() > 80) name = name.substr(0, 80);

        const int64_t now = now_ts();
        KeyRow row;
        row.name = name;
        row.type_id = parsed.type_id;
        row.bits = parsed.bits;
        row.comment = comment;
        row.public_key = parsed.public_line;
        row.fingerprint = parsed.fingerprint;
        row.private_blob = encrypt_blob(parsed.pem);
        row.has_passphrase = parsed.encrypted;
        if (pass_known) row.passphrase_enc = encrypt_blob(passphrase);
        row.is_ephemeral = false;
        row.status = "active";
        row.created_at = now;
        try {
            Transaction tx(*db_);
            row.id = insert_key_row(*this, *db_, row);
            tx.commit();
        } catch (const Error& e) {
            crypto::secure_zero(passphrase);
            skip(target, e.code, e.what());
            continue;
        }
        crypto::secure_zero(passphrase);
        audit("key.import", "key", row.id, row.name,
              "从 " + target + " 导入" + (parsed.encrypted ? (pass_known ? "（已保存口令）" : "（口令未验证）") : ""));
        imported.push_back(get_key(row.id));
    }
    json out;
    out["imported"] = imported;
    out["skipped"] = skipped;
    return out;
}

// ---------------------------------------------------------------------------
// ~/.ssh host import (config + known_hosts)
// ---------------------------------------------------------------------------

SshIdentityProbe Service::probe_ssh_identity(const std::string& path) {
    SshIdentityProbe info;
    if (path.empty()) return info;
    fs::path p = fs::path(path).lexically_normal();
    info.path = p.string();
    const std::string filename = p.filename().string();
    if (filename.empty() || filename == "." || filename == ".." || filename[0] == '.' ||
        (filename.size() >= 4 && lower(filename.substr(filename.size() - 4)) == ".pub")) {
        return info;
    }
    fs::path ssh_path(options_.ssh_dir);
    std::error_code ec;
    bool same_parent = false;
    if (fs::exists(p.parent_path(), ec) && fs::exists(ssh_path, ec) && !ec) {
        ec.clear();
        same_parent = fs::equivalent(p.parent_path(), ssh_path, ec) && !ec;
    }
    if (!same_parent) same_parent = p.parent_path().lexically_normal() == ssh_path.lexically_normal();
    if (!same_parent) return info;

    info.inside_ssh_dir = true;
    if (auto content = fsutil::read_text_file(info.path, 512u << 10)) {
        if (sshkey::is_private_key_text(*content)) {
            try {
                sshkey::ParseResult parsed = sshkey::inspect(*content);
                info.parseable = true;
                info.encrypted = parsed.encrypted;
                info.fingerprint = parsed.fingerprint;
                return info;
            } catch (const Error&) {
            }
        }
    }
    // Private key not readable/parseable: a matching .pub sibling still lets us link an existing vault key.
    if (auto pub = fsutil::read_text_file(info.path + ".pub", 16u << 10)) {
        std::istringstream is(*pub);
        std::string type;
        std::string b64;
        if (is >> type >> b64) {
            try {
                std::string blob = crypto::b64_decode(b64);
                if (!blob.empty()) info.fingerprint = crypto::fingerprint(blob);
            } catch (const Error&) {
            }
        }
    }
    return info;
}

std::string Service::display_ssh_path(const std::string& path) const {
    if (path.empty()) return {};
    fs::path p = fs::path(path).lexically_normal();
    fs::path home = fs::path(fsutil::home_dir()).lexically_normal();
    auto pit = p.begin();
    auto hit = home.begin();
    while (pit != p.end() && hit != home.end() && *pit == *hit) {
        ++pit;
        ++hit;
    }
    if (hit == home.end() && pit != p.end()) {
        std::string out = "~";
        for (; pit != p.end(); ++pit) out += "/" + pit->string();
        return out;
    }
    return p.string();
}

std::optional<KeyRow> Service::key_at_deployment_path(const std::string& path) {
    const std::string normalized = fs::path(path).lexically_normal().string();
    Statement st(db_->raw(), "SELECT key_id FROM deployments WHERE path = ?1 ORDER BY id LIMIT 1");
    st.bind(1, db_encrypt_text(normalized, true));
    int64_t key_id = 0;
    if (st.step()) {
        key_id = st.integer(0);
    } else {
        Statement all(db_->raw(), "SELECT key_id, path FROM deployments ORDER BY id ASC");
        while (all.step()) {
            if (db_decrypt_text(all.text(1)) == normalized) {
                key_id = all.integer(0);
                break;
            }
        }
    }
    if (key_id == 0) return std::nullopt;
    try {
        return load_key(key_id);
    } catch (const Error&) {
        return std::nullopt;
    }
}

std::optional<std::pair<KeyRow, std::string>> Service::match_default_identity() {
    for (const char* name : {"id_ed25519", "id_ecdsa", "id_rsa"}) {
        const std::string path = fsutil::join_path(options_.ssh_dir, name);
        SshIdentityProbe info = probe_ssh_identity(path);
        if (!info.parseable || info.fingerprint.empty()) continue;
        if (auto key = find_key_by_fingerprint(info.fingerprint)) return std::make_pair(*key, path);
    }
    return std::nullopt;
}

nlohmann::json Service::scan_ssh_hosts() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();

    const std::string config_path = fsutil::join_path(options_.ssh_dir, "config");
    const std::string known_path = fsutil::join_path(options_.ssh_dir, "known_hosts");
    const std::string local_user = sshconfig::current_username();
    const sshconfig::ConfigParseResult cfg =
        sshconfig::parse_config(config_path, options_.ssh_dir, fsutil::home_dir(), local_user);
    const std::vector<sshconfig::KnownHost> known = sshconfig::parse_known_hosts(known_path);
    std::error_code ec;
    const bool known_exists = fs::is_regular_file(known_path, ec);

    auto find_existing = [&](const std::string& name, const std::string& hostname, int port,
                             const std::string& username) -> std::optional<HostRow> {
        Statement st(db_->raw(), std::string("SELECT ") + kHostCols +
                                     " FROM hosts WHERE name = ?1 OR (hostname = ?2 AND port = ?3 AND username = ?4) "
                                     "ORDER BY CASE WHEN name = ?1 THEN 0 ELSE 1 END, id ASC LIMIT 1");
        st.bind(1, db_encrypt_text(name, true))
            .bind(2, db_encrypt_text(hostname, true))
            .bind(3, port)
            .bind(4, db_encrypt_text(username, true));
        if (st.step()) return read_host_row(*this, st);
        // Legacy plaintext fallback.
        Statement all(db_->raw(), std::string("SELECT ") + kHostCols + " FROM hosts ORDER BY id ASC");
        while (all.step()) {
            HostRow h = read_host_row(*this, all);
            if (h.name == name || (h.hostname == hostname && h.port == port && h.username == username)) return h;
        }
        return std::nullopt;
    };

    auto make_candidate = [&](const std::string& source, const std::string& alias, const std::string& hostname,
                              int port, const std::string& username, const std::string& identity_path,
                              const std::string& key_action, const std::optional<KeyRow>& key,
                              bool encrypted) {
        json c;
        c["source"] = source;
        c["alias"] = alias;
        c["name"] = alias;
        c["hostname"] = hostname;
        c["port"] = port;
        c["username"] = username;
        c["identity_file"] = identity_path;
        c["identity_file_label"] = display_ssh_path(identity_path);
        c["key_action"] = key_action;
        c["key_encrypted"] = encrypted;
        if (key) {
            c["key_id"] = key->id;
            c["key_name"] = key->name;
            c["key_status"] = key->status;
            c["key_active"] = key->status == "active";
        } else {
            c["key_id"] = nullptr;
            c["key_name"] = nullptr;
            c["key_status"] = nullptr;
            c["key_active"] = false;
        }
        auto ex = find_existing(alias, hostname, port, username);
        c["imported"] = ex.has_value();
        c["existing_host_id"] = ex ? json(ex->id) : json(nullptr);
        c["existing_host_name"] = ex ? json(ex->name) : json(nullptr);
        return c;
    };

    json candidates = json::array();
    std::set<std::string> config_endpoints;
    int imported_count = 0;
    int config_count = 0;
    int known_count = 0;

    for (const auto& ch : cfg.hosts) {
        config_endpoints.insert(ch.hostname + "\x1f" + std::to_string(ch.port));
        std::string action = "none";
        std::string chosen_path;
        std::optional<KeyRow> bound_key;
        bool encrypted = false;

        for (const auto& idpath : ch.identity_files) {
            SshIdentityProbe info = probe_ssh_identity(idpath);
            if (info.inside_ssh_dir) {
                if (!info.fingerprint.empty()) {
                    if (auto existing = find_key_by_fingerprint(info.fingerprint)) {
                        action = "bound";
                        chosen_path = idpath;
                        bound_key = existing;
                        encrypted = info.encrypted;
                        break;
                    }
                    if (info.parseable) {
                        action = "will_import";
                        chosen_path = idpath;
                        encrypted = info.encrypted;
                        break;
                    }
                }
                if (chosen_path.empty()) {
                    chosen_path = idpath;
                    action = "none";
                }
            } else {
                if (auto dep_key = key_at_deployment_path(idpath)) {
                    action = "bound";
                    chosen_path = idpath;
                    bound_key = dep_key;
                    break;
                }
                if (chosen_path.empty()) {
                    chosen_path = idpath;
                    action = "external";
                }
            }
        }
        if (ch.identity_files.empty()) {
            if (auto d = match_default_identity()) {
                action = "bound";
                chosen_path = d->second;
                bound_key = d->first;
            }
        }
        json c = make_candidate("config", ch.alias, ch.hostname, ch.port, ch.username, chosen_path, action, bound_key,
                                encrypted);
        if (c["imported"].get<bool>()) ++imported_count;
        ++config_count;
        candidates.push_back(std::move(c));
    }

    for (const auto& kh : known) {
        if (config_endpoints.count(kh.hostname + "\x1f" + std::to_string(kh.port))) continue;
        std::string action = "none";
        std::string chosen_path;
        std::optional<KeyRow> bound_key;
        if (auto d = match_default_identity()) {
            action = "bound";
            chosen_path = d->second;
            bound_key = d->first;
        }
        json c = make_candidate("known_hosts", kh.alias, kh.hostname, kh.port, local_user, chosen_path, action,
                                bound_key, false);
        if (c["imported"].get<bool>()) ++imported_count;
        ++known_count;
        candidates.push_back(std::move(c));
    }

    const int total = static_cast<int>(candidates.size());
    json counts = {{"total", total},
                   {"imported", imported_count},
                   {"importable", total - imported_count},
                   {"config", config_count},
                   {"known_hosts", known_count}};
    return {{"ssh_dir", options_.ssh_dir},
            {"config_exists", cfg.exists},
            {"config_path", config_path},
            {"known_hosts_exists", known_exists},
            {"known_hosts_path", known_path},
            {"candidates", candidates},
            {"counts", counts}};
}

nlohmann::json Service::import_ssh_hosts(const nlohmann::json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    if (!params.contains("items") || !params["items"].is_array()) invalid("缺少参数 items");
    const auto& items = params["items"];
    if (items.empty()) invalid("items 不能为空");
    if (items.size() > 200) invalid("单次最多导入 200 台主机");
    const bool import_referenced = parse_bool(params, "import_keys", true);
    const json passphrases =
        (params.contains("passphrases") && params["passphrases"].is_object()) ? params["passphrases"] : json::object();
    std::optional<int64_t> import_group_id;
    std::string import_group_name;
    if (params.contains("group_id") && !params["group_id"].is_null()) {
        auto gid = optional_int(params, "group_id");
        if (!gid || *gid <= 0) invalid("group_id 参数无效");
        HostGroupRow g = load_host_group(*gid);
        import_group_id = g.id;
        import_group_name = g.name;
    }

    const std::string config_path = fsutil::join_path(options_.ssh_dir, "config");
    const std::string known_path = fsutil::join_path(options_.ssh_dir, "known_hosts");
    const std::string local_user = sshconfig::current_username();
    const sshconfig::ConfigParseResult cfg =
        sshconfig::parse_config(config_path, options_.ssh_dir, fsutil::home_dir(), local_user);
    const std::vector<sshconfig::KnownHost> known = sshconfig::parse_known_hosts(known_path);
    std::set<std::string> config_endpoints;
    for (const auto& ch : cfg.hosts) config_endpoints.insert(ch.hostname + "\x1f" + std::to_string(ch.port));

    auto find_existing = [&](const std::string& name, const std::string& hostname, int port,
                             const std::string& username) -> std::optional<HostRow> {
        Statement st(db_->raw(), std::string("SELECT ") + kHostCols +
                                     " FROM hosts WHERE name = ?1 OR (hostname = ?2 AND port = ?3 AND username = ?4) "
                                     "ORDER BY CASE WHEN name = ?1 THEN 0 ELSE 1 END, id ASC LIMIT 1");
        st.bind(1, db_encrypt_text(name, true))
            .bind(2, db_encrypt_text(hostname, true))
            .bind(3, port)
            .bind(4, db_encrypt_text(username, true));
        if (st.step()) return read_host_row(*this, st);
        // Legacy plaintext fallback.
        Statement all(db_->raw(), std::string("SELECT ") + kHostCols + " FROM hosts ORDER BY id ASC");
        while (all.step()) {
            HostRow h = read_host_row(*this, all);
            if (h.name == name || (h.hostname == hostname && h.port == port && h.username == username)) return h;
        }
        return std::nullopt;
    };

    json imported = json::array();
    json skipped = json::array();
    json imported_keys = json::array();
    json warnings = json::array();
    auto skip = [&](const std::string& source, const std::string& alias, const std::string& code,
                    const std::string& message) {
        skipped.push_back({{"source", source}, {"alias", alias}, {"code", code}, {"message", message}});
    };

    for (const auto& item : items) {
        if (!item.is_object() || !item.contains("source") || !item["source"].is_string() || !item.contains("alias") ||
            !item["alias"].is_string()) {
            skip("", "", "invalid_input", "导入项必须包含 source 与 alias");
            continue;
        }
        const std::string source = item["source"].get<std::string>();
        const std::string alias = item["alias"].get<std::string>();
        if (source != "config" && source != "known_hosts") {
            skip(source, alias, "invalid_input", "不支持的来源: " + source);
            continue;
        }

        // Re-resolve the candidate from the files on disk so the request only selects entries by identity.
        bool found = false;
        std::string hostname;
        int port = 22;
        std::string username;
        std::vector<std::string> identity_files;
        if (source == "config") {
            for (const auto& ch : cfg.hosts) {
                if (ch.alias != alias) continue;
                found = true;
                hostname = ch.hostname;
                port = ch.port;
                username = ch.username;
                identity_files = ch.identity_files;
                break;
            }
            if (!found) {
                skip(source, alias, "not_found", "在 ~/.ssh/config 中找不到该 Host 配置: " + alias);
                continue;
            }
        } else {
            for (const auto& kh : known) {
                if (kh.alias != alias) continue;
                if (config_endpoints.count(kh.hostname + "\x1f" + std::to_string(kh.port))) {
                    skip(source, alias, "duplicate_endpoint", "该主机已在 ~/.ssh/config 中定义，请导入 config 中的条目");
                    found = true;
                    break;
                }
                found = true;
                hostname = kh.hostname;
                port = kh.port;
                username = local_user;
                break;
            }
            if (!found) {
                skip(source, alias, "not_found", "在 ~/.ssh/known_hosts 中找不到该主机: " + alias);
                continue;
            }
            if (hostname.empty()) continue;
        }

        if (auto ex = find_existing(alias, hostname, port, username)) {
            skip(source, alias, "already_imported", "主机「" + ex->name + "」已存在于主机列表中");
            continue;
        }

        const std::string notes = source == "config" ? "从 ~/.ssh/config 导入"
                                                     : "从 ~/.ssh/known_hosts 导入，请补充用户名与认证方式";
        try {
            validate_host_fields(alias, hostname, port, username, "key", notes);
        } catch (const Error& e) {
            skip(source, alias, "invalid_input", e.what());
            continue;
        }

        std::optional<int64_t> key_id;
        std::string key_name;

        if (source == "config") {
            if (identity_files.empty()) {
                if (auto d = match_default_identity(); d && d->first.status == "active") {
                    key_id = d->first.id;
                    key_name = d->first.name;
                }
            } else {
                for (const auto& idpath : identity_files) {
                    SshIdentityProbe info = probe_ssh_identity(idpath);
                    if (info.inside_ssh_dir) {
                        if (info.fingerprint.empty()) continue;
                        if (auto existing = find_key_by_fingerprint(info.fingerprint)) {
                            if (existing->status == "active") {
                                key_id = existing->id;
                                key_name = existing->name;
                                break;
                            }
                            continue; // inactive key: keep looking at other IdentityFile entries
                        }
                        if (import_referenced && info.parseable) {
                            try {
                                json imp = import_keys({{"paths", json::array({idpath})}, {"passphrases", passphrases}});
                                if (!imp["imported"].empty()) {
                                    const auto& k = imp["imported"][0];
                                    key_id = k["id"].get<int64_t>();
                                    key_name = k["name"].get<std::string>();
                                    imported_keys.push_back(k);
                                    break;
                                }
                                if (!imp["skipped"].empty() && imp["skipped"][0].contains("message")) {
                                    warnings.push_back("未能自动导入密钥 " + fs::path(idpath).filename().string() + "：" +
                                                       imp["skipped"][0]["message"].get<std::string>());
                                }
                            } catch (const Error& e) {
                                warnings.push_back("未能自动导入密钥 " + fs::path(idpath).filename().string() + "：" +
                                                   e.what());
                            }
                        }
                    } else if (auto dep_key = key_at_deployment_path(idpath)) {
                        if (dep_key->status == "active") {
                            key_id = dep_key->id;
                            key_name = dep_key->name;
                            break;
                        }
                    }
                }
            }
        } else {
            if (auto d = match_default_identity(); d && d->first.status == "active") {
                key_id = d->first.id;
                key_name = d->first.name;
            }
        }

        const int64_t now = now_ts();
        Statement ins(db_->raw(),
                      "INSERT INTO hosts(name, hostname, port, username, auth_type, key_id, password_enc, notes, "
                      "created_at, updated_at, group_id) VALUES(?1,?2,?3,?4,'key',?5,NULL,?6,?7,?8,?9)");
        ins.bind(1, db_encrypt_text(alias, true))
            .bind(2, db_encrypt_text(hostname, true))
            .bind(3, port)
            .bind(4, db_encrypt_text(username, true));
        if (key_id) ins.bind(5, *key_id);
        else ins.bind_null(5);
        ins.bind(6, db_encrypt_text(notes, false)).bind(7, now).bind(8, now);
        if (import_group_id) ins.bind(9, *import_group_id);
        else ins.bind_null(9);
        ins.exec();
        const int64_t id = sqlite3_last_insert_rowid(db_->raw());

        std::string detail = "从 ~/.ssh/" + std::string(source == "config" ? "config" : "known_hosts") + " 导入 " +
                             username + "@" + hostname + ":" + std::to_string(port);
        if (key_id) detail += "，绑定密钥「" + key_name + "」";
        else detail += "，暂未绑定密钥";
        if (source == "config" && !identity_files.empty()) {
            detail += "（IdentityFile " + display_ssh_path(identity_files.front()) + "）";
        }
        if (import_group_id) detail += "，加入分组「" + import_group_name + "」";
        audit("host.import", "host", id, alias, detail);
        imported.push_back(host_to_json(load_host(id)));
    }

    json out;
    out["imported"] = imported;
    out["skipped"] = skipped;
    out["imported_keys"] = imported_keys;
    out["warnings"] = warnings;
    return out;
}

// ---------------------------------------------------------------------------
// Hosts
// ---------------------------------------------------------------------------

HostRow Service::load_host(int64_t id) {
    Statement st(db_->raw(), std::string("SELECT ") + kHostCols + " FROM hosts WHERE id = ?1");
    st.bind(1, id);
    if (!st.step()) throw Error("not_found", "主机不存在", 404);
    return read_host_row(*this, st);
}

json Service::merge_hosts_by_mac_locked(int64_t host_id, bool keep_current) {
    json report;
    report["survivor_id"] = host_id;
    report["merged_ids"] = json::array();
    report["merged_names"] = json::array();
    HostRow initial = load_host(host_id);
    if (initial.mac_address.empty()) return report;

    const std::string mac = initial.mac_address;
    std::vector<HostRow> matching;
    {
        Statement st(db_->raw(),
                     std::string("SELECT ") + kHostCols + " FROM hosts WHERE mac_address = ?1 ORDER BY id ASC");
        st.bind(1, db_encrypt_text(mac, true));
        while (st.step()) matching.push_back(read_host_row(*this, st));
        if (matching.empty()) {
            Statement all(db_->raw(), std::string("SELECT ") + kHostCols + " FROM hosts ORDER BY id ASC");
            while (all.step()) {
                HostRow h = read_host_row(*this, all);
                if (h.mac_address == mac) matching.push_back(std::move(h));
            }
        }
    }
    if (matching.size() <= 1) return report;

    int64_t survivor_id = keep_current ? host_id : matching.front().id;
    HostRow survivor;
    bool found_survivor = false;
    for (const auto& m : matching) {
        if (m.id == survivor_id) {
            survivor = m;
            found_survivor = true;
            break;
        }
    }
    if (!found_survivor) throw Error("not_found", "主机不存在", 404);

    Transaction tx(*db_);
    bool survivor_changed = false;
    std::set<int64_t> removed_ids;
    auto usable = [](const HostRow& h) {
        return h.auth_type == "key" ? h.key_id.has_value() : h.password_enc.has_value();
    };
    const int64_t now = now_ts();
    for (const auto& dup : matching) {
        if (dup.id == survivor_id) continue;
        const std::string dup_name = dup.name;
        const std::string dup_label = dup.username + "@" + dup.hostname + ":" + std::to_string(dup.port);

        if (!usable(survivor) && usable(dup)) {
            survivor.auth_type = dup.auth_type;
            survivor.key_id = dup.key_id;
            survivor.password_enc = dup.password_enc;
        } else if (survivor.auth_type == "key" && !survivor.key_id && dup.auth_type == "key" && dup.key_id) {
            survivor.key_id = dup.key_id;
        } else if (survivor.auth_type == "password" && !survivor.password_enc && dup.password_enc) {
            survivor.password_enc = dup.password_enc;
        }
        if (!survivor.sudo_password_enc && dup.sudo_password_enc) survivor.sudo_password_enc = dup.sudo_password_enc;
        if (!survivor.group_id && dup.group_id) survivor.group_id = dup.group_id;
        if (!survivor.is_jump && dup.is_jump) survivor.is_jump = true;
        if (survivor.kind == "standard" && dup.kind == "kubernetes") survivor.kind = "kubernetes";
        if (survivor.jump_host_id && *survivor.jump_host_id == dup.id) {
            if (dup.jump_host_id && *dup.jump_host_id != survivor.id && *dup.jump_host_id != dup.id &&
                removed_ids.count(*dup.jump_host_id) == 0) {
                survivor.jump_host_id = dup.jump_host_id;
            } else {
                survivor.jump_host_id.reset();
            }
        }
        if (!survivor.jump_host_id && !survivor.proxy_id && dup.jump_host_id && *dup.jump_host_id != survivor.id &&
            *dup.jump_host_id != dup.id && removed_ids.count(*dup.jump_host_id) == 0) {
            survivor.jump_host_id = dup.jump_host_id;
        }
        if (!survivor.proxy_id && !survivor.jump_host_id && dup.proxy_id) {
            survivor.proxy_id = dup.proxy_id;
        }
        if (dup.probe_status == "ok" && survivor.probe_status != "ok") {
            survivor.probe_status = "ok";
            survivor.last_probe_at = dup.last_probe_at;
            survivor.last_probe_error.clear();
            survivor.last_probe_latency_ms = dup.last_probe_latency_ms;
            survivor.last_probe_banner = dup.last_probe_banner;
        }
        if (dup.last_connected_at &&
            (!survivor.last_connected_at || *dup.last_connected_at > *survivor.last_connected_at)) {
            survivor.last_connected_at = dup.last_connected_at;
        }
        auto append_note = [&](const std::string& text) {
            if (text.empty()) return;
            if (survivor.notes.find(text) != std::string::npos) return;
            if (!survivor.notes.empty()) survivor.notes.push_back('\n');
            survivor.notes += text;
        };
        append_note(dup.notes);
        append_note("自动合并主机「" + dup_name + "」（" + dup_label + "）");
        if (survivor.notes.size() > 2000) {
            size_t cut = 2000;
            while (cut > 0 && (static_cast<unsigned char>(survivor.notes[cut]) & 0xC0) == 0x80) --cut;
            survivor.notes.resize(cut);
        }

        {
            Statement rh(db_->raw(), "UPDATE hosts SET jump_host_id = ?1 WHERE jump_host_id = ?2 AND id <> ?1");
            rh.bind(1, survivor.id).bind(2, dup.id);
            rh.exec();
            Statement pf(db_->raw(), "UPDATE port_forwards SET via_host_id = ?1, updated_at = ?3 WHERE via_host_id = ?2");
            pf.bind(1, survivor.id).bind(2, dup.id).bind(3, now);
            pf.exec();
            Statement kc(db_->raw(), "UPDATE kube_configs SET jump_host_id = ?1 WHERE jump_host_id = ?2");
            kc.bind(1, survivor.id).bind(2, dup.id);
            kc.exec();
            remap_address_jump_references_locked(dup.id, survivor.id);
            Statement del(db_->raw(), "DELETE FROM hosts WHERE id = ?1");
            del.bind(1, dup.id);
            del.exec();
        }
        removed_ids.insert(dup.id);
        report["merged_ids"].push_back(dup.id);
        report["merged_names"].push_back(dup_name);
        audit("host.merge", "host", survivor.id, survivor.name,
              "检测到相同 MAC 地址 " + mac + "，自动合并主机「" + dup_name + "」（" + dup_label + "）到「" +
                  survivor.name + "」");
        survivor_changed = true;
    }

    if (survivor_changed) {
        Statement up(db_->raw(),
                     "UPDATE hosts SET auth_type=?1, key_id=?2, password_enc=?3, sudo_password_enc=?4, notes=?5, "
                     "group_id=?6, is_jump=?7, jump_host_id=?8, kind=?9, probe_status=?10, last_probe_at=?11, "
                     "last_probe_error=?12, last_probe_latency_ms=?13, last_probe_banner=?14, last_connected_at=?15, "
                     "mac_address=?16, updated_at=?17, proxy_id=?19 WHERE id=?18");
        up.bind(1, survivor.auth_type);
        if (survivor.key_id) up.bind(2, *survivor.key_id);
        else up.bind_null(2);
        if (survivor.password_enc) up.bind(3, *survivor.password_enc);
        else up.bind_null(3);
        if (survivor.sudo_password_enc) up.bind(4, *survivor.sudo_password_enc);
        else up.bind_null(4);
        up.bind(5, db_encrypt_text(survivor.notes, false));
        if (survivor.group_id) up.bind(6, *survivor.group_id);
        else up.bind_null(6);
        up.bind(7, survivor.is_jump ? 1 : 0);
        if (survivor.jump_host_id) up.bind(8, *survivor.jump_host_id);
        else up.bind_null(8);
        up.bind(9, survivor.kind).bind(10, survivor.probe_status);
        if (survivor.last_probe_at) up.bind(11, *survivor.last_probe_at);
        else up.bind_null(11);
        up.bind(12, db_encrypt_text(survivor.last_probe_error, false));
        if (survivor.last_probe_latency_ms) up.bind(13, *survivor.last_probe_latency_ms);
        else up.bind_null(13);
        up.bind(14, db_encrypt_text(survivor.last_probe_banner, false));
        if (survivor.last_connected_at) up.bind(15, *survivor.last_connected_at);
        else up.bind_null(15);
        up.bind(16, db_encrypt_text(mac, true)).bind(17, now).bind(18, survivor.id);
        if (survivor.proxy_id) up.bind(19, *survivor.proxy_id);
        else up.bind_null(19);
        up.exec();
    }
    tx.commit();
    report["survivor_id"] = survivor_id;
    return report;
}

namespace {

json host_merge_request_json(const HostMergeRequest& r) {
    json j;
    j["id"] = r.id;
    j["host_id"] = r.host_id;
    j["host_name"] = r.host_name;
    j["duplicate_ids"] = r.duplicate_ids;
    j["duplicate_names"] = r.duplicate_names;
    j["mac_address"] = r.mac_address;
    j["created_at"] = r.created_at;
    return j;
}

} // namespace

json Service::report_host_mac(int64_t host_id, const std::string& raw_mac) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    json out;
    out["mac_address"] = "";
    out["merge_request"] = nullptr;
    if (!unlocked_) return out;
    std::string mac;
    try {
        mac = normalize_mac_address(raw_mac);
    } catch (const Error&) {
        return out;
    }
    if (mac.empty()) return out;
    HostRow host;
    try {
        host = load_host(host_id);
    } catch (const Error&) {
        return out;
    }
    if (host.mac_address != mac) {
        Statement up(db_->raw(), "UPDATE hosts SET mac_address = ?1, updated_at = ?2 WHERE id = ?3");
        up.bind(1, db_encrypt_text(mac, true)).bind(2, now_ts()).bind(3, host_id);
        up.exec();
        host.mac_address = mac;
    }
    out["mac_address"] = mac;

    std::vector<HostRow> duplicates;
    {
        Statement st(db_->raw(),
                     std::string("SELECT ") + kHostCols + " FROM hosts WHERE mac_address = ?1 AND id <> ?2 ORDER BY id ASC");
        st.bind(1, db_encrypt_text(mac, true)).bind(2, host_id);
        while (st.step()) duplicates.push_back(read_host_row(*this, st));
        if (duplicates.empty()) {
            Statement all(db_->raw(), std::string("SELECT ") + kHostCols + " FROM hosts WHERE id <> ?1 ORDER BY id ASC");
            all.bind(1, host_id);
            while (all.step()) {
                HostRow h = read_host_row(*this, all);
                if (h.mac_address == mac) duplicates.push_back(std::move(h));
            }
        }
    }
    if (duplicates.empty()) {
        host_merge_requests_.erase(
            std::remove_if(host_merge_requests_.begin(), host_merge_requests_.end(),
                           [&](const HostMergeRequest& r) { return r.host_id == host_id; }),
            host_merge_requests_.end());
        return out;
    }

    // Re-use an existing pending request involving this host and MAC.
    for (auto& r : host_merge_requests_) {
        if (r.mac_address != mac) continue;
        bool involves = r.host_id == host_id;
        if (!involves) {
            for (int64_t id : r.duplicate_ids) {
                if (id == host_id) {
                    involves = true;
                    break;
                }
            }
        }
        if (!involves) continue;
        if (r.host_id == host_id) {
            r.host_name = host.name;
            r.duplicate_ids.clear();
            r.duplicate_names.clear();
            for (const auto& d : duplicates) {
                r.duplicate_ids.push_back(d.id);
                r.duplicate_names.push_back(d.name);
            }
        }
        out["merge_request"] = host_merge_request_json(r);
        return out;
    }

    std::string signature = std::to_string(host_id) + "|" + mac;
    for (const auto& d : duplicates) signature += "|" + std::to_string(d.id);
    if (dismissed_host_merges_.count(signature) > 0) return out;

    HostMergeRequest req;
    req.id = "hmr_" + crypto::random_hex(8);
    req.host_id = host_id;
    req.host_name = host.name;
    req.mac_address = mac;
    req.created_at = now_ts();
    for (const auto& d : duplicates) {
        req.duplicate_ids.push_back(d.id);
        req.duplicate_names.push_back(d.name);
    }
    host_merge_requests_.push_back(req);
    out["merge_request"] = host_merge_request_json(req);
    return out;
}

json Service::list_host_merge_requests() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    std::vector<HostMergeRequest> kept;
    for (const auto& r : host_merge_requests_) {
        try {
            HostRow host = load_host(r.host_id);
            if (host.mac_address != r.mac_address) continue;
            bool any_dup = false;
            for (int64_t did : r.duplicate_ids) {
                try {
                    HostRow d = load_host(did);
                    if (d.mac_address == r.mac_address && did != r.host_id) any_dup = true;
                } catch (const Error&) {
                }
            }
            if (any_dup) kept.push_back(r);
        } catch (const Error&) {
        }
    }
    host_merge_requests_ = std::move(kept);
    json arr = json::array();
    for (const auto& r : host_merge_requests_) arr.push_back(host_merge_request_json(r));
    return {{"requests", arr}, {"now", now_ts()}};
}

json Service::approve_host_merge_request(const std::string& request_id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    auto it = std::find_if(host_merge_requests_.begin(), host_merge_requests_.end(),
                           [&](const HostMergeRequest& r) { return r.id == request_id; });
    if (it == host_merge_requests_.end()) throw Error("not_found", "主机合并请求不存在或已处理", 404);
    HostMergeRequest req = *it;
    host_merge_requests_.erase(it);
    json report = merge_hosts_by_mac_locked(req.host_id, true);
    // Drop other pending requests that refer to hosts that were merged away.
    std::set<int64_t> merged_ids;
    for (const auto& idv : report["merged_ids"]) merged_ids.insert(idv.get<int64_t>());
    host_merge_requests_.erase(
        std::remove_if(host_merge_requests_.begin(), host_merge_requests_.end(),
                       [&](const HostMergeRequest& r) {
                           return r.host_id == req.host_id || merged_ids.count(r.host_id) > 0 ||
                                  std::any_of(r.duplicate_ids.begin(), r.duplicate_ids.end(),
                                              [&](int64_t id) { return id == req.host_id || merged_ids.count(id) > 0; });
                       }),
        host_merge_requests_.end());
    json out;
    out["request_id"] = request_id;
    out["merged"] = !report["merged_ids"].empty();
    out["survivor_id"] = report["survivor_id"];
    out["merged_ids"] = report["merged_ids"];
    out["merged_names"] = report["merged_names"];
    out["host"] = host_to_json(load_host(req.host_id));
    return out;
}

json Service::dismiss_host_merge_request(const std::string& request_id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    auto it = std::find_if(host_merge_requests_.begin(), host_merge_requests_.end(),
                           [&](const HostMergeRequest& r) { return r.id == request_id; });
    if (it == host_merge_requests_.end()) throw Error("not_found", "主机合并请求不存在或已处理", 404);
    HostMergeRequest req = *it;
    host_merge_requests_.erase(it);
    std::string signature = std::to_string(req.host_id) + "|" + req.mac_address;
    for (int64_t id : req.duplicate_ids) signature += "|" + std::to_string(id);
    dismissed_host_merges_.insert(signature);
    return {{"dismissed", true}, {"request_id", request_id}};
}

json Service::host_to_json(const HostRow& host) {
    json j;
    j["id"] = host.id;
    j["name"] = host.name;
    j["hostname"] = host.hostname;
    j["port"] = host.port;
    j["username"] = host.username;
    j["auth_type"] = host.auth_type;
    j["key_id"] = opt_json(host.key_id);
    j["has_password"] = host.password_enc.has_value();
    j["has_sudo_password"] = host.sudo_password_enc.has_value();
    j["group_id"] = opt_json(host.group_id);
    if (host.group_id) {
        Statement gs(db_->raw(), "SELECT name FROM host_groups WHERE id = ?1");
        gs.bind(1, *host.group_id);
        if (gs.step()) j["group"] = {{"id", *host.group_id}, {"name", db_decrypt_text(gs.text(0))}};
        else j["group"] = nullptr;
    } else {
        j["group"] = nullptr;
    }
    j["is_jump"] = host.is_jump;
    j["jump_host_id"] = opt_json(host.jump_host_id);
    if (host.jump_host_id) {
        try {
            HostRow parent = load_host(*host.jump_host_id);
            j["jump_host"] = {{"id", parent.id}, {"name", parent.name}};
        } catch (const Error&) {
            j["jump_host"] = nullptr;
        }
    } else {
        j["jump_host"] = nullptr;
    }
    j["proxy_id"] = opt_json(host.proxy_id);
    j["proxy"] = nullptr;
    if (host.proxy_id) {
        try {
            j["proxy"] = proxy_to_json(load_proxy(*host.proxy_id));
        } catch (const Error&) {
            j["proxy"] = nullptr;
        }
    }
    const int64_t global_jump_id = read_global_jump_host_id(*db_);
    const bool primary_has_override = address_jump_override(host, host.hostname).has_value();
    const bool primary_uses_proxy = explicit_proxy_id_for_address(host, host.hostname).has_value();
    const bool global_jump_skipped = !primary_uses_proxy && !primary_has_override && !host.jump_host_id && global_jump_id > 0 &&
                                     global_jump_id != host.id && host_bypasses_global_proxy(*db_, host);
    const JumpChain chain = build_jump_chain(host);
    j["jump_chain"] = json::array();
    for (const auto& hop : chain.hosts) j["jump_chain"].push_back(jump_hop_json(hop));
    const bool uses_jump = chain.error.empty() && !chain.hosts.empty();
    j["uses_jump"] = uses_jump;
    j["global_jump_host_id"] = global_jump_id > 0 ? json(global_jump_id) : json(nullptr);
    j["uses_global_jump"] = !primary_uses_proxy && !primary_has_override && !host.jump_host_id && global_jump_id > 0 &&
                            global_jump_id != host.id && !global_jump_skipped && uses_jump;
    j["uses_proxy"] = primary_uses_proxy;
    j["global_jump_skipped"] = global_jump_skipped;
    j["jump_spec"] = uses_jump ? json(chain.spec) : json(nullptr);
    j["jump_error"] = chain.error.empty() ? json(nullptr) : json(chain.error);
    j["jump_dependent_count"] = count_jump_dependents(host.id);
    j["probe"] = host_aggregate_probe_json(host);
    j["kind"] = host.kind;
    j["mac_address"] = host.mac_address;
    j["extra_ips"] = host.extra_ips;
    j["address_jumps"] = host.address_jumps;
    j["address_proxies"] = host.address_proxies;
    j["address_ports"] = host.address_ports;
    j["ignore_known_hosts"] = host.ignore_known_hosts;
    json addresses = host_addresses_json(host);
    for (auto& item : addresses) {
        const std::string address = item.value("address", "");
        const auto proxy_id = explicit_proxy_id_for_address(host, address);
        item["proxy_id"] = proxy_id ? json(*proxy_id) : json(nullptr);
        item["proxy"] = nullptr;
        if (proxy_id) {
            try {
                item["proxy"] = proxy_to_json(load_proxy(*proxy_id));
            } catch (const Error&) {
                item["proxy"] = nullptr;
            }
            item["jump_host_id"] = nullptr;
            item["jump_host"] = nullptr;
            item["jump_source"] = "proxy";
            item["route_mode"] = "proxy";
            continue;
        }
        std::optional<int64_t> jump_id;
        std::string jump_source = "direct";
        if (const auto override_id = address_jump_override(host, address)) {
            if (*override_id > 0) {
                jump_id = *override_id;
                jump_source = "address";
            }
        } else if (host.jump_host_id) {
            jump_id = host.jump_host_id;
            jump_source = "host";
        } else if (global_jump_id > 0 && global_jump_id != host.id && !host_bypasses_global_proxy(*db_, host)) {
            jump_id = global_jump_id;
            jump_source = "global";
        }
        item["jump_host_id"] = jump_id ? json(*jump_id) : json(nullptr);
        item["jump_source"] = jump_source;
        item["route_mode"] = jump_id ? "jump" : "direct";
        if (jump_id) {
            try {
                HostRow parent = load_host(*jump_id);
                item["jump_host"] = {{"id", parent.id}, {"name", parent.name}};
            } catch (const Error&) {
                item["jump_host"] = nullptr;
            }
        } else {
            item["jump_host"] = nullptr;
        }
    }
    j["addresses"] = addresses;
    j["notes"] = host.notes;
    j["created_at"] = host.created_at;
    j["updated_at"] = host.updated_at;
    j["last_connected_at"] = opt_json(host.last_connected_at);
    // active: connected within the last 30 days; history: connected before that; never: no successful probe yet.
    const int64_t now = now_ts();
    std::string activity = "never";
    if (host.last_connected_at) {
        activity = (now - *host.last_connected_at <= kHostActiveWindowSeconds) ? "active" : "history";
    }
    j["activity"] = activity;
    if (host.key_id) {
        try {
            Statement st(db_->raw(), "SELECT id, name, type_id, status, fingerprint FROM keys WHERE id = ?1");
            st.bind(1, *host.key_id);
            if (st.step()) {
                j["key"] = {{"id", st.integer(0)},
                            {"name", db_decrypt_text(st.text(1))},
                            {"type_id", db_decrypt_text(st.text(2))},
                            {"type_label", sshkey::key_type_label(db_decrypt_text(st.text(2)))},
                            {"status", st.text(3)},
                            {"fingerprint", db_decrypt_text(st.text(4))},
                            {"active", st.text(3) == "active"}};
            } else {
                j["key"] = nullptr;
            }
        } catch (const Error&) {
            j["key"] = nullptr;
        }
    } else {
        j["key"] = nullptr;
    }
    return j;
}

json Service::list_hosts(bool include_forbidden) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    json groups = json::array();
    for (const auto& g : list_host_group_rows()) groups.push_back(host_group_to_json(g));
    std::vector<HostRow> rows;
    Statement st(db_->raw(), std::string("SELECT ") + kHostCols + " FROM hosts ORDER BY id ASC");
    while (st.step()) rows.push_back(read_host_row(*this, st));
    int hidden_forbidden = 0;
    if (!include_forbidden) {
        std::vector<HostRow> visible;
        visible.reserve(rows.size());
        for (const auto& h : rows) {
            const SecurityPolicyModes modes = effective_security_policy(h.id);
            if (modes.none == "deny" && modes.low == "deny" && modes.high == "deny") {
                ++hidden_forbidden;
                continue;
            }
            visible.push_back(h);
        }
        rows = std::move(visible);
    }
    std::sort(rows.begin(), rows.end(), [](const HostRow& a, const HostRow& b) {
        const std::string an = [&] {
            std::string s = a.name;
            for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return s;
        }();
        const std::string bn = [&] {
            std::string s = b.name;
            for (char& c : s) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return s;
        }();
        if (an != bn) return an < bn;
        return a.id < b.id;
    });
    json arr = json::array();
    for (const auto& h : rows) arr.push_back(host_to_json(h));
    return {{"hosts", arr}, {"groups", groups}, {"hidden_forbidden_count", hidden_forbidden}, {"now", now_ts()}};
}

json Service::get_host(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    return host_to_json(load_host(id));
}

namespace {

struct HostInput {
    std::string name;
    std::string hostname;
    int port = 22;
    std::string username;
    std::string auth_type = "key";
    std::optional<int64_t> key_id;
    std::optional<std::string> password; // plaintext when newly supplied
    bool password_provided = false;
    std::optional<std::string> sudo_password; // plaintext when newly supplied
    std::string notes;
    std::optional<int64_t> group_id;
    bool is_jump = false;
    std::optional<int64_t> jump_host_id;
    std::string kind = "standard";
    std::vector<std::string> extra_ips;
    json address_jumps = json::object();
    std::optional<int64_t> proxy_id;
    json address_proxies = json::object();
    json address_ports = json::object();
    bool ignore_known_hosts = false;
};

} // namespace

void read_sudo_password_param(const json& params, std::optional<std::string>& target) {
    if (!params.contains("sudo_password")) return;
    const json& sv = params["sudo_password"];
    if (sv.is_null()) {
        target.reset();
        return;
    }
    if (!sv.is_string()) invalid("sudo 密码必须为字符串或 null");
    std::string s = sv.get<std::string>();
    if (s.empty()) {
        target.reset();
        return;
    }
    if (s.size() > 1024) invalid("sudo 密码过长（最多 1024 个字符）");
    if (s.find('\n') != std::string::npos || s.find('\r') != std::string::npos || s.find('\0') != std::string::npos) {
        invalid("sudo 密码不能包含换行或控制字符");
    }
    target = s;
}

json Service::create_host(const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");

    HostInput in;
    in.name = trim(require_string(params, "name"));
    in.hostname = trim(require_string(params, "hostname"));
    auto port_opt = optional_int(params, "port");
    if (port_opt) {
        if (*port_opt < 1 || *port_opt > 65535) invalid("端口号需在 1 到 65535 之间");
        in.port = static_cast<int>(*port_opt);
    }
    in.username = trim(require_string(params, "username"));
    in.auth_type = optional_string(params, "auth_type").value_or("key");
    in.notes = optional_string(params, "notes").value_or("");
    validate_host_fields(in.name, in.hostname, in.port, in.username, in.auth_type, in.notes);
    if (params.contains("group_id") && !params["group_id"].is_null()) {
        auto gid = optional_int(params, "group_id");
        if (!gid) invalid("分组参数无效");
        require_group_exists(*gid);
        in.group_id = *gid;
    }
    in.is_jump = parse_bool(params, "is_jump", false);
    in.ignore_known_hosts = parse_bool(params, "ignore_known_hosts", false);
    in.kind = optional_string(params, "kind").value_or("standard");
    if (in.kind != "standard" && in.kind != "kubernetes") invalid("主机类型必须为 standard 或 kubernetes");
    std::string mac;
    if (params.contains("mac_address") && !params["mac_address"].is_null()) {
        if (!params["mac_address"].is_string()) invalid("MAC 地址必须为字符串");
        mac = normalize_mac_address(params["mac_address"].get<std::string>());
    }
    if (params.contains("extra_ips")) {
        in.extra_ips = normalize_extra_ips_param(params["extra_ips"], in.hostname);
        validate_host_addresses_list(in.extra_ips, in.hostname);
    }
    {
        std::vector<std::string> all_addresses;
        all_addresses.push_back(in.hostname);
        all_addresses.insert(all_addresses.end(), in.extra_ips.begin(), in.extra_ips.end());
        if (params.contains("address_jumps")) {
            in.address_jumps = normalize_address_jumps_param(params["address_jumps"], all_addresses);
        }
        if (params.contains("address_proxies")) {
            in.address_proxies = normalize_address_proxies_param(params["address_proxies"], all_addresses);
        }
        if (params.contains("address_ports")) {
            in.address_ports = normalize_address_ports_param(params["address_ports"], all_addresses);
        }
        ensure_address_routes_disjoint(in.address_jumps, in.address_proxies);
        for (auto it = in.address_jumps.begin(); it != in.address_jumps.end(); ++it) {
            if (it->is_number_integer() || it->is_number_unsigned()) {
                validate_jump_parent(0, it->get<int64_t>());
            }
        }
        for (auto it = in.address_proxies.begin(); it != in.address_proxies.end(); ++it) {
            if (it->is_number_integer() || it->is_number_unsigned()) load_proxy(it->get<int64_t>());
        }
    }
    if (params.contains("jump_host_id") && !params["jump_host_id"].is_null()) {
        auto jid = optional_int(params, "jump_host_id");
        if (!jid || *jid <= 0) invalid("跳板机参数无效");
        validate_jump_parent(0, *jid);
        in.jump_host_id = *jid;
    }
    if (params.contains("proxy_id") && !params["proxy_id"].is_null()) {
        auto pid = optional_int(params, "proxy_id");
        if (!pid || *pid <= 0) invalid("代理参数无效");
        load_proxy(*pid);
        in.proxy_id = *pid;
    }
    if (in.jump_host_id && in.proxy_id) invalid("同一主机默认连接不能同时设置跳板机和代理");

    read_sudo_password_param(params, in.sudo_password);
    std::optional<std::string> sealed_sudo_password;
    if (in.sudo_password) sealed_sudo_password = encrypt_blob(*in.sudo_password);

    std::optional<std::string> sealed_password;
    if (in.auth_type == "key") {
        auto key_id = optional_int(params, "key_id");
        if (!key_id) invalid("密钥认证需要选择一把密钥");
        KeyRow key = load_key(*key_id);
        if (key.status != "active") throw Error("key_inactive", "所选密钥不是活跃状态", 409);
        in.key_id = *key_id;
    } else {
        auto pw = optional_string(params, "password");
        if (!pw || pw->empty()) invalid("密码认证需要填写登录密码");
        if (pw->size() > 1024) invalid("登录密码过长（最多 1024 个字符）");
        sealed_password = encrypt_blob(*pw);
    }

    const int64_t now = now_ts();
    Statement st(db_->raw(),
                 "INSERT INTO hosts(name, hostname, port, username, auth_type, key_id, password_enc, notes, created_at, updated_at, group_id, is_jump, jump_host_id, kind, sudo_password_enc, mac_address, extra_ips, address_probes, address_jumps, proxy_id, address_proxies, address_ports, ignore_known_hosts) "
                 "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12,?13,?14,?15,?16,?17,?18,?19,?20,?21,?22,?23)");
    st.bind(1, db_encrypt_text(in.name, true))
        .bind(2, db_encrypt_text(in.hostname, true))
        .bind(3, in.port)
        .bind(4, db_encrypt_text(in.username, true))
        .bind(5, in.auth_type);
    if (in.key_id) st.bind(6, *in.key_id);
    else st.bind_null(6);
    if (sealed_password) st.bind(7, *sealed_password);
    else st.bind_null(7);
    st.bind(8, db_encrypt_text(in.notes, false)).bind(9, now).bind(10, now);
    if (in.group_id) st.bind(11, *in.group_id);
    else st.bind_null(11);
    st.bind(12, in.is_jump ? 1 : 0);
    if (in.jump_host_id) st.bind(13, *in.jump_host_id);
    else st.bind_null(13);
    st.bind(14, in.kind);
    if (sealed_sudo_password) st.bind(15, *sealed_sudo_password);
    else st.bind_null(15);
    st.bind(16, db_encrypt_text(mac, true));
    st.bind(17, in.extra_ips.empty() ? std::string() : db_encrypt_text(json(in.extra_ips).dump(), false));
    st.bind(18, std::string());
    const std::string address_jumps_plain = in.address_jumps.empty() ? std::string() : in.address_jumps.dump();
    st.bind(19, address_jumps_plain.empty() ? std::string() : db_encrypt_text(address_jumps_plain, false));
    if (in.proxy_id) st.bind(20, *in.proxy_id);
    else st.bind_null(20);
    const std::string address_proxies_plain = in.address_proxies.empty() ? std::string() : in.address_proxies.dump();
    st.bind(21, address_proxies_plain.empty() ? std::string() : db_encrypt_text(address_proxies_plain, false));
    const std::string address_ports_plain = in.address_ports.empty() ? std::string() : in.address_ports.dump();
    st.bind(22, address_ports_plain.empty() ? std::string() : db_encrypt_text(address_ports_plain, false));
    st.bind(23, in.ignore_known_hosts ? 1 : 0);
    st.exec();
    const int64_t id = sqlite3_last_insert_rowid(db_->raw());
    std::string create_detail = "已添加远程主机 " + in.username + "@" + in.hostname + ":" + std::to_string(in.port);
    if (in.group_id) create_detail += "，加入分组「" + load_host_group(*in.group_id).name + "」";
    if (in.jump_host_id) create_detail += "，经跳板机「" + load_host(*in.jump_host_id).name + "」连接";
    if (in.is_jump) create_detail += "，设为跳板机";
    if (in.kind == "kubernetes") create_detail += "，类型为 Kubernetes（K8s）";
    if (!in.extra_ips.empty()) create_detail += "，包含 " + std::to_string(in.extra_ips.size()) + " 个备用 IP";
    if (!in.address_jumps.empty()) create_detail += "，已设置 " + std::to_string(in.address_jumps.size()) + " 个单独 IP 跳板";
    if (!mac.empty()) create_detail += "，MAC " + mac;
    audit("host.create", "host", id, in.name, create_detail);
    json out;
    out["host"] = host_to_json(load_host(id));
    return out;
}

json Service::update_host(int64_t id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    HostRow host = load_host(id);
    const HostRow original = host;
    HostInput in;
    in.name = host.name;
    in.hostname = host.hostname;
    in.port = host.port;
    in.username = host.username;
    in.auth_type = host.auth_type;
    in.key_id = host.key_id;
    in.notes = host.notes;
    in.group_id = host.group_id;
    if (params.contains("group_id")) {
        auto gid = optional_int(params, "group_id");
        if (gid) require_group_exists(*gid);
        in.group_id = gid;
    }
    in.kind = host.kind;
    in.extra_ips = host.extra_ips;
    in.address_jumps = host.address_jumps;
    in.proxy_id = host.proxy_id;
    in.address_proxies = host.address_proxies;
    in.address_ports = host.address_ports;
    in.ignore_known_hosts = host.ignore_known_hosts;
    if (params.contains("ignore_known_hosts")) {
        in.ignore_known_hosts = parse_bool(params, "ignore_known_hosts", host.ignore_known_hosts);
    }
    if (params.contains("kind") && !params["kind"].is_null()) in.kind = require_string(params, "kind");
    if (in.kind != "standard" && in.kind != "kubernetes") invalid("主机类型必须为 standard 或 kubernetes");
    in.is_jump = host.is_jump;
    if (params.contains("is_jump")) in.is_jump = parse_bool(params, "is_jump", host.is_jump);
    in.jump_host_id = host.jump_host_id;
    const bool has_jump_param = params.contains("jump_host_id");
    const bool has_proxy_param = params.contains("proxy_id");
    if (has_jump_param && has_proxy_param && !params["jump_host_id"].is_null() && !params["proxy_id"].is_null()) {
        invalid("同一主机默认连接不能同时设置跳板机和代理");
    }
    if (has_jump_param) {
        auto jid = optional_int(params, "jump_host_id");
        if (jid && *jid <= 0) invalid("跳板机参数无效");
        in.jump_host_id = jid;
        if (jid) in.proxy_id.reset();
    }
    if (has_proxy_param) {
        auto pid = optional_int(params, "proxy_id");
        if (pid && *pid <= 0) invalid("代理参数无效");
        in.proxy_id = pid;
        if (pid) {
            load_proxy(*pid);
            in.jump_host_id.reset();
        }
    }
    if (params.contains("name") && !params["name"].is_null()) in.name = trim(require_string(params, "name"));
    if (params.contains("hostname") && !params["hostname"].is_null()) in.hostname = trim(require_string(params, "hostname"));
    if (params.contains("port") && !params["port"].is_null()) {
        auto p = optional_int(params, "port");
        if (!p) invalid("端口号无效");
        in.port = static_cast<int>(*p);
    }
    if (params.contains("username") && !params["username"].is_null()) in.username = trim(require_string(params, "username"));
    if (params.contains("auth_type") && !params["auth_type"].is_null()) in.auth_type = require_string(params, "auth_type");
    if (params.contains("notes") && !params["notes"].is_null()) in.notes = require_string(params, "notes");
    if (params.contains("extra_ips")) {
        if (params["extra_ips"].is_null()) in.extra_ips.clear();
        else in.extra_ips = normalize_extra_ips_param(params["extra_ips"], in.hostname);
    }
    validate_host_fields(in.name, in.hostname, in.port, in.username, in.auth_type, in.notes);
    validate_host_addresses_list(in.extra_ips, in.hostname);
    {
        std::vector<std::string> all_addresses;
        all_addresses.push_back(in.hostname);
        all_addresses.insert(all_addresses.end(), in.extra_ips.begin(), in.extra_ips.end());
        if (params.contains("address_jumps")) {
            in.address_jumps = normalize_address_jumps_param(params["address_jumps"], all_addresses);
        } else {
            in.address_jumps = filter_address_jumps_to_addresses(in.address_jumps, all_addresses);
        }
        if (params.contains("address_proxies")) {
            in.address_proxies = normalize_address_proxies_param(params["address_proxies"], all_addresses);
        } else {
            in.address_proxies = filter_address_proxies_to_addresses(in.address_proxies, all_addresses);
        }
        if (params.contains("address_ports")) {
            in.address_ports = normalize_address_ports_param(params["address_ports"], all_addresses);
        } else {
            in.address_ports = filter_address_ports_to_addresses(in.address_ports, all_addresses);
        }
        ensure_address_routes_disjoint(in.address_jumps, in.address_proxies);
        for (auto it = in.address_jumps.begin(); it != in.address_jumps.end(); ++it) {
            if (it->is_number_integer() || it->is_number_unsigned()) {
                validate_jump_parent(host.id, it->get<int64_t>());
            }
        }
        for (auto it = in.address_proxies.begin(); it != in.address_proxies.end(); ++it) {
            if (it->is_number_integer() || it->is_number_unsigned()) load_proxy(it->get<int64_t>());
        }
    }

    std::string final_mac = host.mac_address;
    if (params.contains("mac_address") && !params["mac_address"].is_null()) {
        if (!params["mac_address"].is_string()) invalid("MAC 地址必须为字符串");
        final_mac = normalize_mac_address(params["mac_address"].get<std::string>());
    }

    std::optional<std::string> sealed_password = host.password_enc;
    std::optional<std::string> sealed_sudo_password = host.sudo_password_enc;
    {
        std::optional<std::string> plain_sudo;
        read_sudo_password_param(params, plain_sudo);
        if (params.contains("sudo_password")) {
            if (plain_sudo) sealed_sudo_password = encrypt_blob(*plain_sudo);
            else sealed_sudo_password.reset();
        }
    }
    std::optional<int64_t> key_id;
    auto new_password = optional_string(params, "password");
    if (in.auth_type == "key") {
        if (params.contains("key_id")) key_id = optional_int(params, "key_id");
        else key_id = host.key_id;
        if (!key_id) invalid("密钥认证需要选择一把密钥");
        KeyRow key = load_key(*key_id);
        if (key.status != "active") throw Error("key_inactive", "所选密钥不是活跃状态", 409);
        sealed_password.reset();
    } else {
        if (new_password && !new_password->empty()) {
            if (new_password->size() > 1024) invalid("登录密码过长（最多 1024 个字符）");
            sealed_password = encrypt_blob(*new_password);
        }
        if (!sealed_password) invalid("密码认证需要填写登录密码");
        key_id.reset();
    }

    // Removing the jump-host role while other hosts still route through this host would break their chains.
    if (original.is_jump && !in.is_jump) {
        if (read_global_jump_host_id(*db_) == host.id) {
            throw Error("jump_in_use", "该主机当前被设置为全局跳板机，请先在「设置 → 网络与全局跳板机」中清除或更换全局跳板机", 409);
        }
        const int64_t dependents = count_jump_dependents(host.id);
        if (dependents > 0) {
            throw Error("jump_in_use",
                        "有 " + std::to_string(dependents) + " 台主机正在经「" + original.name +
                            "」跳转，请先调整这些主机的跳板机设置后再取消跳板机角色",
                        409);
        }
    }
    if (in.jump_host_id) validate_jump_parent(host.id, *in.jump_host_id);

    const bool endpoint_changed = in.hostname != original.hostname || in.port != original.port;
    const bool extra_changed = in.extra_ips != original.extra_ips;
    HostRow probe_view = host;
    probe_view.hostname = in.hostname;
    probe_view.extra_ips = in.extra_ips;
    probe_view.probe_status = "unknown";
    probe_view.last_probe_at.reset();
    probe_view.last_probe_error.clear();
    probe_view.last_probe_latency_ms.reset();
    probe_view.last_probe_banner.clear();
    json final_probes = json::object();
    if (in.port == original.port && in.address_ports == original.address_ports) {
        for (const auto& address : host_address_list(probe_view)) {
            if (host.address_probes.is_object() && host.address_probes.contains(address) &&
                host.address_probes[address].is_object()) {
                final_probes[address] = host.address_probes[address];
            } else if (address == original.hostname) {
                json legacy = host_probe_state_json(original, address);
                if (legacy.value("status", "unknown") != "unknown") final_probes[address] = legacy;
            }
        }
    }
    probe_view.address_probes = final_probes;
    const json aggregate = host_aggregate_probe_json(probe_view);
    const std::string extra_ips_plain = in.extra_ips.empty() ? std::string() : json(in.extra_ips).dump();
    const std::string probes_plain = final_probes.empty() ? std::string() : final_probes.dump();
    const std::string address_jumps_plain = in.address_jumps.empty() ? std::string() : in.address_jumps.dump();
    const std::string address_proxies_plain = in.address_proxies.empty() ? std::string() : in.address_proxies.dump();
    const std::string address_ports_plain = in.address_ports.empty() ? std::string() : in.address_ports.dump();

    const int64_t now = now_ts();
    Statement st(db_->raw(),
                 "UPDATE hosts SET name = ?1, hostname = ?2, port = ?3, username = ?4, auth_type = ?5, key_id = ?6, "
                 "password_enc = ?7, notes = ?8, updated_at = ?9, group_id = ?10, is_jump = ?11, jump_host_id = ?12, "
                 "kind = ?14, sudo_password_enc = ?15, mac_address = ?16, extra_ips = ?17, address_probes = ?18, "
                 "probe_status = ?19, last_probe_at = ?20, last_probe_error = ?21, last_probe_latency_ms = ?22, "
                 "last_probe_banner = ?23, address_jumps = ?24, proxy_id = ?25, address_proxies = ?26, address_ports = ?27, "
                 "ignore_known_hosts = ?28 WHERE id = ?13");
    st.bind(1, db_encrypt_text(in.name, true))
        .bind(2, db_encrypt_text(in.hostname, true))
        .bind(3, in.port)
        .bind(4, db_encrypt_text(in.username, true))
        .bind(5, in.auth_type);
    if (key_id) st.bind(6, *key_id);
    else st.bind_null(6);
    if (sealed_password) st.bind(7, *sealed_password);
    else st.bind_null(7);
    st.bind(8, db_encrypt_text(in.notes, false)).bind(9, now);
    if (in.group_id) st.bind(10, *in.group_id);
    else st.bind_null(10);
    st.bind(11, in.is_jump ? 1 : 0);
    if (in.jump_host_id) st.bind(12, *in.jump_host_id);
    else st.bind_null(12);
    st.bind(13, id);
    st.bind(14, in.kind);
    if (sealed_sudo_password) st.bind(15, *sealed_sudo_password);
    else st.bind_null(15);
    st.bind(16, db_encrypt_text(final_mac, true));
    st.bind(17, db_encrypt_text(extra_ips_plain, false));
    st.bind(18, db_encrypt_text(probes_plain, false));
    st.bind(19, aggregate.value("status", "unknown"));
    if (aggregate.contains("at") && aggregate["at"].is_number_integer()) st.bind(20, aggregate["at"].get<int64_t>());
    else st.bind_null(20);
    st.bind(21, db_encrypt_text(aggregate.value("error", ""), false));
    if (aggregate.contains("latency_ms") && aggregate["latency_ms"].is_number_integer()) {
        st.bind(22, aggregate["latency_ms"].get<int64_t>());
    } else {
        st.bind_null(22);
    }
    st.bind(23, db_encrypt_text(aggregate.value("banner", ""), false));
    st.bind(24, address_jumps_plain.empty() ? std::string() : db_encrypt_text(address_jumps_plain, false));
    if (in.proxy_id) st.bind(25, *in.proxy_id);
    else st.bind_null(25);
    st.bind(26, address_proxies_plain.empty() ? std::string() : db_encrypt_text(address_proxies_plain, false));
    st.bind(27, address_ports_plain.empty() ? std::string() : db_encrypt_text(address_ports_plain, false));
    st.bind(28, in.ignore_known_hosts ? 1 : 0);
    st.exec();

    std::vector<std::string> changes;
    if (in.group_id != original.group_id) {
        if (in.group_id) changes.push_back("移动到分组「" + load_host_group(*in.group_id).name + "」");
        else changes.push_back("移出分组（未分组）");
    }
    if (in.jump_host_id != original.jump_host_id) {
        if (in.jump_host_id) changes.push_back("改为经跳板机「" + load_host(*in.jump_host_id).name + "」连接");
        else if (in.proxy_id) changes.push_back("改为经代理连接");
        else changes.push_back("改为直连（不使用跳板机）");
    }
    if (in.proxy_id != original.proxy_id && in.proxy_id) {
        try {
            changes.push_back("改为经代理「" + load_proxy(*in.proxy_id).name + "」连接");
        } catch (const Error&) {
        }
    }
    if (in.is_jump != original.is_jump) changes.push_back(in.is_jump ? "设为跳板机" : "取消跳板机角色");
    if (in.kind != original.kind) changes.push_back(in.kind == "kubernetes" ? "主机类型改为 Kubernetes（K8s）" : "主机类型改为普通主机");
    if (in.ignore_known_hosts != original.ignore_known_hosts) {
        changes.push_back(in.ignore_known_hosts ? "忽略主机密钥校验" : "启用主机密钥校验");
    }
    if (in.name != original.name) changes.push_back("名称改为「" + in.name + "」");
    if (in.hostname != original.hostname || in.port != original.port || in.username != original.username) {
        changes.push_back(endpoint_changed ? "更新连接信息（探测状态已更新）" : "更新连接信息");
    }
    if (extra_changed) {
        changes.push_back(in.extra_ips.empty() ? "清除备用 IP 地址" : "更新备用 IP 地址");
    }
    if (in.address_jumps != original.address_jumps) {
        changes.push_back(in.address_jumps.empty() ? "清除单独 IP 跳板设置" : "更新单独 IP 跳板设置");
    }
    if (in.address_proxies != original.address_proxies) {
        changes.push_back(in.address_proxies.empty() ? "清除单独 IP 代理设置" : "更新单独 IP 代理设置");
    }
    if (in.address_ports != original.address_ports) {
        changes.push_back(in.address_ports.empty() ? "清除单独 IP 端口设置" : "更新单独 IP 端口设置");
    }
    if (in.auth_type != original.auth_type) changes.push_back("认证方式改为" + std::string(in.auth_type == "key" ? "密钥认证" : "密码认证"));
    else if (in.auth_type == "key" && key_id != original.key_id) changes.push_back("更换认证密钥");
    if (in.auth_type == "password" && new_password && !new_password->empty()) changes.push_back("更新登录密码");
    if (in.notes != original.notes) changes.push_back("更新备注");
    if (final_mac != original.mac_address) {
        if (final_mac.empty()) changes.push_back("清除 MAC 地址");
        else changes.push_back("更新 MAC 地址为 " + final_mac);
    }
    std::string update_detail = "已更新远程主机配置";
    if (!changes.empty()) {
        update_detail = "更新远程主机：";
        for (size_t ci = 0; ci < changes.size(); ++ci) {
            if (ci) update_detail += "；";
            update_detail += changes[ci];
        }
    }
    audit("host.update", "host", id, in.name, update_detail);
    json out;
    out["host"] = host_to_json(load_host(id));
    return out;
}

json Service::delete_host(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    HostRow host = load_host(id);
    const int64_t dependents = count_jump_dependents(id);
    const bool was_global_jump = read_global_jump_host_id(*db_) == id;
    remap_address_jump_references_locked(id, std::nullopt);
    Statement st(db_->raw(), "DELETE FROM hosts WHERE id = ?1");
    st.bind(1, id);
    st.exec(); // hosts.jump_host_id has ON DELETE SET NULL, so dependents become direct
    {
        Statement del_policy(db_->raw(), "DELETE FROM security_policies WHERE scope = 'host' AND target_id = ?1");
        del_policy.bind(1, id);
        del_policy.exec();
    }
    if (was_global_jump) db_->set_meta("global_jump_host_id", "");
    host_merge_requests_.erase(
        std::remove_if(host_merge_requests_.begin(), host_merge_requests_.end(),
                       [&](const HostMergeRequest& r) {
                           if (r.host_id == id) return true;
                           return std::find(r.duplicate_ids.begin(), r.duplicate_ids.end(), id) != r.duplicate_ids.end();
                       }),
        host_merge_requests_.end());
    std::string detail = "已删除远程主机";
    if (dependents > 0) detail += "；" + std::to_string(dependents) + " 台经它跳转的主机已改为直连";
    if (was_global_jump) detail += "；已清除全局跳板机设置";
    audit("host.delete", "host", id, host.name, detail);
    return {{"deleted", true}};
}

json Service::reveal_host_password(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    HostRow host = load_host(id);
    if (!host.password_enc) throw Error("password_not_stored", "该主机未保存登录密码", 404);
    std::string pw = decrypt_blob(*host.password_enc);
    audit("host.password_revealed", "host", id, host.name, "已查看主机登录密码");
    json out;
    out["password"] = pw;
    crypto::secure_zero(pw);
    return out;
}

bool Service::apply_host_probe_result_locked(int64_t id, const std::string& address, int expected_port,
                                             const ProbeResult& probe) {
    HostRow host;
    try {
        host = load_host(id);
    } catch (const Error& e) {
        if (e.code == "not_found") return false;
        throw;
    }
    const auto addresses = host_address_list(host);
    if (std::find(addresses.begin(), addresses.end(), address) == addresses.end()) return false;
    if (effective_port_for_address(host, address) != expected_port) return false;
    if (probe.proxy_transient) return false;
    const int64_t now = now_ts();
    json probes = host.address_probes.is_object() ? host.address_probes : json::object();
    json entry;
    entry["status"] = probe.ok ? "ok" : "failed";
    entry["at"] = now;
    entry["via_proxy"] = probe.via_proxy;
    if (probe.ok) {
        entry["latency_ms"] = probe.latency_ms;
        entry["error"] = "";
        entry["banner"] = probe.banner;
    } else {
        entry["latency_ms"] = nullptr;
        entry["error"] = probe.error.empty() ? std::string("无法 Ping 通主机") : probe.error;
        entry["banner"] = "";
    }
    probes[address] = entry;
    host.address_probes = probes;
    const json aggregate = host_aggregate_probe_json(host);
    const std::string probes_plain = probes.dump();
    const std::string probe_status = aggregate.value("status", "unknown");
    const std::string probe_error = aggregate.value("error", "");
    const std::string probe_banner = aggregate.value("banner", "");
    const bool has_at = aggregate.contains("at") && aggregate["at"].is_number_integer();
    const bool has_latency = aggregate.contains("latency_ms") && aggregate["latency_ms"].is_number_integer();
    const std::string sql =
        "UPDATE hosts SET address_probes = ?1, probe_status = ?2, last_probe_at = ?3, last_probe_error = ?4, "
        "last_probe_latency_ms = ?5, last_probe_banner = ?6 WHERE id = ?7";
    Statement up(db_->raw(), sql);
    up.bind(1, db_encrypt_text(probes_plain, false));
    up.bind(2, probe_status);
    if (has_at) up.bind(3, aggregate["at"].get<int64_t>());
    else up.bind_null(3);
    up.bind(4, db_encrypt_text(probe_error, false));
    if (has_latency) up.bind(5, aggregate["latency_ms"].get<int64_t>());
    else up.bind_null(5);
    up.bind(6, db_encrypt_text(probe_banner, false));
    up.bind(7, id);
    up.exec();
    return true;
}

json Service::test_host(int64_t id) {
    HostRow host;
    std::vector<std::string> addresses;
    std::vector<int> address_ports;
    std::vector<ProxyEndpoint> route_proxies;
    {
        std::lock_guard<std::recursive_mutex> lk(mu_);
        require_unlocked();
        host = load_host(id);
        addresses = host_address_list(host);
        address_ports.resize(addresses.size());
        route_proxies.resize(addresses.size());
        for (size_t i = 0; i < addresses.size(); ++i) {
            address_ports[i] = effective_port_for_address(host, addresses[i]);
            try {
                if (const auto pid = explicit_proxy_id_for_address(host, addresses[i])) {
                    route_proxies[i] = proxy_endpoint_from_row(load_proxy(*pid));
                } else {
                    route_proxies[i] = proxy_endpoint_for_host_locked(addresses[i]);
                }
            } catch (...) {
                route_proxies[i] = ProxyEndpoint{};
            }
        }
    }
    struct AddressProbe {
        std::string address;
        int port = 0;
        ProbeResult probe;
    };
    std::vector<AddressProbe> results(addresses.size());
    std::atomic<size_t> next_index{0};
    auto worker = [&]() {
        for (;;) {
            const size_t i = next_index.fetch_add(1);
            if (i >= addresses.size()) return;
            results[i].address = addresses[i];
            results[i].port = address_ports[i];
            const ProxyEndpoint& proxy = route_proxies[i];
            results[i].probe = proxy.valid() ? proxy_tcp_probe(proxy, addresses[i], address_ports[i], 3000)
                                             : ping_probe(addresses[i], 3000);
        }
    };
    const size_t worker_count = std::min<size_t>(4, addresses.size());
    std::vector<std::thread> workers;
    workers.reserve(worker_count);
    for (size_t i = 0; i < worker_count; ++i) workers.emplace_back(worker);
    for (auto& t : workers) t.join();

    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    for (const auto& item : results) apply_host_probe_result_locked(id, item.address, item.port, item.probe);

    json address_results = json::array();
    bool any_ok = false;
    std::string best_address;
    int best_latency = 0;
    std::string best_banner;
    bool best_via_proxy = false;
    std::string first_error;
    for (const auto& item : results) {
        json r;
        r["address"] = item.address;
        r["port"] = item.port;
        r["ok"] = item.probe.ok;
        r["latency_ms"] = item.probe.latency_ms;
        r["banner"] = item.probe.banner;
        r["via_proxy"] = item.probe.via_proxy;
        r["error"] = item.probe.error;
        address_results.push_back(std::move(r));
        if (item.probe.ok) {
            if (!any_ok || item.probe.latency_ms < best_latency) {
                any_ok = true;
                best_address = item.address;
                best_latency = item.probe.latency_ms;
                best_banner = item.probe.banner;
                best_via_proxy = item.probe.via_proxy;
            }
        } else if (first_error.empty()) {
            first_error = item.probe.error;
        }
    }
    json out;
    out["ok"] = any_ok;
    out["address"] = best_address;
    out["latency_ms"] = best_latency;
    out["banner"] = best_banner;
    out["via_proxy"] = best_via_proxy;
    out["error"] = any_ok ? std::string() : first_error;
    out["addresses"] = std::move(address_results);
    out["host"] = host_to_json(load_host(id));
    return out;
}

bool Service::host_probe_enabled_locked() const {
    if (options_.host_probe_interval_ms == 0) return false;
    auto raw = db_->get_meta("host_probe_enabled");
    return !raw || *raw != "0";
}

void Service::probe_hosts_cycle() {
    struct ProbeTarget {
        int64_t id = 0;
        std::string address;
        int port = 0;
        ProxyEndpoint proxy;
    };
    std::vector<ProbeTarget> targets;
    {
        std::lock_guard<std::recursive_mutex> lk(mu_);
        if (!unlocked_ || !host_probe_enabled_locked()) return;
        Statement st(db_->raw(), "SELECT id FROM hosts ORDER BY id ASC");
        std::vector<int64_t> host_ids;
        while (st.step()) host_ids.push_back(st.integer(0));
        for (int64_t id : host_ids) {
            HostRow host;
            try {
                host = load_host(id);
            } catch (const Error&) {
                continue;
            }
            for (const auto& address : host_address_list(host)) {
                ProxyEndpoint route_proxy;
                try {
                    if (const auto pid = explicit_proxy_id_for_address(host, address)) {
                        route_proxy = proxy_endpoint_from_row(load_proxy(*pid));
                    } else {
                        route_proxy = proxy_endpoint_for_host_locked(address);
                    }
                } catch (const Error&) {
                    route_proxy = ProxyEndpoint{};
                }
                targets.push_back(ProbeTarget{id, address, effective_port_for_address(host, address), std::move(route_proxy)});
            }
        }
    }
    if (host_probe_stop_.load()) return;
    // Single-threaded sequential probing avoids connection bursts / network storms.
    for (const auto& target : targets) {
        if (host_probe_stop_.load()) return;
        {
            std::lock_guard<std::recursive_mutex> lk(mu_);
            if (!unlocked_ || !host_probe_enabled_locked()) return;
        }
        const ProbeResult probe = target.proxy.valid() ? proxy_tcp_probe(target.proxy, target.address, target.port, 3000)
                                                       : ping_probe(target.address, 3000);
        if (host_probe_stop_.load()) return;
        std::lock_guard<std::recursive_mutex> lk(mu_);
        if (!unlocked_ || !host_probe_enabled_locked()) return;
        try {
            apply_host_probe_result_locked(target.id, target.address, target.port, probe);
        } catch (...) {
        }
    }
    {
        std::lock_guard<std::recursive_mutex> lk(mu_);
        if (!host_probe_enabled_locked()) return;
        next_host_probe_at_ = std::chrono::steady_clock::now() + std::chrono::milliseconds(options_.host_probe_interval_ms);
    }
}

DeployKeyTarget Service::deploy_key_target(int64_t host_id, int64_t key_id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    DeployKeyTarget target;
    target.host = load_host(host_id);
    apply_connection_address(target.host, choose_connection_address(target.host, std::nullopt, false));
    KeyRow key = load_key(key_id);
    if (key.status != "active") {
        throw Error("key_inactive", "所选密钥不是活跃状态，无法部署公钥", 409);
    }
    target.public_key = key.public_key;
    target.key_name = key.name;
    target.key_fingerprint = key.fingerprint;
    if (target.host.password_enc) target.stored_password = decrypt_blob(*target.host.password_enc);
    return target;
}

HostCredentials Service::credentials_for_host_row(const HostRow& host) {
    HostCredentials creds;
    creds.host = host;
    if (host.auth_type == "key") {
        creds.use_key = true;
        if (!host.key_id) {
            throw Error("credentials_missing", "主机「" + host.name + "」尚未绑定认证密钥，无法建立 SSH 连接", 409);
        }
        KeyRow key = load_key(*host.key_id);
        if (key.status != "active") {
            throw Error("credentials_missing", "主机「" + host.name + "」绑定的密钥「" + key.name + "」已失效，无法建立 SSH 连接", 409);
        }
        auto material = open_key_material(key);
        creds.public_key = key.public_key;
        creds.private_key = material.first;
        creds.passphrase = material.second;
    } else {
        creds.use_key = false;
        if (!host.password_enc) {
            throw Error("credentials_missing", "主机「" + host.name + "」未保存登录密码，无法建立 SSH 连接", 409);
        }
        creds.password = decrypt_blob(*host.password_enc);
    }
    creds.proxy = effective_proxy_endpoint_for_host_row_locked(host);
    creds.use_proxy = creds.proxy.valid();
    return creds;
}

HostCredentials Service::host_credentials(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    HostRow host = load_host(id);
    apply_connection_address(host, choose_connection_address(host, std::nullopt, false));
    return credentials_for_host_row(host);
}

std::optional<std::string> Service::host_sudo_password_for_internal_use(int64_t host_id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    HostRow host = load_host(host_id);
    if (host.sudo_password_enc) return decrypt_blob(*host.sudo_password_enc);
    if (host.auth_type == "password" && host.password_enc) return decrypt_blob(*host.password_enc);
    return std::nullopt;
}

std::vector<HostCredentials> Service::jump_credentials_for_target_row(const HostRow& target) {
    const JumpChain chain = build_jump_chain(target);
    if (!chain.error.empty()) throw Error("jump_invalid", "跳板机关系不可用：" + chain.error, 409);
    if (chain.hosts.empty()) return {};
    std::vector<HostCredentials> hops;
    hops.reserve(chain.hosts.size());
    for (auto it = chain.hosts.rbegin(); it != chain.hosts.rend(); ++it) {
        HostRow hop = *it;
        apply_connection_address(hop, choose_connection_address(hop, std::nullopt, false));
        hops.push_back(credentials_for_host_row(hop));
    }
    return hops;
}

std::vector<HostCredentials> Service::host_jump_credentials(int64_t host_id, const std::optional<std::string>& preferred_address) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    HostRow host = load_host(host_id);
    if (preferred_address && !preferred_address->empty()) {
        apply_connection_address(host, choose_connection_address(host, preferred_address, false));
    }
    return jump_credentials_for_target_row(host);
}

std::vector<HostCredentials> Service::host_connection_chain(int64_t host_id, const std::optional<std::string>& preferred_address,
                                                            bool require_choice) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    HostRow target = load_host(host_id);
    apply_connection_address(target, choose_connection_address(target, preferred_address, require_choice));
    std::vector<HostCredentials> hops = jump_credentials_for_target_row(target);
    hops.push_back(credentials_for_host_row(target));
    return hops;
}

void Service::record_audit(const std::string& action, const std::string& entity_type, std::optional<int64_t> entity_id,
                           const std::string& subject, const std::string& detail) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    audit(action, entity_type, entity_id, subject, detail);
}

bool Service::use_system_proxy_locked() const {
    return read_use_system_proxy(*db_);
}

ProxyEndpoint Service::proxy_endpoint_for_host_locked(const std::string& host) {
    if (!unlocked_) return {};
    if (!read_use_system_proxy(*db_)) return {};
    const ProxySettings settings = detect_system_proxy();
    if (!settings.endpoint.valid()) return {};
    if (proxy_bypasses_host(settings, host, read_skip_proxy_for_local_network(*db_))) return {};
    return settings.endpoint;
}

ProxyEndpoint Service::proxy_endpoint_for_host(const std::string& host) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    return proxy_endpoint_for_host_locked(host);
}

void Service::mark_host_connected(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    if (!unlocked_) return;
    Statement st(db_->raw(), "UPDATE hosts SET last_connected_at = ?1 WHERE id = ?2");
    st.bind(1, now_ts()).bind(2, id);
    st.exec();
}

void Service::migrate_manual_connect_history_locked() {
    if (db_->get_meta("host_history_manual_only").value_or("") == "1") return;
    std::map<int64_t, int64_t> last_manual;
    {
        Statement st(db_->raw(),
                     "SELECT ts, action, entity_type, entity_id FROM audit_log WHERE entity_id IS NOT NULL "
                     "ORDER BY ts ASC, id ASC");
        while (st.step()) {
            const int64_t ts = st.integer(0);
            std::string action;
            std::string entity_type;
            try {
                action = db_decrypt_text(st.text(1));
                entity_type = db_decrypt_text(st.text(2));
            } catch (...) {
                continue;
            }
            if (entity_type == "host" && (action == "ssh.connect" || action == "host.connect")) {
                const int64_t host_id = st.integer(3);
                auto it = last_manual.find(host_id);
                if (it == last_manual.end() || ts > it->second) last_manual[host_id] = ts;
            }
        }
    }
    Transaction tx(*db_);
    std::vector<int64_t> host_ids;
    {
        Statement st(db_->raw(), "SELECT id FROM hosts ORDER BY id ASC");
        while (st.step()) host_ids.push_back(st.integer(0));
    }
    for (int64_t host_id : host_ids) {
        auto it = last_manual.find(host_id);
        if (it != last_manual.end()) {
            Statement up(db_->raw(), "UPDATE hosts SET last_connected_at = ?1 WHERE id = ?2");
            up.bind(1, it->second).bind(2, host_id);
            up.exec();
        } else {
            Statement up(db_->raw(), "UPDATE hosts SET last_connected_at = NULL WHERE id = ?1");
            up.bind(1, host_id);
            up.exec();
        }
    }
    db_->set_meta("host_history_manual_only", "1");
    tx.commit();
}

json Service::connect_host(int64_t id, const nlohmann::json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    const bool print_only = parse_bool(params, "print_only", false);
    std::optional<std::string> preferred_address;
    if (params.contains("address") && !params["address"].is_null()) {
        if (!params["address"].is_string()) invalid("连接地址必须为字符串");
        preferred_address = trim(params["address"].get<std::string>());
        if (preferred_address->empty()) invalid("连接地址不能为空");
    }

    HostRow host = load_host(id);
    if (host.probe_status == "failed") {
        throw Error("host_unreachable", "最近一次探测未能连接到该主机，已禁用 SSH 连接；请先重新「检测连接」", 409);
    }
    apply_connection_address(host, choose_connection_address(host, preferred_address, true));
    if (host.username.empty() || host.hostname.empty() || host.hostname[0] == '-') {
        throw Error("invalid_host", "主机地址或用户名无效，无法生成 SSH 连接命令", 409);
    }
    for (unsigned char c : host.hostname) {
        if (std::isspace(c) || c == '/' || c == '\\' || c < 0x20 || c == 0x7f) {
            throw Error("invalid_host", "主机地址包含无效字符，无法生成 SSH 连接命令", 409);
        }
    }
    if (host.port < 1 || host.port > 65535) throw Error("invalid_host", "主机端口无效", 409);

    terminal::SshTarget target;
    target.username = host.username;
    target.hostname = host.hostname;
    target.port = host.port;

    std::vector<std::string> warnings;
    if (host.auth_type == "key") {
        if (!host.key_id) {
            warnings.push_back("主机尚未绑定认证密钥，连接将使用 ssh-agent 或 SSH 默认密钥");
        } else {
            KeyRow key = load_key(*host.key_id);
            if (key.status != "active") {
                warnings.push_back("绑定的密钥「" + key.name + "」已失效，连接将使用 ssh-agent 或 SSH 默认密钥");
            } else {
                std::string identity;
                bool had_deployment = false;
                for (const auto& dep : deployments_for_key(key.id)) {
                    had_deployment = true;
                    if (deployment_file_state(dep.path, dep.private_sha256) == "ok") {
                        identity = dep.path;
                        break;
                    }
                }
                if (!identity.empty()) {
                    target.identity_file = identity;
                } else if (!had_deployment) {
                    warnings.push_back("密钥「" + key.name +
                                       "」尚未导出到 ~/.ssh，连接将使用 ssh-agent 或 SSH 默认密钥；请先在密钥详情中导出");
                } else {
                    warnings.push_back("密钥「" + key.name +
                                       "」的部署文件已缺失或被修改，未附加 -i 参数；请重新导出或在密钥详情中确认");
                }
            }
        }
    }

    const JumpChain chain = build_jump_chain(host);
    if (!chain.error.empty()) {
        throw Error("jump_invalid", "跳板机关系不可用：" + chain.error, 409);
    }
    const std::optional<int64_t> explicit_proxy_id = explicit_proxy_id_for_address(host, host.hostname);
    const bool proxy_route = explicit_proxy_id.has_value();
    target.disable_proxy = !proxy_route && !host.jump_host_id && host_bypasses_global_proxy(*db_, host);
#ifndef _WIN32
    if (chain.hosts.empty() && !target.disable_proxy) {
        ProxyEndpoint proxy;
        if (explicit_proxy_id) {
            proxy = proxy_endpoint_from_row(load_proxy(*explicit_proxy_id));
            if (!proxy.valid()) throw Error("proxy_unavailable", "所选代理配置无效", 409);
        } else {
            proxy = proxy_endpoint_for_host(host.hostname);
        }
        if (proxy.valid()) {
            bool safe_host = !proxy.host.empty();
            for (unsigned char c : proxy.host) {
                if (!(std::isalnum(c) || c == '.' || c == ':' || c == '-' || c == '_')) {
                    safe_host = false;
                    break;
                }
            }
            if (safe_host) {
                const std::string authority = (proxy.host.find(':') != std::string::npos ? "[" + proxy.host + "]" : proxy.host) +
                                              ":" + std::to_string(proxy.port);
                std::string nc_mode = "connect";
                if (proxy.type == ProxyType::Socks5) nc_mode = "5";
                else if (proxy.type == ProxyType::Socks4 || proxy.type == ProxyType::Socks4a) nc_mode = "4";
                target.proxy_command = std::string("nc -X ") + nc_mode + " -x " +
                                       terminal::shell_quote(authority) + " %h %p";
            }
        }
    }
#endif
    if (!chain.hosts.empty()) {
        target.jump_spec = chain.spec;
        // -J lets ssh handle jump-hop authentication via agent / default keys / ~/.ssh/config.
        bool jump_key_hint = false;
        std::string first_jump_with_key;
        for (const auto& jh : chain.hosts) {
            if (jh.auth_type != "key" || !jh.key_id) continue;
            try {
                KeyRow jk = load_key(*jh.key_id);
                if (jk.status != "active") continue;
                for (const auto& dep : deployments_for_key(jk.id)) {
                    if (deployment_file_state(dep.path, dep.private_sha256) == "ok") {
                        jump_key_hint = true;
                        first_jump_with_key = jh.name;
                        break;
                    }
                }
            } catch (const Error&) {
            }
            if (jump_key_hint) break;
        }
        if (jump_key_hint) {
            warnings.push_back("跳板机「" + first_jump_with_key +
                               "」的认证由 ssh-agent / 默认密钥 / ~/.ssh/config 处理（-J 无法为每级跳板单独指定 -i）；目标主机仍使用其绑定密钥");
        }
    }

    const std::string command = terminal::build_ssh_command(target);
    json out;
    out["host_id"] = host.id;
    out["command"] = command;
    out["warnings"] = warnings;
    if (!chain.hosts.empty()) {
        json jump_chain = json::array();
        for (const auto& jh : chain.hosts) jump_chain.push_back(jump_hop_json(jh));
        out["jump"] = {{"spec", chain.spec}, {"chain", jump_chain}};
    } else {
        out["jump"] = nullptr;
    }
    out["proxy"] = nullptr;
    if (explicit_proxy_id) {
        try {
            out["proxy"] = proxy_to_json(load_proxy(*explicit_proxy_id));
        } catch (const Error&) {
        }
    }
    if (print_only) {
        out["ok"] = true;
        out["method"] = "print";
        out["terminal"] = "";
        return out;
    }

    const std::string launch_dir = (fs::path(options_.data_dir) / "launch").string();
    terminal::LaunchResult launch = terminal::open_ssh_in_terminal(command, launch_dir);
    if (!launch.ok) {
        throw Error("terminal_failed", "无法打开系统终端：" + (launch.error.empty() ? "未知错误" : launch.error), 500);
    }
    mark_host_connected(host.id);
    audit("host.connect", "host", host.id, host.name, "在系统终端中打开 SSH 连接：" + command);
    out["ok"] = true;
    out["method"] = "terminal";
    out["terminal"] = launch.method;
    return out;
}

// ---------------------------------------------------------------------------
// Host groups
// ---------------------------------------------------------------------------

HostGroupRow Service::load_host_group(int64_t id) {
    Statement st(db_->raw(),
                 "SELECT g.id, g.name, g.created_at, (SELECT COUNT(*) FROM hosts h WHERE h.group_id = g.id) "
                 "FROM host_groups g WHERE g.id = ?1");
    st.bind(1, id);
    if (!st.step()) throw Error("not_found", "主机分组不存在", 404);
    HostGroupRow g;
    g.id = st.integer(0);
    g.name = db_decrypt_text(st.text(1));
    g.created_at = st.integer(2);
    g.host_count = static_cast<int>(st.integer(3));
    return g;
}

std::vector<HostGroupRow> Service::list_host_group_rows() {
    std::vector<HostGroupRow> out;
    Statement st(db_->raw(),
                 "SELECT g.id, g.name, g.created_at, (SELECT COUNT(*) FROM hosts h WHERE h.group_id = g.id) "
                 "FROM host_groups g ORDER BY g.id ASC");
    while (st.step()) {
        HostGroupRow g;
        g.id = st.integer(0);
        g.name = db_decrypt_text(st.text(1));
        g.created_at = st.integer(2);
        g.host_count = static_cast<int>(st.integer(3));
        out.push_back(std::move(g));
    }
    return out;
}

json Service::host_group_to_json(const HostGroupRow& group) {
    json j;
    j["id"] = group.id;
    j["name"] = group.name;
    j["created_at"] = group.created_at;
    j["host_count"] = group.host_count;
    return j;
}

std::string Service::validate_group_name(const std::string& raw) {
    std::string name = trim(raw);
    if (name.empty() || name.size() > 40) invalid("分组名称长度需在 1 到 40 个字符之间");
    if (has_control_chars(name)) invalid("分组名称不能包含控制字符");
    return name;
}

void Service::require_group_exists(int64_t group_id) {
    load_host_group(group_id);
}

json Service::list_host_groups() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    json arr = json::array();
    for (const auto& g : list_host_group_rows()) arr.push_back(host_group_to_json(g));
    return {{"groups", arr}};
}

json Service::create_host_group(const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    const std::string name = validate_group_name(require_string(params, "name"));
    {
        auto lower_name = [](std::string v) {
            for (char& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return v;
        };
        const std::string needle = lower_name(name);
        for (const auto& g : list_host_group_rows()) {
            if (lower_name(g.name) == needle) throw Error("group_exists", "已存在同名分组「" + name + "」", 409);
        }
    }
    int64_t id = 0;
    {
        Transaction tx(*db_);
        Statement ins(db_->raw(), "INSERT INTO host_groups(name, created_at) VALUES(?1, ?2)");
        ins.bind(1, db_encrypt_text(name, false)).bind(2, now_ts());
        ins.exec();
        id = sqlite3_last_insert_rowid(db_->raw());
        tx.commit();
    }
    audit("host_group.create", "host_group", id, name, "新建主机分组「" + name + "」");
    json out;
    out["group"] = host_group_to_json(load_host_group(id));
    return out;
}

json Service::rename_host_group(int64_t id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    const std::string name = validate_group_name(require_string(params, "name"));
    HostGroupRow group = load_host_group(id);
    {
        auto lower_name = [](std::string v) {
            for (char& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            return v;
        };
        const std::string needle = lower_name(name);
        for (const auto& g : list_host_group_rows()) {
            if (g.id != id && lower_name(g.name) == needle) throw Error("group_exists", "已存在同名分组「" + name + "」", 409);
        }
    }
    if (name == group.name) {
        json out;
        out["group"] = host_group_to_json(group);
        return out;
    }
    {
        Statement up(db_->raw(), "UPDATE host_groups SET name = ?1 WHERE id = ?2");
        up.bind(1, db_encrypt_text(name, false)).bind(2, id);
        up.exec();
    }
    audit("host_group.rename", "host_group", id, name, "分组重命名：「" + group.name + "」→「" + name + "」");
    json out;
    out["group"] = host_group_to_json(load_host_group(id));
    return out;
}

json Service::delete_host_group(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    HostGroupRow group = load_host_group(id);
    int moved = 0;
    {
        Transaction tx(*db_);
        Statement up(db_->raw(), "UPDATE hosts SET group_id = NULL, updated_at = ?1 WHERE group_id = ?2");
        up.bind(1, now_ts()).bind(2, id);
        up.exec();
        moved = sqlite3_changes(db_->raw());
        Statement del(db_->raw(), "DELETE FROM host_groups WHERE id = ?1");
        del.bind(1, id);
        del.exec();
        Statement del_policy(db_->raw(), "DELETE FROM security_policies WHERE scope = 'group' AND target_id = ?1");
        del_policy.bind(1, id);
        del_policy.exec();
        tx.commit();
    }
    std::string detail = "删除分组「" + group.name + "」";
    detail += moved > 0 ? "，" + std::to_string(moved) + " 台主机移至未分组" : "（分组内没有主机）";
    audit("host_group.delete", "host_group", id, group.name, detail);
    json out;
    out["deleted"] = true;
    out["moved_hosts"] = moved;
    return out;
}

json Service::assign_hosts_to_group(int64_t group_id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    HostGroupRow group = load_host_group(group_id);
    if (!params.contains("host_ids") || !params["host_ids"].is_array()) invalid("缺少参数 host_ids");
    const auto& raw_ids = params["host_ids"];
    if (raw_ids.empty()) invalid("host_ids 不能为空");
    if (raw_ids.size() > 500) invalid("单次最多移动 500 台主机");

    json skipped = json::array();
    std::vector<int64_t> targets;
    std::set<int64_t> seen;
    for (const auto& item : raw_ids) {
        if (!item.is_number_integer() && !item.is_number_unsigned()) {
            skipped.push_back({{"host_id", nullptr}, {"code", "invalid_input"}, {"message", "主机 ID 必须为整数"}});
            continue;
        }
        const int64_t hid = item.get<int64_t>();
        if (!seen.insert(hid).second) continue;
        try {
            load_host(hid);
            targets.push_back(hid);
        } catch (const Error&) {
            skipped.push_back({{"host_id", hid}, {"code", "not_found"}, {"message", "主机不存在"}});
        }
    }

    const int64_t now = now_ts();
    {
        Transaction tx(*db_);
        for (int64_t hid : targets) {
            Statement up(db_->raw(), "UPDATE hosts SET group_id = ?1, updated_at = ?2 WHERE id = ?3");
            up.bind(1, group_id).bind(2, now).bind(3, hid);
            up.exec();
        }
        tx.commit();
    }

    if (!targets.empty()) {
        std::string names;
        for (size_t i = 0; i < targets.size() && i < 8; ++i) {
            if (i) names += "、";
            names += load_host(targets[i]).name;
        }
        if (targets.size() > 8) names += " 等";
        audit("host_group.assign", "host_group", group_id, group.name,
              "将 " + std::to_string(targets.size()) + " 台主机加入分组「" + group.name + "」：" + names);
    }

    json hosts_out = json::array();
    for (int64_t hid : targets) hosts_out.push_back(host_to_json(load_host(hid)));
    json out;
    out["assigned"] = targets.size();
    out["skipped"] = skipped;
    out["group"] = host_group_to_json(load_host_group(group_id));
    out["hosts"] = hosts_out;
    return out;
}

// ---------------------------------------------------------------------------
// Three-layer security policy (global -> host group -> host/device)
// ---------------------------------------------------------------------------

namespace {

struct SecurityPolicyRow {
    std::optional<std::string> none;
    std::optional<std::string> low;
    std::optional<std::string> high;
    std::optional<std::string> ssh_mode;
};

bool valid_security_policy_mode(const std::string& mode) {
    return mode == "allow" || mode == "deny" || mode == "approve";
}

SecurityPolicyRow read_security_policy_row(Database& db, const std::string& scope, int64_t target_id) {
    SecurityPolicyRow row;
    Statement st(db.raw(),
                 "SELECT none_mode, low_mode, high_mode, ssh_mode FROM security_policies WHERE scope = ?1 AND target_id = ?2");
    st.bind(1, scope).bind(2, target_id);
    if (st.step()) {
        if (!st.is_null(0)) row.none = lower(trim(st.text(0)));
        if (!st.is_null(1)) row.low = lower(trim(st.text(1)));
        if (!st.is_null(2)) row.high = lower(trim(st.text(2)));
        if (!st.is_null(3)) row.ssh_mode = lower(trim(st.text(3)));
    }
    return row;
}

SecurityPolicyModes apply_security_overrides(SecurityPolicyModes base, const SecurityPolicyRow& row) {
    if (row.none && valid_security_policy_mode(*row.none)) base.none = *row.none;
    if (row.low && valid_security_policy_mode(*row.low)) base.low = *row.low;
    if (row.high && valid_security_policy_mode(*row.high)) base.high = *row.high;
    return base;
}

json security_policy_modes_json(const SecurityPolicyModes& modes) {
    return json{{"none", modes.none}, {"low", modes.low}, {"high", modes.high}};
}

json security_policy_row_json(const SecurityPolicyRow& row) {
    return json{{"none", row.none ? json(*row.none) : json(nullptr)},
                {"low", row.low ? json(*row.low) : json(nullptr)},
                {"high", row.high ? json(*row.high) : json(nullptr)},
                {"ssh_mode", row.ssh_mode ? json(*row.ssh_mode) : json(nullptr)}};
}

bool apply_security_policy_params(const json& params, bool global_scope, SecurityPolicyRow& row, std::string& err) {
    if (!params.is_object()) {
        err = "请求参数必须为 JSON 对象";
        return false;
    }
    bool any = false;
    auto update = [&](const char* key, std::optional<std::string>& slot) {
        if (!params.contains(key)) return;
        any = true;
        const json& v = params[key];
        if (v.is_null() || (v.is_string() && trim(v.get<std::string>()).empty())) {
            if (global_scope) {
                err = std::string("全局安全策略的 ") + key + " 模式不能为空";
                return;
            }
            slot.reset();
            return;
        }
        if (!v.is_string()) {
            err = std::string("安全策略字段 ") + key + " 必须为 allow / deny / approve 或 null";
            return;
        }
        const std::string mode = lower(trim(v.get<std::string>()));
        if (!valid_security_policy_mode(mode)) {
            err = std::string("安全策略字段 ") + key + " 值无效（仅支持 allow / deny / approve）";
            return;
        }
        slot = mode;
    };
    update("none", row.none);
    if (!err.empty()) return false;
    update("low", row.low);
    if (!err.empty()) return false;
    update("high", row.high);
    if (!err.empty()) return false;
    update("ssh_mode", row.ssh_mode);
    if (!err.empty()) return false;
    if (!any) {
        err = "缺少安全策略字段 none / low / high / ssh_mode";
        return false;
    }
    return true;
}

void upsert_security_policy_row(Database& db, const std::string& scope, int64_t target_id,
                                const SecurityPolicyRow& row, int64_t now) {
    if (!row.none && !row.low && !row.high && !row.ssh_mode) {
        Statement del(db.raw(), "DELETE FROM security_policies WHERE scope = ?1 AND target_id = ?2");
        del.bind(1, scope).bind(2, target_id);
        del.exec();
        return;
    }
    Statement st(db.raw(),
                 "INSERT INTO security_policies(scope, target_id, none_mode, low_mode, high_mode, ssh_mode, updated_at) "
                 "VALUES(?1, ?2, ?3, ?4, ?5, ?6, ?7) "
                 "ON CONFLICT(scope, target_id) DO UPDATE SET none_mode = excluded.none_mode, "
                 "low_mode = excluded.low_mode, high_mode = excluded.high_mode, ssh_mode = excluded.ssh_mode, "
                 "updated_at = excluded.updated_at");
    st.bind(1, scope).bind(2, target_id);
    if (row.none) st.bind(3, *row.none); else st.bind_null(3);
    if (row.low) st.bind(4, *row.low); else st.bind_null(4);
    if (row.high) st.bind(5, *row.high); else st.bind_null(5);
    if (row.ssh_mode) st.bind(6, *row.ssh_mode); else st.bind_null(6);
    st.bind(7, now);
    st.exec();
}

std::string security_policy_mode_zh(const std::string& mode) {
    if (mode == "allow") return "允许";
    if (mode == "deny") return "禁止";
    return "审批";
}

std::string security_policy_summary_zh(const SecurityPolicyModes& modes) {
    return "无风险=" + security_policy_mode_zh(modes.none) + "，低风险=" + security_policy_mode_zh(modes.low) +
           "，高风险=" + security_policy_mode_zh(modes.high);
}

std::string security_policy_row_summary_zh(const SecurityPolicyRow& row) {
    std::string out;
    auto add = [&](const char* label, const std::optional<std::string>& mode) {
        if (!mode) return;
        if (!out.empty()) out += "，";
        out += std::string(label) + "=" + security_policy_mode_zh(*mode);
    };
    add("无风险", row.none);
    add("低风险", row.low);
    add("高风险", row.high);
    add("SSH 接管", row.ssh_mode);
    return out;
}

} // namespace

SecurityPolicyModes Service::effective_security_policy(const std::optional<int64_t>& host_id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    SecurityPolicyModes modes; // defaults: none=allow, low/high=approve
    modes = apply_security_overrides(modes, read_security_policy_row(*db_, "global", 0));
    if (!host_id) return modes;
    std::optional<int64_t> group_id;
    try {
        HostRow host = load_host(*host_id);
        group_id = host.group_id;
    } catch (...) {
        return modes;
    }
    if (group_id) modes = apply_security_overrides(modes, read_security_policy_row(*db_, "group", *group_id));
    modes = apply_security_overrides(modes, read_security_policy_row(*db_, "host", *host_id));
    return modes;
}

std::string Service::effective_ssh_takeover_policy(const std::optional<int64_t>& host_id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    std::string mode = "approve";
    auto apply = [&](const SecurityPolicyRow& row) {
        if (row.ssh_mode && valid_security_policy_mode(*row.ssh_mode)) mode = *row.ssh_mode;
    };
    apply(read_security_policy_row(*db_, "global", 0));
    if (!host_id) return mode;
    std::optional<int64_t> group_id;
    try {
        HostRow host = load_host(*host_id);
        group_id = host.group_id;
    } catch (...) {
        return mode;
    }
    if (group_id) apply(read_security_policy_row(*db_, "group", *group_id));
    apply(read_security_policy_row(*db_, "host", *host_id));
    return mode;
}

json Service::get_security_policies() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    SecurityPolicyModes defaults;
    const SecurityPolicyRow global_row = read_security_policy_row(*db_, "global", 0);
    const SecurityPolicyModes global_modes = apply_security_overrides(defaults, global_row);
    const std::string global_ssh = global_row.ssh_mode && valid_security_policy_mode(*global_row.ssh_mode)
                                       ? *global_row.ssh_mode
                                       : std::string("approve");

    std::map<int64_t, HostGroupRow> group_by_id;
    json groups = json::array();
    std::map<int64_t, SecurityPolicyModes> group_effective;
    std::map<int64_t, std::string> group_effective_ssh;
    for (const auto& g : list_host_group_rows()) {
        group_by_id[g.id] = g;
        const SecurityPolicyRow row = read_security_policy_row(*db_, "group", g.id);
        const SecurityPolicyModes effective = apply_security_overrides(global_modes, row);
        group_effective[g.id] = effective;
        std::string ssh_effective = global_ssh;
        if (row.ssh_mode && valid_security_policy_mode(*row.ssh_mode)) ssh_effective = *row.ssh_mode;
        group_effective_ssh[g.id] = ssh_effective;
        groups.push_back({{"id", g.id},
                          {"name", g.name},
                          {"host_count", g.host_count},
                          {"overrides", security_policy_row_json(row)},
                          {"effective", security_policy_modes_json(effective)},
                          {"ssh_override", row.ssh_mode ? json(*row.ssh_mode) : json(nullptr)},
                          {"ssh_effective", ssh_effective}});
    }

    json devices = json::array();
    Statement st(db_->raw(), "SELECT id, name, group_id FROM hosts ORDER BY id ASC");
    while (st.step()) {
        const int64_t hid = st.integer(0);
        const std::string hname = db_decrypt_text(st.text(1));
        std::optional<int64_t> gid;
        if (!st.is_null(2)) gid = st.integer(2);
        SecurityPolicyModes base = global_modes;
        std::string ssh_base = global_ssh;
        std::string gname;
        if (gid) {
            auto git = group_effective.find(*gid);
            if (git != group_effective.end()) base = git->second;
            auto gssh_it = group_effective_ssh.find(*gid);
            if (gssh_it != group_effective_ssh.end()) ssh_base = gssh_it->second;
            auto gname_it = group_by_id.find(*gid);
            if (gname_it != group_by_id.end()) gname = gname_it->second.name;
        }
        const SecurityPolicyRow row = read_security_policy_row(*db_, "host", hid);
        const SecurityPolicyModes effective = apply_security_overrides(base, row);
        std::string ssh_effective = ssh_base;
        if (row.ssh_mode && valid_security_policy_mode(*row.ssh_mode)) ssh_effective = *row.ssh_mode;
        json item = {{"id", hid}, {"name", hname}, {"group_id", gid ? json(*gid) : json(nullptr)},
                     {"group_name", gname.empty() ? json(nullptr) : json(gname)},
                     {"overrides", security_policy_row_json(row)},
                     {"effective", security_policy_modes_json(effective)},
                     {"ssh_override", row.ssh_mode ? json(*row.ssh_mode) : json(nullptr)},
                     {"ssh_effective", ssh_effective}};
        devices.push_back(std::move(item));
    }
    return {{"global", security_policy_modes_json(global_modes)},
            {"ssh_global", global_ssh},
            {"groups", groups},
            {"devices", devices}};
}

json Service::save_global_security_policy(const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    SecurityPolicyRow row = read_security_policy_row(*db_, "global", 0);
    const SecurityPolicyModes defaults;
    SecurityPolicyModes current = apply_security_overrides(defaults, row);
    if (!row.none) row.none = current.none;
    if (!row.low) row.low = current.low;
    if (!row.high) row.high = current.high;
    if (!row.ssh_mode) row.ssh_mode = "approve";
    std::string err;
    if (!apply_security_policy_params(params, true, row, err)) invalid(err);
    upsert_security_policy_row(*db_, "global", 0, row, now_ts());
    SecurityPolicyModes saved;
    saved.none = *row.none;
    saved.low = *row.low;
    saved.high = *row.high;
    audit("security_policy.update", "security_policy", std::nullopt, "全局",
          "更新全局安全策略：" + security_policy_summary_zh(saved) + "，SSH 接管=" + security_policy_mode_zh(*row.ssh_mode));
    return get_security_policies();
}

json Service::save_group_security_policy(int64_t group_id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    HostGroupRow group = load_host_group(group_id);
    SecurityPolicyRow row = read_security_policy_row(*db_, "group", group_id);
    std::string err;
    if (!apply_security_policy_params(params, false, row, err)) invalid(err);
    upsert_security_policy_row(*db_, "group", group_id, row, now_ts());
    SecurityPolicyModes effective = apply_security_overrides(
        apply_security_overrides(SecurityPolicyModes{}, read_security_policy_row(*db_, "global", 0)), row);
    audit("security_policy.update", "security_policy", group_id, "分组：" + group.name,
          "更新分组安全策略「" + group.name + "」：" +
              (row.none || row.low || row.high || row.ssh_mode ? "覆盖项 " + security_policy_row_summary_zh(row)
                                                                  : "清除全部覆盖（继承全局）") +
              "；生效：" + security_policy_summary_zh(effective));
    return get_security_policies();
}

json Service::save_host_security_policy(int64_t host_id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    HostRow host = load_host(host_id);
    SecurityPolicyRow row = read_security_policy_row(*db_, "host", host_id);
    std::string err;
    if (!apply_security_policy_params(params, false, row, err)) invalid(err);
    upsert_security_policy_row(*db_, "host", host_id, row, now_ts());
    SecurityPolicyModes effective = effective_security_policy(host_id);
    audit("security_policy.update", "security_policy", host_id, "设备：" + host.name,
          "更新设备安全策略「" + host.name + "」：" +
              (row.none || row.low || row.high || row.ssh_mode ? "覆盖项 " + security_policy_row_summary_zh(row)
                                                                  : "清除全部覆盖（继承分组/全局）") +
              "；生效：" + security_policy_summary_zh(effective));
    return get_security_policies();
}

// ---------------------------------------------------------------------------
// Host jump role & jump relations
// ---------------------------------------------------------------------------

int64_t Service::count_jump_dependents(int64_t host_id) {
    std::set<int64_t> dependents;
    Statement st(db_->raw(), std::string("SELECT ") + kHostCols + " FROM hosts");
    while (st.step()) {
        HostRow h = read_host_row(*this, st);
        if (h.id == host_id) continue;
        bool depends = h.jump_host_id && *h.jump_host_id == host_id;
        if (!depends && h.address_jumps.is_object()) {
            for (auto it = h.address_jumps.begin(); it != h.address_jumps.end(); ++it) {
                if ((it->is_number_integer() || it->is_number_unsigned()) && it->get<int64_t>() == host_id) {
                    depends = true;
                    break;
                }
            }
        }
        if (depends) dependents.insert(h.id);
    }
    return static_cast<int64_t>(dependents.size());
}

void Service::remap_address_jump_references_locked(int64_t from_id, std::optional<int64_t> to_id) {
    std::vector<std::pair<int64_t, json>> updates;
    {
        Statement st(db_->raw(), std::string("SELECT ") + kHostCols + " FROM hosts");
        while (st.step()) {
            HostRow h = read_host_row(*this, st);
            if (!h.address_jumps.is_object() || h.address_jumps.empty()) continue;
            json next = h.address_jumps;
            bool changed = false;
            for (auto it = next.begin(); it != next.end();) {
                if ((it->is_number_integer() || it->is_number_unsigned()) &&
                    it->get<int64_t>() == from_id) {
                    changed = true;
                    if (to_id && *to_id > 0 && *to_id != h.id) {
                        *it = *to_id;
                        ++it;
                    } else {
                        it = next.erase(it);
                    }
                } else {
                    ++it;
                }
            }
            if (changed) updates.emplace_back(h.id, next);
        }
    }
    if (updates.empty()) return;
    const int64_t now = now_ts();
    for (const auto& item : updates) {
        const std::string plain = item.second.empty() ? std::string() : item.second.dump();
        Statement up(db_->raw(), "UPDATE hosts SET address_jumps = ?1, updated_at = ?2 WHERE id = ?3");
        up.bind(1, plain.empty() ? std::string() : db_encrypt_text(plain, false)).bind(2, now).bind(3, item.first);
        up.exec();
    }
}

void Service::validate_jump_parent(int64_t host_id, int64_t parent_id) {
    if (host_id > 0 && parent_id == host_id) {
        throw Error("jump_cycle", "主机不能以自己作为跳板机", 409);
    }
    HostRow parent;
    try {
        parent = load_host(parent_id);
    } catch (const Error&) {
        throw Error("not_found", "跳板机主机不存在", 404);
    }
    if (!parent.is_jump) {
        throw Error("invalid_jump", "所选主机「" + parent.name + "」尚未设为跳板机，请先开启它的跳板机角色", 409);
    }
    std::set<int64_t> seen;
    if (host_id > 0) seen.insert(host_id);
    int64_t cursor = parent.id;
    int depth = 0;
    while (true) {
        if (host_id > 0 && cursor == host_id) {
            throw Error("jump_cycle", "不能形成循环跳板关系（目标主机已在所选跳板机的上游链路中）", 409);
        }
        if (!seen.insert(cursor).second) throw Error("jump_cycle", "现有跳板关系中存在循环，请先修复", 409);
        if (++depth > 8) throw Error("jump_too_deep", "跳板层级最多 8 级，请精简跳板关系", 409);
        HostRow h = load_host(cursor);
        if (!h.is_jump) {
            throw Error("invalid_jump", "跳板链中的主机「" + h.name + "」未启用跳板机角色", 409);
        }
        std::optional<int64_t> next_hop;
        if (const auto ov = address_jump_override(h, h.hostname)) {
            if (*ov > 0) next_hop = *ov;
        } else {
            next_hop = h.jump_host_id;
        }
        if (!next_hop) break;
        cursor = *next_hop;
    }
}

JumpChain Service::build_jump_chain(const HostRow& start) {
    JumpChain chain;
    std::set<int64_t> seen;
    seen.insert(start.id);
    if (explicit_proxy_id_for_address(start, start.hostname)) {
        return chain; // proxy route overrides jump/global-jump chains
    }
    std::optional<int64_t> next;
    bool direct_override = false;
    if (const auto ov = address_jump_override(start, start.hostname)) {
        if (*ov == 0) direct_override = true;
        else next = *ov;
    } else {
        next = start.jump_host_id;
    }
    if (!next && !direct_override) {
        const int64_t global_jump_id = read_global_jump_host_id(*db_);
        if (global_jump_id > 0 && global_jump_id != start.id && !host_bypasses_global_proxy(*db_, start)) {
            next = global_jump_id;
        }
    }
    while (next) {
        if (!seen.insert(*next).second) {
            chain.error = "检测到循环跳板关系，请检查主机的跳板机设置";
            break;
        }
        if (chain.hosts.size() >= 8) {
            chain.error = "跳板层级超过 8 级，请精简跳板关系";
            break;
        }
        HostRow hop;
        try {
            hop = load_host(*next);
        } catch (const Error&) {
            chain.error = "跳板机主机不存在（可能已被删除）";
            break;
        }
        if (!hop.is_jump) {
            chain.error = "跳板链中的主机「" + hop.name + "」未启用跳板机角色";
            break;
        }
        const bool usable = !hop.username.empty() && !hop.hostname.empty() && hop.hostname[0] != '-' &&
                            hop.port >= 1 && hop.port <= 65535 &&
                            std::none_of(hop.hostname.begin(), hop.hostname.end(), [](unsigned char c) {
                                return std::isspace(c) || c == '/' || c == '\\' || c == ',' || c < 0x20 || c == 0x7f;
                            });
        if (!usable) {
            chain.error = "跳板机「" + hop.name + "」的连接信息无效";
            break;
        }
        chain.hosts.push_back(hop);
        if (const auto hop_ov = address_jump_override(hop, hop.hostname)) {
            next = *hop_ov == 0 ? std::nullopt : std::optional<int64_t>(*hop_ov);
        } else {
            next = hop.jump_host_id;
        }
    }
    if (chain.error.empty()) {
        for (size_t i = 0; i < chain.hosts.size(); ++i) {
            const HostRow& h = chain.hosts[i];
            if (i) chain.spec.push_back(',');
            const bool ipv6 = h.hostname.find(':') != std::string::npos;
            chain.spec += h.username + "@" + (ipv6 ? "[" + h.hostname + "]" : h.hostname);
            if (h.port != 22) chain.spec += ":" + std::to_string(h.port);
        }
        chain.valid = !chain.hosts.empty();
    }
    return chain;
}

nlohmann::json Service::jump_hop_json(const HostRow& hop) {
    json j;
    j["host_id"] = hop.id;
    j["name"] = hop.name;
    j["username"] = hop.username;
    j["hostname"] = hop.hostname;
    j["port"] = hop.port;
    const bool ipv6 = hop.hostname.find(':') != std::string::npos;
    const std::string host_part = ipv6 ? "[" + hop.hostname + "]" : hop.hostname;
    j["target"] = hop.username + "@" + host_part + (hop.port != 22 ? ":" + std::to_string(hop.port) : "");
    j["is_jump"] = hop.is_jump;
    return j;
}

nlohmann::json Service::set_group_jump_host(int64_t group_id, const nlohmann::json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    HostGroupRow group = load_host_group(group_id);
    if (!params.contains("jump_host_id")) invalid("缺少参数 jump_host_id（传 null 表示改为直连）");
    std::optional<int64_t> parent_id = optional_int(params, "jump_host_id");
    std::optional<HostRow> parent;
    if (parent_id) {
        if (*parent_id <= 0) invalid("跳板机参数无效");
        try {
            parent = load_host(*parent_id);
        } catch (const Error&) {
            throw Error("not_found", "跳板机主机不存在", 404);
        }
        if (!parent->is_jump) {
            throw Error("invalid_jump", "所选主机「" + parent->name + "」尚未设为跳板机，请先开启它的跳板机角色", 409);
        }
    }

    std::vector<HostRow> members;
    {
        Statement st(db_->raw(), std::string("SELECT ") + kHostCols + " FROM hosts WHERE group_id = ?1 ORDER BY id ASC");
        st.bind(1, group_id);
        while (st.step()) members.push_back(read_host_row(*this, st));
        std::sort(members.begin(), members.end(), [](const HostRow& a, const HostRow& b) {
            std::string an = a.name, bn = b.name;
            for (char& c : an) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            for (char& c : bn) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
            if (an != bn) return an < bn;
            return a.id < b.id;
        });
    }

    const int64_t now = now_ts();
    int assigned = 0;
    json skipped = json::array();
    std::vector<int64_t> updated_ids;
    if (!parent_id) {
        std::vector<int64_t> to_clear;
        for (const auto& h : members) {
            if (h.jump_host_id || h.proxy_id ||
                (h.address_jumps.is_object() && !h.address_jumps.empty()) ||
                (h.address_proxies.is_object() && !h.address_proxies.empty())) {
                to_clear.push_back(h.id);
            }
        }
        Transaction tx(*db_);
        for (int64_t hid : to_clear) {
            Statement up(db_->raw(),
                         "UPDATE hosts SET jump_host_id = NULL, address_jumps = '', proxy_id = NULL, address_proxies = '', updated_at = ?1 WHERE id = ?2");
            up.bind(1, now).bind(2, hid);
            up.exec();
            updated_ids.push_back(hid);
            ++assigned;
        }
        tx.commit();
    } else {
        std::vector<int64_t> to_update;
        for (const auto& h : members) {
            if (h.id == *parent_id) {
                skipped.push_back({{"host_id", h.id}, {"name", h.name}, {"code", "self"}, {"message", "它本身就是所选跳板机，已跳过"}});
                continue;
            }
            try {
                validate_jump_parent(h.id, *parent_id);
            } catch (const Error& e) {
                skipped.push_back({{"host_id", h.id}, {"name", h.name}, {"code", e.code}, {"message", e.what()}});
                continue;
            }
            to_update.push_back(h.id);
        }
        Transaction tx(*db_);
        for (int64_t hid : to_update) {
            Statement up(db_->raw(),
                         "UPDATE hosts SET jump_host_id = ?1, address_jumps = '', proxy_id = NULL, address_proxies = '', updated_at = ?2 WHERE id = ?3");
            up.bind(1, *parent_id).bind(2, now).bind(3, hid);
            up.exec();
            updated_ids.push_back(hid);
            ++assigned;
        }
        tx.commit();
    }

    if (assigned > 0) {
        std::string detail;
        if (parent) {
            detail = "将分组「" + group.name + "」的 " + std::to_string(assigned) + " 台主机设为经跳板机「" + parent->name + "」连接";
            if (!skipped.empty()) detail += "（跳过 " + std::to_string(skipped.size()) + " 台）";
        } else {
            detail = "将分组「" + group.name + "」的 " + std::to_string(assigned) + " 台主机改为直连（不使用跳板机）";
        }
        audit("host_group.jump", "host_group", group_id, group.name, detail);
    }

    json hosts_out = json::array();
    for (int64_t hid : updated_ids) hosts_out.push_back(host_to_json(load_host(hid)));
    json out;
    out["assigned"] = assigned;
    out["skipped"] = skipped;
    out["group"] = host_group_to_json(load_host_group(group_id));
    out["hosts"] = hosts_out;
    return out;
}

// ---------------------------------------------------------------------------
// Audit
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// ~/.kube directory integration (encrypted kubeconfig vault)
// ---------------------------------------------------------------------------

namespace {

const char* kKubeConfigCols =
    "k.id, k.name, k.filename, k.content_enc, k.content_sha256, k.size, k.current_context, k.cluster_count, "
    "k.context_count, k.user_count, k.created_at, k.updated_at, k.server, k.jump_host_id, COALESCE(h.name, '')";

struct KubeConfigRow {
    int64_t id = 0;
    std::string name;
    std::string filename;
    std::string content_enc;
    std::string sha256;
    int64_t size = 0;
    std::string current_context;
    int clusters = 0;
    int contexts = 0;
    int users = 0;
    int64_t created_at = 0;
    int64_t updated_at = 0;
    std::string server;
    int64_t jump_host_id = 0;
    std::string jump_host_name;
};

KubeConfigRow read_kube_config_row(Service& svc, Statement& st) {
    KubeConfigRow r;
    r.id = st.integer(0);
    r.name = svc.db_decrypt_text(st.text(1));
    r.filename = svc.db_decrypt_text(st.text(2));
    r.content_enc = st.text(3);
    r.sha256 = st.text(4);
    r.size = st.integer(5);
    r.current_context = svc.db_decrypt_text(st.text(6));
    r.clusters = static_cast<int>(st.integer(7));
    r.contexts = static_cast<int>(st.integer(8));
    r.users = static_cast<int>(st.integer(9));
    r.created_at = st.integer(10);
    r.updated_at = st.integer(11);
    r.server = svc.db_decrypt_text(st.text(12));
    r.jump_host_id = st.is_null(13) ? 0 : st.integer(13);
    r.jump_host_name = svc.db_decrypt_text(st.text(14));
    return r;
}

json kube_config_json(const KubeConfigRow& r) {
    json j;
    j["id"] = r.id;
    j["name"] = r.name;
    j["filename"] = r.filename;
    j["sha256"] = r.sha256;
    j["size"] = r.size;
    j["current_context"] = r.current_context;
    j["clusters"] = r.clusters;
    j["contexts"] = r.contexts;
    j["users"] = r.users;
    j["server"] = r.server;
    j["jump_host_id"] = r.jump_host_id > 0 ? json(r.jump_host_id) : json(nullptr);
    j["jump_host"] = r.jump_host_id > 0 ? json{{"id", r.jump_host_id}, {"name", r.jump_host_name}} : json(nullptr);
    j["created_at"] = r.created_at;
    j["updated_at"] = r.updated_at;
    return j;
}

bool valid_kube_filename(const std::string& name) {
    if (name.empty() || name.size() > 100 || name == "." || name == "..") return false;
    unsigned char first = static_cast<unsigned char>(name[0]);
    if (!(std::isalnum(first) || first == '_')) return false;
    for (unsigned char c : name) {
        if (!(std::isalnum(c) || c == '.' || c == '_' || c == '-')) return false;
    }
    return true;
}

int64_t kube_file_mtime(const fs::path& p) {
    std::error_code ec;
    auto ft = fs::last_write_time(p, ec);
    if (ec) return 0;
    auto sctp = std::chrono::time_point_cast<std::chrono::system_clock::duration>(
        ft - fs::file_time_type::clock::now() + std::chrono::system_clock::now());
    return static_cast<int64_t>(std::chrono::system_clock::to_time_t(sctp));
}

KubeConfigRow load_kube_config_row(Service& svc, Database& db, int64_t id) {
    Statement st(db.raw(), std::string("SELECT ") + kKubeConfigCols +
                               " FROM kube_configs k LEFT JOIN hosts h ON h.id = k.jump_host_id WHERE k.id = ?1");
    st.bind(1, id);
    if (!st.step()) throw Error("not_found", "kubeconfig 不存在", 404);
    return read_kube_config_row(svc, st);
}

} // namespace

json Service::scan_kube_dir() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    json candidates = json::array();
    std::error_code ec;
    const bool exists = fs::is_directory(options_.kube_dir, ec);
    if (exists) {
        std::vector<fs::path> files;
        fs::directory_iterator it(options_.kube_dir, fs::directory_options::skip_permission_denied, ec), end;
        for (; !ec && it != end; it.increment(ec)) {
            std::error_code sec;
            auto stt = it->symlink_status(sec);
            if (sec || !fs::is_regular_file(stt)) continue; // skip symlinks, dirs, specials
            files.push_back(it->path());
        }
        std::sort(files.begin(), files.end(), [](const fs::path& a, const fs::path& b) {
            const std::string an = a.filename().string();
            const std::string bn = b.filename().string();
            if (an == "config" && bn != "config") return true;
            if (bn == "config" && an != "config") return false;
            return an < bn;
        });
        for (const auto& path : files) {
            auto content = fsutil::read_text_file(path.string(), 1u << 20);
            if (!content) continue; // unreadable / symlink / larger than 1MB
            const std::string filename = path.filename().string();
            kubeconfig::Summary summary = kubeconfig::summarize(*content);
            const std::string sha = fsutil::sha256_hex(*content);
            const bool safe_name = valid_kube_filename(filename);
            bool imported = false;
            bool update_available = false;
            json config_id = nullptr;
            std::string config_name;
            {
                Statement q(db_->raw(), "SELECT id, name FROM kube_configs WHERE content_sha256 = ?1");
                q.bind(1, sha);
                if (q.step()) {
                    imported = true;
                    config_id = q.integer(0);
                    config_name = db_decrypt_text(q.text(1));
                }
            }
            if (!imported) {
                Statement q(db_->raw(), "SELECT id, name FROM kube_configs WHERE filename = ?1 ORDER BY id ASC LIMIT 1");
                q.bind(1, db_encrypt_text(filename, true));
                if (q.step()) {
                    update_available = true;
                    config_id = q.integer(0);
                    config_name = db_decrypt_text(q.text(1));
                }
            }
            json c;
            c["filename"] = filename;
            c["path"] = path.string();
            c["size"] = content->size();
            c["mtime"] = kube_file_mtime(path);
            c["sha256"] = sha;
            c["valid"] = summary.valid && safe_name;
            c["reason"] = !safe_name ? "文件名包含不支持的字符" : (!summary.valid ? "文件内容不是有效的 kubeconfig" : "");
            c["current_context"] = summary.current_context;
            c["clusters"] = summary.clusters;
            c["contexts"] = summary.contexts;
            c["users"] = summary.users;
            c["servers"] = summary.servers;
            c["imported"] = imported;
            c["update_available"] = update_available;
            c["config_id"] = config_id;
            c["config_name"] = config_name;
            candidates.push_back(std::move(c));
        }
    }
    return {{"kube_dir", options_.kube_dir}, {"exists", exists}, {"candidates", candidates}};
}

json Service::list_kube_configs() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    json arr = json::array();
    Statement st(db_->raw(), std::string("SELECT ") + kKubeConfigCols +
                                 " FROM kube_configs k LEFT JOIN hosts h ON h.id = k.jump_host_id ORDER BY k.id DESC");
    while (st.step()) {
        KubeConfigRow row = read_kube_config_row(*this, st);
        // Backfill the display/jump target server for rows imported before the column existed.
        if (row.server.empty() && !row.content_enc.empty()) {
            try {
                std::string plain = decrypt_blob(row.content_enc);
                ZeroString guard{plain};
                kubeconfig::Summary summary = kubeconfig::summarize(plain);
                if (!summary.current_server.empty()) {
                    row.server = summary.current_server;
                    Statement up(db_->raw(), "UPDATE kube_configs SET server = ?1 WHERE id = ?2");
                    up.bind(1, db_encrypt_text(row.server, false)).bind(2, row.id);
                    up.exec();
                }
            } catch (const std::exception&) {
            }
        }
        arr.push_back(kube_config_json(row));
    }
    return {{"configs", arr}, {"kube_dir", options_.kube_dir}, {"now", now_ts()}};
}

json Service::get_kube_config(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    return kube_config_json(load_kube_config_row(*this, *db_, id));
}

namespace {

std::string yaml_scalar_for_context(const std::string& value) {
    bool plain = !value.empty();
    for (unsigned char c : value) {
        if (!(std::isalnum(c) || c == '.' || c == '_' || c == '-' || c == '/')) {
            plain = false;
            break;
        }
    }
    if (plain) return value;
    std::string out = "\"";
    for (char c : value) {
        if (c == '\\' || c == '"') out.push_back('\\');
        out.push_back(c);
    }
    out.push_back('"');
    return out;
}

std::string rewrite_kubeconfig_current_context(const std::string& content, const std::string& new_context) {
    size_t first_non_space = 0;
    while (first_non_space < content.size() &&
           (content[first_non_space] == ' ' || content[first_non_space] == '\t' || content[first_non_space] == '\r' ||
            content[first_non_space] == '\n')) {
        ++first_non_space;
    }
    if (first_non_space < content.size() && content[first_non_space] == '{') {
        json parsed;
        try {
            parsed = json::parse(content);
        } catch (const std::exception&) {
            throw Error("invalid_kubeconfig", "kubeconfig 不是有效的 JSON", 400);
        }
        if (!parsed.is_object()) throw Error("invalid_kubeconfig", "kubeconfig 不是有效的 JSON 对象", 400);
        parsed["current-context"] = new_context;
        return parsed.dump(2) + "\n";
    }
    std::string bom;
    std::string body = content;
    if (body.size() >= 3 && static_cast<unsigned char>(body[0]) == 0xEF && static_cast<unsigned char>(body[1]) == 0xBB &&
        static_cast<unsigned char>(body[2]) == 0xBF) {
        bom = body.substr(0, 3);
        body.erase(0, 3);
    }
    std::istringstream in(body);
    std::string line;
    std::string out;
    bool replaced = false;
    const std::string new_line = "current-context: " + yaml_scalar_for_context(new_context);
    while (std::getline(in, line)) {
        bool cr = !line.empty() && line.back() == '\r';
        if (cr) line.pop_back();
        if (!replaced && !line.empty() && line[0] != ' ' && line[0] != '\t' && line[0] != '#') {
            const size_t colon = line.find(':');
            if (colon != std::string::npos) {
                const std::string key = trim(line.substr(0, colon));
                if (key == "current-context") {
                    out += new_line;
                    if (cr) out.push_back('\r');
                    out.push_back('\n');
                    replaced = true;
                    continue;
                }
            }
        }
        out += line;
        if (cr) out.push_back('\r');
        out.push_back('\n');
    }
    if (!replaced) {
        out = new_line + "\n" + out;
    }
    return bom.empty() ? out : (bom + out);
}

void validate_editable_kubeconfig(const json& data) {
    if (!data.is_object()) invalid("kubeconfig 必须为 JSON 对象");
    for (const char* field : {"apiVersion", "kind", "current-context"}) {
        if (data.contains(field) && !data[field].is_null() && !data[field].is_string()) {
            invalid(std::string("kubeconfig 顶层字段 ") + field + " 必须为字符串");
        }
    }

    auto validate_named_section = [&](const char* section) {
        std::vector<std::string> names;
        std::set<std::string> seen;
        if (!data.contains(section) || data[section].is_null()) return std::make_pair(names, seen);
        if (!data[section].is_array()) invalid(std::string("kubeconfig 字段 ") + section + " 必须为数组");
        for (size_t i = 0; i < data[section].size(); ++i) {
            const std::string where = std::string(section) + " 第 " + std::to_string(i + 1) + " 项";
            const json& item = data[section][i];
            if (!item.is_object()) invalid(where + " 必须为对象");
            if (!item.contains("name") || !item["name"].is_string()) invalid(where + " 缺少字符串字段 name");
            const std::string name = item["name"].get<std::string>();
            if (trim(name).empty() || name.size() > 253) invalid(where + " 的 name 长度需在 1 到 253 个字符之间");
            if (has_control_chars(name)) invalid(where + " 的 name 不能包含控制字符");
            if (!seen.insert(name).second) invalid(std::string(section) + " 中存在重复名称：" + name);
            names.push_back(name);
        }
        return std::make_pair(names, seen);
    };

    auto clusters = validate_named_section("clusters");
    auto contexts = validate_named_section("contexts");
    auto users = validate_named_section("users");
    if (clusters.first.empty()) invalid("kubeconfig 至少需要一个集群（clusters）");
    if (contexts.first.empty()) invalid("kubeconfig 至少需要一个上下文（contexts）");

    auto check_string_field = [&](const json& obj, const char* field, const std::string& where) {
        if (obj.contains(field) && !obj[field].is_null() && !obj[field].is_string()) {
            invalid(where + " 的字段 " + field + " 必须为字符串");
        }
    };

    for (size_t i = 0; i < (data.contains("clusters") && data["clusters"].is_array() ? data["clusters"].size() : 0); ++i) {
        const json& item = data["clusters"][i];
        const std::string where = "集群「" + item["name"].get<std::string>() + "」";
        if (!item.contains("cluster") || item["cluster"].is_null()) {
            invalid(where + " 缺少 cluster 对象");
        }
        if (!item["cluster"].is_object()) invalid(where + " 的 cluster 必须为对象");
        const json& c = item["cluster"];
        for (const char* f : {"server", "tls-server-name", "proxy-url", "certificate-authority", "certificate-authority-data"}) {
            check_string_field(c, f, where + " 的 cluster");
        }
        if (c.contains("insecure-skip-tls-verify") && !c["insecure-skip-tls-verify"].is_null() &&
            !c["insecure-skip-tls-verify"].is_boolean()) {
            invalid(where + " 的 insecure-skip-tls-verify 必须为布尔值");
        }
    }

    for (size_t i = 0; i < (data.contains("contexts") && data["contexts"].is_array() ? data["contexts"].size() : 0); ++i) {
        const json& item = data["contexts"][i];
        const std::string where = "上下文「" + item["name"].get<std::string>() + "」";
        if (!item.contains("context") || item["context"].is_null()) {
            invalid(where + " 缺少 context 对象");
        }
        if (!item["context"].is_object()) invalid(where + " 的 context 必须为对象");
        const json& c = item["context"];
        if (!c.contains("cluster") || !c["cluster"].is_string() || trim(c["cluster"].get<std::string>()).empty()) {
            invalid(where + " 缺少非空的 cluster 引用");
        }
        const std::string cluster = c["cluster"].get<std::string>();
        if (clusters.second.count(cluster) == 0) invalid(where + " 引用的集群「" + cluster + "」不存在");
        check_string_field(c, "user", where + " 的 context");
        if (c.contains("user") && c["user"].is_string() && !c["user"].get<std::string>().empty()) {
            const std::string user = c["user"].get<std::string>();
            if (users.second.count(user) == 0) invalid(where + " 引用的用户「" + user + "」不存在");
        }
        check_string_field(c, "namespace", where + " 的 context");
    }

    for (size_t i = 0; i < (data.contains("users") && data["users"].is_array() ? data["users"].size() : 0); ++i) {
        const json& item = data["users"][i];
        const std::string where = "用户「" + item["name"].get<std::string>() + "」";
        if (!item.contains("user") || item["user"].is_null()) continue;
        if (!item["user"].is_object()) invalid(where + " 的 user 必须为对象");
        const json& u = item["user"];
        for (const char* f : {"token", "tokenFile", "token-file", "username", "password", "client-certificate",
                              "client-certificate-data", "client-key", "client-key-data"}) {
            check_string_field(u, f, where + " 的 user");
        }
    }

    const std::string current =
        data.contains("current-context") && data["current-context"].is_string() ? data["current-context"].get<std::string>() : "";
    if (!contexts.first.empty()) {
        if (trim(current).empty()) invalid("当前上下文（current-context）不能为空");
        if (contexts.second.count(current) == 0) invalid("当前 kubeconfig 中不存在上下文：" + current);
    } else if (!current.empty() && contexts.second.count(current) == 0) {
        invalid("当前 kubeconfig 中不存在上下文：" + current);
    }
}

} // namespace

json Service::get_kube_config_detail(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    KubeConfigRow row = load_kube_config_row(*this, *db_, id);
    json out = kube_config_json(row);
    std::string plain = decrypt_blob(row.content_enc);
    ZeroString guard{plain};
    kubeconfig::Summary summary = kubeconfig::summarize(plain);
    json contexts = json::array();
    for (const auto& ctx : summary.context_details) {
        contexts.push_back({{"name", ctx.name}, {"cluster", ctx.cluster}, {"server", ctx.server}, {"current", ctx.current}});
    }
    out["available_contexts"] = contexts;
    kubeconfig::Document doc = kubeconfig::parse_document(plain);
    if (!doc.valid) throw Error("invalid_kubeconfig", "kubeconfig 内容无法解析为结构化配置", 400);
    out["format"] = doc.is_json ? "json" : "yaml";
    out["kubeconfig"] = doc.data;
    return out;
}

json Service::update_kube_config(int64_t id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    const bool has_name = params.contains("name");
    const bool has_context = params.contains("current_context");
    const bool has_jump = params.contains("jump_host_id");
    const bool has_kube = params.contains("kubeconfig");
    if (!has_name && !has_context && !has_jump && !has_kube) {
        invalid("至少需要提供 name、current_context、jump_host_id 或 kubeconfig 之一");
    }
    if (has_kube && has_context) invalid("不能同时提供 current_context 与 kubeconfig（请直接在 kubeconfig 中设置 current-context）");
    KubeConfigRow row = load_kube_config_row(*this, *db_, id);

    std::string final_name = row.name;
    if (has_name) {
        if (!params["name"].is_string()) invalid("集群条目名称必须为字符串");
        std::string n = trim(params["name"].get<std::string>());
        if (n.empty() || n.size() > 100) invalid("集群条目名称长度需在 1 到 100 个字符之间");
        if (has_control_chars(n)) invalid("集群条目名称不能包含控制字符");
        final_name = n;
    }

    int64_t final_jump_id = row.jump_host_id;
    std::string jump_name;
    if (has_jump) {
        const json& raw_jump = params["jump_host_id"];
        final_jump_id = 0;
        if (!raw_jump.is_null()) {
            if (!raw_jump.is_number_integer()) invalid("jump_host_id 必须为主机 ID 或 null");
            int64_t jump_id = raw_jump.get<int64_t>();
            if (jump_id < 0) invalid("jump_host_id 必须为正整数或 null");
            if (jump_id > 0) {
                HostRow host = load_host(jump_id);
                if (!host.is_jump) {
                    throw Error("jump_invalid", "只能选择已设为跳板机角色的主机作为集群跳板机", 400);
                }
                jump_name = host.name;
                final_jump_id = jump_id;
            }
        }
    }

    std::optional<std::string> new_content_enc;
    std::optional<std::string> new_sha;
    std::optional<int64_t> new_size;
    std::string final_context = row.current_context;
    std::string final_server = row.server;
    int final_clusters = row.clusters;
    int final_contexts = row.contexts;
    int final_users = row.users;
    if (has_kube) {
        const json& data = params["kubeconfig"];
        validate_editable_kubeconfig(data);
        std::string plain = decrypt_blob(row.content_enc);
        ZeroString plain_guard{plain};
        size_t first_non_space = 0;
        while (first_non_space < plain.size() && std::isspace(static_cast<unsigned char>(plain[first_non_space]))) {
            ++first_non_space;
        }
        const bool as_json = first_non_space < plain.size() && plain[first_non_space] == '{';
        std::string serialized = kubeconfig::serialize_document(data, as_json);
        ZeroString serialized_guard{serialized};
        kubeconfig::Summary after = kubeconfig::summarize(serialized);
        if (!after.valid) throw Error("invalid_kubeconfig", "保存前校验失败：修改后的内容不是有效的 kubeconfig", 400);
        const std::string sha = fsutil::sha256_hex(serialized);
        {
            Statement q(db_->raw(), "SELECT id, name FROM kube_configs WHERE content_sha256 = ?1 AND id <> ?2 LIMIT 1");
            q.bind(1, sha).bind(2, id);
            if (q.step()) {
                throw Error("conflict", "修改后的 kubeconfig 与已有配置「" + db_decrypt_text(q.text(1)) + "」内容相同", 409);
            }
        }
        new_content_enc = encrypt_blob(serialized);
        new_sha = sha;
        new_size = static_cast<int64_t>(serialized.size());
        final_context = after.current_context;
        final_server = after.current_server;
        final_clusters = after.clusters;
        final_contexts = after.contexts;
        final_users = after.users;
    } else if (has_context) {
        if (!params["current_context"].is_string()) invalid("current_context 必须为字符串");
        const std::string target = trim(params["current_context"].get<std::string>());
        if (target.empty()) invalid("当前上下文不能为空");
        std::string plain = decrypt_blob(row.content_enc);
        ZeroString guard{plain};
        kubeconfig::Summary summary = kubeconfig::summarize(plain);
        if (!summary.valid) throw Error("invalid_kubeconfig", "保险库中的 kubeconfig 内容无效，无法修改当前上下文", 400);
        bool found = false;
        for (const auto& ctx : summary.context_details) {
            if (ctx.name == target) {
                found = true;
                break;
            }
        }
        if (!found) invalid("当前 kubeconfig 中不存在上下文：" + target);
        if (summary.current_context != target) {
            std::string rewritten = rewrite_kubeconfig_current_context(plain, target);
            kubeconfig::Summary after = kubeconfig::summarize(rewritten);
            if (!after.valid || after.current_context != target) {
                throw Error("invalid_kubeconfig", "修改 current-context 后 kubeconfig 校验失败", 400);
            }
            const std::string sha = fsutil::sha256_hex(rewritten);
            {
                Statement q(db_->raw(), "SELECT id, name FROM kube_configs WHERE content_sha256 = ?1 AND id <> ?2 LIMIT 1");
                q.bind(1, sha).bind(2, id);
                if (q.step()) {
                    throw Error("conflict", "修改后的 kubeconfig 与已有配置「" + db_decrypt_text(q.text(1)) + "」内容相同", 409);
                }
            }
            new_content_enc = encrypt_blob(rewritten);
            new_sha = sha;
            new_size = static_cast<int64_t>(rewritten.size());
            crypto::secure_zero(rewritten);
            final_context = after.current_context;
            final_server = after.current_server;
            final_clusters = after.clusters;
            final_contexts = after.contexts;
            final_users = after.users;
        } else {
            final_context = target;
        }
    }

    const int64_t now = now_ts();
    Statement up(db_->raw(),
                 "UPDATE kube_configs SET name = ?1, content_enc = ?2, content_sha256 = ?3, size = ?4, current_context = ?5, "
                 "server = ?6, cluster_count = ?7, context_count = ?8, user_count = ?9, jump_host_id = ?10, updated_at = ?11 "
                 "WHERE id = ?12");
    up.bind(1, db_encrypt_text(final_name, false));
    up.bind(2, new_content_enc ? *new_content_enc : row.content_enc);
    up.bind(3, new_sha ? *new_sha : row.sha256);
    up.bind(4, new_size ? *new_size : row.size);
    up.bind(5, db_encrypt_text(final_context, false));
    up.bind(6, db_encrypt_text(final_server, false));
    up.bind(7, final_clusters).bind(8, final_contexts).bind(9, final_users);
    if (final_jump_id > 0) up.bind(10, final_jump_id);
    else up.bind_null(10);
    up.bind(11, now).bind(12, id);
    up.exec();

    KubeConfigRow updated = load_kube_config_row(*this, *db_, id);
    std::vector<std::string> changes;
    if (final_name != row.name) changes.push_back("名称改为「" + final_name + "」");
    if (final_context != row.current_context) {
        changes.push_back("当前上下文改为「" + final_context + "」");
    }
    if (has_kube) {
        changes.push_back("更新 kubeconfig 内容（当前上下文「" + final_context + "」，集群 " + std::to_string(final_clusters) +
                          " / 上下文 " + std::to_string(final_contexts) + " / 用户 " + std::to_string(final_users) + "）");
    }
    if (final_jump_id != row.jump_host_id) {
        if (final_jump_id > 0) changes.push_back("设置跳板机为「" + jump_name + "」");
        else changes.push_back("清除跳板机（改为直连）");
    }
    if (has_name || has_context || has_kube) {
        std::string detail = changes.empty() ? "更新集群条目（无变化）" : "更新集群条目：" + [&] {
            std::string joined;
            for (const auto& c : changes) {
                if (!joined.empty()) joined += "，";
                joined += c;
            }
            return joined;
        }();
        audit("kube_config.update", "kube_config", id, final_name, detail);
    } else {
        audit("kube_config.jump", "kube_config", id, updated.name,
              final_jump_id > 0 ? "设置集群入口跳板机为「" + jump_name + "」" : "清除集群入口跳板机（改为直连）");
    }
    return {{"config", kube_config_json(updated)}};
}

json Service::import_kube_configs(const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    if (!params.contains("filenames") || !params["filenames"].is_array()) invalid("缺少待导入的 kubeconfig 文件列表");
    json imported = json::array();
    json updated = json::array();
    json skipped = json::array();
    for (const auto& raw_name : params["filenames"]) {
        if (!raw_name.is_string()) {
            skipped.push_back({{"filename", ""}, {"code", "invalid_input"}, {"message", "文件名必须为字符串"}});
            continue;
        }
        const std::string filename = raw_name.get<std::string>();
        auto skip = [&](const std::string& code, const std::string& message) {
            skipped.push_back({{"filename", filename}, {"code", code}, {"message", message}});
        };
        if (!valid_kube_filename(filename)) {
            skip("invalid_filename", "文件名仅支持字母、数字、点、下划线和连字符（1-100 个字符）");
            continue;
        }
        const std::string path = fsutil::join_path(options_.kube_dir, filename);
        std::error_code ec;
        auto stt = fs::symlink_status(path, ec);
        if (ec || stt.type() == fs::file_type::not_found) {
            skip("file_not_found", "文件不存在: " + path);
            continue;
        }
        if (!fs::is_regular_file(stt)) {
            skip("unsafe_path", "不是普通文件（不跟随符号链接）: " + path);
            continue;
        }
        auto content = fsutil::read_text_file(path, 1u << 20);
        if (!content) {
            skip("io_error", "无法读取文件（可能超过 1MB）: " + path);
            continue;
        }
        kubeconfig::Summary summary = kubeconfig::summarize(*content);
        if (!summary.valid) {
            skip("invalid_kubeconfig", "文件内容不是有效的 kubeconfig");
            continue;
        }
        const std::string sha = fsutil::sha256_hex(*content);
        {
            Statement q(db_->raw(), "SELECT id, name FROM kube_configs WHERE content_sha256 = ?1");
            q.bind(1, sha);
            if (q.step()) {
                skip("already_imported", "相同内容的 kubeconfig 已存在: " + db_decrypt_text(q.text(1)));
                continue;
            }
        }
        const int64_t now = now_ts();
        int64_t existing_id = 0;
        std::string existing_name;
        {
            Statement q(db_->raw(), "SELECT id, name FROM kube_configs WHERE filename = ?1 ORDER BY id ASC LIMIT 1");
            q.bind(1, db_encrypt_text(filename, true));
            if (q.step()) {
                existing_id = q.integer(0);
                existing_name = db_decrypt_text(q.text(1));
            }
        }
        const int64_t content_size = static_cast<int64_t>(content->size());
        std::string sealed = encrypt_blob(*content);
        crypto::secure_zero(*content);
        if (existing_id > 0) {
            Statement up(db_->raw(),
                         "UPDATE kube_configs SET content_enc = ?1, content_sha256 = ?2, size = ?3, current_context = ?4, "
                         "cluster_count = ?5, context_count = ?6, user_count = ?7, updated_at = ?8, server = ?9 WHERE id = ?10");
            up.bind(1, sealed)
                .bind(2, sha)
                .bind(3, content_size)
                .bind(4, db_encrypt_text(summary.current_context, false));
            up.bind(5, summary.clusters).bind(6, summary.contexts).bind(7, summary.users).bind(8, now);
            up.bind(9, db_encrypt_text(summary.current_server, false)).bind(10, existing_id);
            up.exec();
            KubeConfigRow row = load_kube_config_row(*this, *db_, existing_id);
            audit("kube_config.update", "kube_config", existing_id, existing_name,
                  "从 " + path + " 更新 kubeconfig（" + std::to_string(summary.clusters) + " 个集群，" +
                      (summary.current_context.empty() ? "无当前上下文" : summary.current_context) + "）");
            updated.push_back(kube_config_json(row));
        } else {
            Statement ins(db_->raw(),
                          "INSERT INTO kube_configs(name, filename, content_enc, content_sha256, size, current_context, "
                          "cluster_count, context_count, user_count, created_at, updated_at, server) "
                          "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)");
            ins.bind(1, db_encrypt_text(filename, false))
                .bind(2, db_encrypt_text(filename, true))
                .bind(3, sealed)
                .bind(4, sha);
            ins.bind(5, content_size).bind(6, db_encrypt_text(summary.current_context, false));
            ins.bind(7, summary.clusters).bind(8, summary.contexts).bind(9, summary.users).bind(10, now).bind(11, now);
            ins.bind(12, db_encrypt_text(summary.current_server, false));
            ins.exec();
            const int64_t id = sqlite3_last_insert_rowid(db_->raw());
            KubeConfigRow row = load_kube_config_row(*this, *db_, id);
            audit("kube_config.import", "kube_config", id, filename,
                  "从 " + path + " 导入 kubeconfig（" + std::to_string(summary.clusters) + " 个集群，" +
                      (summary.current_context.empty() ? "无当前上下文" : summary.current_context) + "）");
            imported.push_back(kube_config_json(row));
        }
    }
    return {{"imported", imported}, {"updated", updated}, {"skipped", skipped}};
}

json Service::export_kube_config(int64_t id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    KubeConfigRow row = load_kube_config_row(*this, *db_, id);
    auto filename_opt = optional_string(params, "filename");
    std::string filename = row.filename;
    if (filename_opt) {
        std::string t = trim(*filename_opt);
        if (!t.empty()) filename = t;
    }
    if (!valid_kube_filename(filename)) {
        invalid("文件名需在 1 到 100 个字符之间且仅包含字母、数字、点、下划线和连字符");
    }
    const bool overwrite = parse_bool(params, "overwrite", false);
    std::string dir_err;
    if (!fsutil::ensure_private_dir(options_.kube_dir, dir_err)) {
        throw Error("io_error", "无法准备 .kube 目录: " + dir_err, 500);
    }
    const std::string target = fsutil::join_path(options_.kube_dir, filename);
    std::error_code ec;
    auto stt = fs::symlink_status(target, ec);
    const bool exists = !ec && stt.type() != fs::file_type::not_found;
    if (exists && stt.type() != fs::file_type::regular) {
        throw Error("unsafe_path", "目标路径不是普通文件（可能是符号链接或目录），拒绝写入: " + target, 409);
    }
    std::string content = decrypt_blob(row.content_enc);
    ZeroString guard{content};
    if (exists && !overwrite) {
        auto existing = fsutil::read_text_file(target, 4u << 20);
        if (existing && *existing == content) {
            audit("kube_config.export", "kube_config", id, row.name, "导出到 " + target + "（文件内容已是最新，未重写）");
            json out;
            out["config"] = kube_config_json(row);
            out["path"] = target;
            out["filename"] = filename;
            out["unchanged"] = true;
            return out;
        }
        throw Error("file_exists", "目标文件已存在: " + target, 409);
    }
    auto ws = fsutil::write_secure_file(target, content, 0600, overwrite);
    if (ws == fsutil::WriteStatus::Unsafe) {
        throw Error("unsafe_path", "目标路径不是普通文件，拒绝写入: " + target, 409);
    }
    if (ws == fsutil::WriteStatus::Exists) throw Error("file_exists", "目标文件已存在: " + target, 409);
    if (ws != fsutil::WriteStatus::Ok) throw Error("io_error", "写入文件失败: " + target, 500);
    audit("kube_config.export", "kube_config", id, row.name, "导出到 " + target);
    json out;
    out["config"] = kube_config_json(row);
    out["path"] = target;
    out["filename"] = filename;
    out["unchanged"] = false;
    return out;
}

std::string Service::kube_config_content_for_internal_use(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    KubeConfigRow row = load_kube_config_row(*this, *db_, id);
    return decrypt_blob(row.content_enc);
}

json Service::delete_kube_config(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    KubeConfigRow row = load_kube_config_row(*this, *db_, id);
    Statement st(db_->raw(), "DELETE FROM kube_configs WHERE id = ?1");
    st.bind(1, id);
    st.exec();
    audit("kube_config.delete", "kube_config", id, row.name, "从保险库移除 kubeconfig（本地文件不受影响）");
    return {{"deleted", true}};
}

// ---------------------------------------------------------------------------
// SSH local port forwarding rules
// ---------------------------------------------------------------------------

namespace {

const char* kPortForwardCols =
    "pf.id, pf.name, pf.via_host_id, pf.local_port, pf.remote_host, pf.remote_port, pf.created_at, pf.updated_at, "
    "pf.auto_start, h.name, pf.creator_fingerprint_hash";

PortForwardRow read_port_forward_row(Service& svc, Statement& st) {
    PortForwardRow r;
    r.id = st.integer(0);
    r.name = svc.db_decrypt_text(st.text(1));
    r.via_host_id = st.integer(2);
    r.local_port = static_cast<int>(st.integer(3));
    r.remote_host = svc.db_decrypt_text(st.text(4));
    r.remote_port = static_cast<int>(st.integer(5));
    r.created_at = st.integer(6);
    r.updated_at = st.integer(7);
    r.auto_start = !st.is_null(8) && st.integer(8) != 0;
    if (!st.is_null(9)) r.via_host_name = svc.db_decrypt_text(st.text(9));
    if (!st.is_null(10) && !st.text(10).empty()) r.creator_fingerprint_hash = svc.db_decrypt_text(st.text(10));
    return r;
}

std::string port_forward_summary(const PortForwardRow& r) {
    return "127.0.0.1:" + std::to_string(r.local_port) + " → " + r.remote_host + ":" +
           std::to_string(r.remote_port) + "（经 " + (r.via_host_name.empty() ? "主机 #" + std::to_string(r.via_host_id) : r.via_host_name) +
           "）";
}

} // namespace

PortForwardRow Service::load_port_forward(int64_t id) {
    Statement st(db_->raw(), std::string("SELECT ") + kPortForwardCols +
                                 " FROM port_forwards pf LEFT JOIN hosts h ON h.id = pf.via_host_id WHERE pf.id = ?1");
    st.bind(1, id);
    if (!st.step()) throw Error("not_found", "端口映射不存在", 404);
    return read_port_forward_row(*this, st);
}

json Service::port_forward_to_json(const PortForwardRow& row) {
    json j;
    j["id"] = row.id;
    j["name"] = row.name;
    j["via_host_id"] = row.via_host_id;
    j["via_host_name"] = row.via_host_name;
    j["local_port"] = row.local_port;
    j["remote_host"] = row.remote_host;
    j["remote_port"] = row.remote_port;
    j["created_at"] = row.created_at;
    j["updated_at"] = row.updated_at;
    j["auto_start"] = row.auto_start;
    return j;
}

void Service::validate_port_forward_fields(const std::string& name, int64_t via_host_id, int local_port,
                                           const std::string& remote_host, int remote_port, int64_t exclude_id) {
    if (name.empty() || name.size() > 80) invalid("端口映射名称长度需在 1 到 80 个字符之间");
    if (has_control_chars(name)) invalid("端口映射名称不能包含控制字符");
    if (via_host_id <= 0) invalid("请选择用于转发的 SSH 主机");
    if (local_port < 1 || local_port > 65535) invalid("本地端口需在 1 到 65535 之间");
    if (remote_port < 1 || remote_port > 65535) invalid("目标端口需在 1 到 65535 之间");
    std::string rh = trim(remote_host);
    if (rh.empty() || rh.size() > 253) invalid("目标主机地址无效");
    if (rh[0] == '-') invalid("目标主机地址不能以 - 开头");
    for (unsigned char c : rh) {
        if (std::isspace(c) || c < 0x20 || c == 0x7f || c == '/' || c == '\\') invalid("目标主机地址包含无效字符");
    }
    load_host(via_host_id); // must exist
    Statement dup(db_->raw(), "SELECT id, name FROM port_forwards WHERE local_port = ?1 AND id <> ?2 LIMIT 1");
    dup.bind(1, local_port).bind(2, exclude_id);
    if (dup.step()) {
        throw Error("port_conflict", "本地端口 " + std::to_string(local_port) + " 已被端口映射「" + db_decrypt_text(dup.text(1)) + "」占用", 409);
    }
}

json Service::list_port_forwards() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    json arr = json::array();
    Statement st(db_->raw(), std::string("SELECT ") + kPortForwardCols +
                                 " FROM port_forwards pf LEFT JOIN hosts h ON h.id = pf.via_host_id "
                                 "ORDER BY pf.id ASC");
    while (st.step()) arr.push_back(port_forward_to_json(read_port_forward_row(*this, st)));
    return {{"forwards", arr}, {"now", now_ts()}};
}

json Service::get_port_forward(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    return port_forward_to_json(load_port_forward(id));
}

json Service::create_port_forward(const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    std::string name = trim(require_string(params, "name"));
    auto via = optional_int(params, "via_host_id");
    auto local = optional_int(params, "local_port");
    auto remote_port = optional_int(params, "remote_port");
    if (!via) invalid("缺少参数 via_host_id");
    if (!local) invalid("缺少参数 local_port");
    if (!remote_port) invalid("缺少参数 remote_port");
    std::string remote_host = trim(require_string(params, "remote_host"));
    const bool auto_start = parse_bool(params, "auto_start", false);
    validate_port_forward_fields(name, *via, static_cast<int>(*local), remote_host, static_cast<int>(*remote_port), 0);
    const int64_t now = now_ts();
    Statement st(db_->raw(),
                 "INSERT INTO port_forwards(name, via_host_id, local_port, remote_host, remote_port, created_at, updated_at, auto_start) "
                 "VALUES(?1,?2,?3,?4,?5,?6,?7,?8)");
    st.bind(1, db_encrypt_text(name, false))
        .bind(2, *via)
        .bind(3, *local)
        .bind(4, db_encrypt_text(remote_host, false))
        .bind(5, *remote_port)
        .bind(6, now)
        .bind(7, now)
        .bind(8, auto_start ? 1 : 0);
    st.exec();
    const int64_t id = sqlite3_last_insert_rowid(db_->raw());
    PortForwardRow row = load_port_forward(id);
    audit("port_forward.create", "port_forward", id, name, "新增 SSH 端口映射：" + port_forward_summary(row));
    json out;
    out["forward"] = port_forward_to_json(row);
    return out;
}

json Service::update_port_forward(int64_t id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    PortForwardRow current = load_port_forward(id);
    std::string name = current.name;
    int64_t via_host_id = current.via_host_id;
    int local_port = current.local_port;
    std::string remote_host = current.remote_host;
    int remote_port = current.remote_port;
    bool auto_start = current.auto_start;
    if (params.contains("auto_start")) auto_start = parse_bool(params, "auto_start", current.auto_start);
    if (params.contains("name") && !params["name"].is_null()) name = trim(require_string(params, "name"));
    if (params.contains("via_host_id") && !params["via_host_id"].is_null()) {
        auto v = optional_int(params, "via_host_id");
        if (!v) invalid("SSH 主机参数无效");
        via_host_id = *v;
    }
    if (params.contains("local_port") && !params["local_port"].is_null()) {
        auto v = optional_int(params, "local_port");
        if (!v) invalid("本地端口参数无效");
        local_port = static_cast<int>(*v);
    }
    if (params.contains("remote_host") && !params["remote_host"].is_null()) remote_host = trim(require_string(params, "remote_host"));
    if (params.contains("remote_port") && !params["remote_port"].is_null()) {
        auto v = optional_int(params, "remote_port");
        if (!v) invalid("目标端口参数无效");
        remote_port = static_cast<int>(*v);
    }
    validate_port_forward_fields(name, via_host_id, local_port, remote_host, remote_port, id);
    Statement st(db_->raw(),
                 "UPDATE port_forwards SET name = ?1, via_host_id = ?2, local_port = ?3, remote_host = ?4, remote_port = ?5, "
                 "auto_start = ?8, updated_at = ?6 WHERE id = ?7");
    st.bind(1, db_encrypt_text(name, false))
        .bind(2, via_host_id)
        .bind(3, local_port)
        .bind(4, db_encrypt_text(remote_host, false))
        .bind(5, remote_port)
        .bind(6, now_ts())
        .bind(7, id)
        .bind(8, auto_start ? 1 : 0);
    st.exec();
    PortForwardRow row = load_port_forward(id);
    if (name != current.name || via_host_id != current.via_host_id || local_port != current.local_port ||
        remote_host != current.remote_host || remote_port != current.remote_port || auto_start != current.auto_start) {
        audit("port_forward.update", "port_forward", id, name, "更新 SSH 端口映射：" + port_forward_summary(row));
    }
    json out;
    out["forward"] = port_forward_to_json(row);
    return out;
}

json Service::delete_port_forward(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    PortForwardRow row = load_port_forward(id);
    Statement st(db_->raw(), "DELETE FROM port_forwards WHERE id = ?1");
    st.bind(1, id);
    st.exec();
    audit("port_forward.delete", "port_forward", id, row.name, "删除 SSH 端口映射：" + port_forward_summary(row));
    return {{"deleted", true}};
}

void Service::set_port_forward_creator(int64_t id, const std::string& creator_fingerprint_hash) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    load_port_forward(id);
    Statement st(db_->raw(), "UPDATE port_forwards SET creator_fingerprint_hash = ?1 WHERE id = ?2");
    st.bind(1, db_encrypt_text(creator_fingerprint_hash, false)).bind(2, id);
    st.exec();
}

json Service::delete_mcp_port_forward(int64_t id, const std::string& creator_fingerprint_hash) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    PortForwardRow row = load_port_forward(id);
    if (row.creator_fingerprint_hash.empty() || creator_fingerprint_hash.empty() ||
        !crypto::constant_time_equal(row.creator_fingerprint_hash, creator_fingerprint_hash)) {
        throw Error("forbidden_creator",
                    "只有创建该端口映射的 MCP 客户端才能删除（请求者指纹与创建者不匹配）", 403);
    }
    Statement del(db_->raw(), "DELETE FROM port_forwards WHERE id = ?1");
    del.bind(1, id);
    del.exec();
    audit("port_forward.delete", "port_forward", id, row.name, "删除 MCP 创建的 SSH 端口映射：" + port_forward_summary(row));
    json out;
    out["deleted"] = true;
    out["forward"] = port_forward_to_json(row);
    return out;
}

json Service::list_audit(int limit) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    if (limit < 1) limit = 1;
    if (limit > 500) limit = 500;
    json arr = json::array();
    Statement st(db_->raw(), "SELECT id, ts, action, entity_type, entity_id, subject, detail FROM audit_log ORDER BY ts DESC, id DESC LIMIT ?1");
    st.bind(1, limit);
    while (st.step()) {
        json e;
        e["id"] = st.integer(0);
        e["ts"] = st.integer(1);
        e["action"] = db_decrypt_text(st.text(2));
        e["entity_type"] = db_decrypt_text(st.text(3));
        e["entity_id"] = st.is_null(4) ? json(nullptr) : json(st.integer(4));
        e["subject"] = db_decrypt_text(st.text(5));
        e["detail"] = db_decrypt_text(st.text(6));
        arr.push_back(e);
    }
    return {{"entries", arr}, {"now", now_ts()}};
}

AiConfig Service::load_ai_config_locked() {
    AiConfig cfg;
    Statement st(db_->raw(),
                 "SELECT enabled, base_url, api_key_enc, model, temperature, timeout_seconds, security_review_enabled "
                 "FROM ai_config WHERE id = 1");
    if (!st.step()) return cfg;
    cfg.enabled = st.integer(0) != 0;
    cfg.base_url = db_decrypt_text(st.text(1));
    cfg.api_key = db_decrypt_text(st.text(2));
    cfg.model = db_decrypt_text(st.text(3));
    cfg.temperature = st.real(4);
    cfg.timeout_seconds = static_cast<int>(st.integer(5));
    cfg.security_review_enabled = st.integer(6) != 0;
    if (cfg.temperature < 0.0 || cfg.temperature > 2.0) cfg.temperature = 0.2;
    if (cfg.timeout_seconds < 5 || cfg.timeout_seconds > 300) cfg.timeout_seconds = 60;
    return cfg;
}

nlohmann::json Service::ai_get_config() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    AiConfig cfg = load_ai_config_locked();
    json out;
    out["enabled"] = cfg.enabled;
    out["configured"] = cfg.configured();
    out["base_url"] = cfg.base_url;
    out["model"] = cfg.model;
    out["temperature"] = cfg.temperature;
    out["timeout_seconds"] = cfg.timeout_seconds;
    out["security_review_enabled"] = cfg.security_review_enabled;
    out["has_api_key"] = !cfg.api_key.empty();
    crypto::secure_zero(cfg.api_key);
    return out;
}

nlohmann::json Service::ai_save_config(const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    AiConfig cfg = load_ai_config_locked();
    bool api_key_changed = false;

    auto get_bool = [&](const char* key, bool& target) {
        if (!params.contains(key) || params[key].is_null()) return;
        if (!params[key].is_boolean()) invalid(std::string(key) + " 必须为布尔值");
        target = params[key].get<bool>();
    };
    get_bool("enabled", cfg.enabled);
    get_bool("security_review_enabled", cfg.security_review_enabled);

    if (params.contains("base_url") && !params["base_url"].is_null()) {
        if (!params["base_url"].is_string()) invalid("base_url 必须为字符串");
        std::string url = trim(params["base_url"].get<std::string>());
        if (url.size() > 500) invalid("Base URL 过长（最多 500 个字符）");
        while (!url.empty() && url.back() == '/') url.pop_back();
        if (!url.empty()) {
            const std::string lower_url = lower(url);
            if (lower_url.rfind("http://", 0) != 0 && lower_url.rfind("https://", 0) != 0) {
                invalid("Base URL 必须以 http:// 或 https:// 开头");
            }
            for (unsigned char c : url) {
                if (c <= 0x20 || c == 0x7f) invalid("Base URL 不能包含空白或控制字符");
            }
            if (!ai_base_url_allowed(url)) {
                invalid("大模型 Base URL 除本机回环地址（127.0.0.1 / localhost / [::1]）外必须使用 HTTPS，避免明文传输 API Key 与上下文");
            }
        }
        cfg.base_url = url;
    }
    if (params.contains("model") && !params["model"].is_null()) {
        if (!params["model"].is_string()) invalid("model 必须为字符串");
        std::string model = trim(params["model"].get<std::string>());
        if (model.size() > 120) invalid("模型名称过长（最多 120 个字符）");
        for (unsigned char c : model) {
            if (c < 0x20 || c == 0x7f) invalid("模型名称不能包含控制字符");
        }
        cfg.model = model;
    }
    if (params.contains("temperature") && !params["temperature"].is_null()) {
        if (!params["temperature"].is_number()) invalid("temperature 必须为数字");
        const double t = params["temperature"].get<double>();
        if (t < 0.0 || t > 2.0) invalid("temperature 需在 0 到 2 之间");
        cfg.temperature = t;
    }
    if (params.contains("timeout_seconds") && !params["timeout_seconds"].is_null()) {
        if (!params["timeout_seconds"].is_number_integer()) invalid("timeout_seconds 必须为整数");
        const int64_t t = params["timeout_seconds"].get<int64_t>();
        if (t < 5 || t > 300) invalid("timeout_seconds 需在 5 到 300 秒之间");
        cfg.timeout_seconds = static_cast<int>(t);
    }
    bool clear_key = false;
    get_bool("clear_api_key", clear_key);
    if (clear_key) {
        cfg.api_key.clear();
        api_key_changed = true;
    } else if (params.contains("api_key") && !params["api_key"].is_null()) {
        if (!params["api_key"].is_string()) invalid("api_key 必须为字符串");
        std::string key = trim(params["api_key"].get<std::string>());
        if (key.size() > 2000) invalid("API Key 过长（最多 2000 个字符）");
        for (unsigned char c : key) {
            if (c < 0x20 || c == 0x7f) invalid("API Key 不能包含控制字符");
        }
        if (!key.empty()) {
            cfg.api_key = key;
            api_key_changed = true;
        }
        crypto::secure_zero(key);
    }
    if (cfg.enabled && !cfg.configured()) {
        crypto::secure_zero(cfg.api_key);
        invalid("启用大模型前需要填写 Base URL 与模型名称");
    }

    Statement st(db_->raw(),
                 "INSERT INTO ai_config(id, enabled, base_url, api_key_enc, model, temperature, timeout_seconds, "
                 "security_review_enabled, updated_at) VALUES(1,?1,?2,?3,?4,?5,?6,?7,?8) "
                 "ON CONFLICT(id) DO UPDATE SET enabled=excluded.enabled, base_url=excluded.base_url, "
                 "api_key_enc=excluded.api_key_enc, model=excluded.model, temperature=excluded.temperature, "
                 "timeout_seconds=excluded.timeout_seconds, security_review_enabled=excluded.security_review_enabled, "
                 "updated_at=excluded.updated_at");
    st.bind(1, cfg.enabled ? 1 : 0)
        .bind(2, db_encrypt_text(cfg.base_url, false))
        .bind(3, db_encrypt_text(cfg.api_key, false))
        .bind(4, db_encrypt_text(cfg.model, false))
        .bind(5, cfg.temperature)
        .bind(6, cfg.timeout_seconds)
        .bind(7, cfg.security_review_enabled ? 1 : 0)
        .bind(8, now_ts());
    st.exec();
    std::string detail = std::string("更新大模型配置：") + (cfg.enabled ? "启用" : "关闭") + "，模型「" + cfg.model +
                         "」，安全预审核" + (cfg.security_review_enabled ? "开启" : "关闭") +
                         (api_key_changed ? (cfg.api_key.empty() ? "，已清除 API Key" : "，API Key 已更新") : "");
    audit("ai.config_update", "ai", std::nullopt, "大模型", detail);
    crypto::secure_zero(cfg.api_key);
    return ai_get_config();
}

nlohmann::json Service::ai_test_connection() {
    AiConfig cfg;
    {
        std::lock_guard<std::recursive_mutex> lk(mu_);
        require_unlocked();
        cfg = load_ai_config_locked();
    }
    if (!cfg.configured()) {
        crypto::secure_zero(cfg.api_key);
        throw Error("ai_not_configured", "请先填写并保存 Base URL 与模型名称", 409);
    }
    json messages = json::array({{{"role", "user"}, {"content", "请回复 OK"}}});
    AiChatResult result;
    try {
        result = AiClient::chat(cfg, "You are a connectivity test. Reply with OK only.", messages);
    } catch (...) {
        crypto::secure_zero(cfg.api_key);
        throw;
    }
    crypto::secure_zero(cfg.api_key);
    json out;
    out["ok"] = true;
    out["reply"] = redact::truncate_utf8(result.content, 200);
    out["model"] = result.model;
    out["latency_ms"] = result.latency_ms;
    return out;
}

nlohmann::json Service::ai_chat(const json& params, const AiToolExecutor& tool_executor) {
    AiConfig cfg;
    {
        std::lock_guard<std::recursive_mutex> lk(mu_);
        require_unlocked();
        cfg = load_ai_config_locked();
    }
    auto cleanup_cfg = [&]() { crypto::secure_zero(cfg.api_key); };
    if (!cfg.enabled || !cfg.configured()) {
        cleanup_cfg();
        throw Error("ai_not_configured", "请先在「大模型」页面配置并启用模型", 409);
    }
    if (!params.is_object() || !params.contains("messages") || !params["messages"].is_array()) {
        cleanup_cfg();
        invalid("缺少对话消息 messages");
    }
    const auto& raw_messages = params["messages"];
    if (raw_messages.empty() || raw_messages.size() > 24) {
        cleanup_cfg();
        invalid("messages 数量需为 1–24 条");
    }
    json messages = json::array();
    size_t total_chars = 0;
    bool saw_user = false;
    for (const auto& item : raw_messages) {
        if (!item.is_object() || !item.contains("role") || !item["role"].is_string() || !item.contains("content") ||
            !item["content"].is_string()) {
            cleanup_cfg();
            invalid("messages 每条需包含字符串 role 与 content");
        }
        const std::string role = lower(trim(item["role"].get<std::string>()));
        if (role != "user" && role != "assistant") {
            cleanup_cfg();
            invalid("messages.role 仅支持 user / assistant");
        }
        const std::string content = trim(item["content"].get<std::string>());
        if (content.empty() || content.size() > 4000) {
            cleanup_cfg();
            invalid("单条消息内容需为 1–4000 个字符");
        }
        total_chars += content.size();
        if (total_chars > 40000) {
            cleanup_cfg();
            invalid("对话历史过长，请清空对话后重试");
        }
        if (role == "user") saw_user = true;
        messages.push_back({{"role", role}, {"content", content}});
    }
    if (!saw_user) {
        cleanup_cfg();
        invalid("至少需要一条用户消息");
    }

    std::string context_text;
    if (params.contains("context") && params["context"].is_object()) {
        const auto& ctx = params["context"];
        auto append = [&](const char* key, const char* label, size_t max_len) {
            if (!ctx.contains(key) || !ctx[key].is_string()) return;
            const std::string val = redact::text(ctx[key].get<std::string>(), max_len);
            if (val.empty()) return;
            if (!context_text.empty()) context_text += "\n";
            context_text += std::string(label) + "：" + val;
        };
        append("host_name", "主机名称", 200);
        append("hostname", "主机地址", 200);
        append("username", "登录用户", 120);
        append("kind", "会话类型", 40);
        append("pod_cluster", "集群", 120);
        append("pod_namespace", "命名空间", 120);
        append("pod_name", "Pod", 120);
        append("pod_container", "容器", 120);
        if (ctx.contains("terminal_excerpt") && ctx["terminal_excerpt"].is_string()) {
            const std::string excerpt = redact::text(ctx["terminal_excerpt"].get<std::string>(), 4000);
            if (!excerpt.empty()) {
                if (!context_text.empty()) context_text += "\n";
                context_text += "最近终端输出（已脱敏，可能不完整）：\n" + excerpt;
            }
        }
    }

    // Optional per-device command execution MCP tool injected into the terminal assistant.
    bool use_terminal_tool = false;
    if (params.contains("terminal_tool") && !params["terminal_tool"].is_null()) {
        if (!params["terminal_tool"].is_object()) {
            cleanup_cfg();
            invalid("terminal_tool 必须为对象");
        }
        const auto& target = params["terminal_tool"];
        const std::string kind = target.contains("kind") && target["kind"].is_string()
                                     ? lower(trim(target["kind"].get<std::string>()))
                                     : "";
        auto valid_name = [](const std::string& v, size_t max_len, bool allow_dot) {
            if (v.empty() || v.size() > max_len) return false;
            auto alnum = [](unsigned char c) { return std::isalnum(c) != 0; };
            if (!alnum(static_cast<unsigned char>(v.front())) || !alnum(static_cast<unsigned char>(v.back()))) return false;
            for (unsigned char c : v) {
                if (alnum(c) || c == '-' || c == '_' || (allow_dot && c == '.')) continue;
                return false;
            }
            return true;
        };
        if (kind == "ssh") {
            if (!target.contains("host_id") || !target["host_id"].is_number_integer() ||
                target["host_id"].get<int64_t>() <= 0) {
                cleanup_cfg();
                invalid("terminal_tool ssh 目标缺少有效整数 host_id");
            }
        } else if (kind == "pod") {
            if (!target.contains("cluster_id") || !target["cluster_id"].is_number_integer() ||
                target["cluster_id"].get<int64_t>() <= 0) {
                cleanup_cfg();
                invalid("terminal_tool pod 目标缺少有效整数 cluster_id");
            }
            if (!target.contains("namespace") || !target["namespace"].is_string() ||
                !valid_name(target["namespace"].get<std::string>(), 63, false)) {
                cleanup_cfg();
                invalid("terminal_tool pod 目标缺少有效 namespace");
            }
            if (!target.contains("pod") || !target["pod"].is_string() ||
                !valid_name(target["pod"].get<std::string>(), 253, true)) {
                cleanup_cfg();
                invalid("terminal_tool pod 目标缺少有效 pod");
            }
            if (target.contains("container") && !target["container"].is_null()) {
                if (!target["container"].is_string()) {
                    cleanup_cfg();
                    invalid("terminal_tool pod container 必须为字符串");
                }
                const std::string container = target["container"].get<std::string>();
                if (!container.empty() && !valid_name(container, 253, true)) {
                    cleanup_cfg();
                    invalid("terminal_tool pod container 名称无效");
                }
            }
        } else {
            cleanup_cfg();
            invalid("terminal_tool.kind 仅支持 ssh 或 pod");
        }
        if (!tool_executor) {
            cleanup_cfg();
            throw Error("ai_tool_unavailable", "当前调用方式不支持终端命令执行工具", 409);
        }
        use_terminal_tool = true;
    }

    std::string system_prompt =
        "你是 Keybox 内建 SSH / Kubernetes 终端中的操作助手。你的职责是帮助用户执行复杂操作，并直接返回用户关心的数据或结果，请使用简体中文。\n"
        "要求：\n"
        "1. 直接给出结果或所需数据，不要输出中间步骤、计划、过程叙述或客套话；回答保持简洁，避免冗长解释、重复复述和无关补充。\n"
        "2. 除非用户明确要求提供操作建议或命令，否则不要输出建议、排查思路、下一步操作或命令提示（包括 bash 代码块）。\n"
        "3. 不要索取或输出密码、私钥、API Key、Token 等敏感凭据。\n"
        "4. 对删除、重启、修改权限、停止服务等破坏性或高风险操作，若被安全预审核阻止或执行失败，直接说明未执行及原因，不要编造结果，也不要主动附带替代命令或建议。\n"
        "5. 信息不足时优先通过已注入的工具获取真实数据；无法获取时直接说明缺少的数据，不要编造命令输出。\n"
        "6. 仅当用户明确要求提供命令或操作建议时，才把命令放在以 ```bash 开头和结尾的代码块中。";
    if (use_terminal_tool) {
        system_prompt +=
            "\n7. 已注入当前终端设备的命令执行 MCP 工具 execute_command：可在当前连接的设备上执行非交互命令或完整脚本并返回真实退出码、stdout 与 stderr。"
            "支持在同一回复中连续多轮调用（最多 20 轮 / 60 次）以完成复杂操作；command 参数可以是单条命令，也可以是完整的多行 shell 脚本（变量、循环、函数、条件、管道、heredoc 等，必要时可在 /tmp 写临时脚本后执行，或调用设备上已有的 python3/awk 等解释器），复杂任务优先写成一个或少量脚本以减少往返；"
            "需要获取当前设备真实状态或用户明确要求执行时，直接连续调用该工具获取所需数据，直到足以返回最终结果，不要输出中间步骤；"
            "工具执行前会经过安全预审核，若被阻止或执行失败，请直接根据工具返回内容说明原因，不要主动附带替代命令或建议（除非用户明确要求）。"
            "如果当前接口不支持原生 tool_calls / function calling，也可以直接输出文本工具调用：<tool_call>{\"name\":\"execute_command\",\"arguments\":{\"command\":\"要执行的命令\"}}</tool_call>（可输出多个；系统会自动解析并执行，不要输出其他多余格式）；也兼容 ```json 工具调用块与 <function_calls><invoke name=\"execute_command\"><parameter name=\"command\">...</parameter></invoke></function_calls>。";
    }
    if (!context_text.empty()) {
        system_prompt += "\n\n当前终端上下文（敏感字段已脱敏）：\n" + context_text;
    }

    json tools = json::array();
    if (use_terminal_tool) {
        json tool_fn;
        tool_fn["name"] = "execute_command";
        tool_fn["description"] =
            "在当前终端连接的设备（SSH 主机或 Kubernetes Pod）上执行一条非交互命令或完整脚本，返回退出码、stdout、stderr 与耗时。"
            "command 支持多行 shell 脚本（变量、循环、函数、条件、管道、heredoc，必要时可写临时脚本到 /tmp 再执行或用已有解释器执行），适合用脚本一次完成复杂任务；"
            "支持连续多轮调用（最多 20 轮 / 60 次），最终直接返回用户关心的数据；需要真实环境信息或用户明确要求执行时调用；不要用它读取或输出密码、私钥、Token 等凭据。";
        json props = json::object();
        props["command"] = {{"type", "string"},
                            {"description", "要在当前终端设备上执行的 shell 命令或完整多行脚本；可直接包含 for/while/if、函数、管道与 heredoc"}};
        props["timeout_seconds"] = {{"type", "integer"}, {"minimum", 1}, {"maximum", 600}, {"default", 60},
                                    {"description", "命令或脚本超时时间（秒），复杂脚本可适当加大"}};
        tool_fn["parameters"] = {{"type", "object"},
                                 {"properties", props},
                                 {"required", json::array({"command"})},
                                 {"additionalProperties", false}};
        tools.push_back({{"type", "function"}, {"function", tool_fn}});
    }

    json wire_messages = messages;
    json tool_events = json::array();
    size_t total_tool_calls = 0;
    int64_t total_latency = 0;
    std::string final_reply;
    std::string final_model = cfg.model;
    bool finished = false;
    constexpr int kMaxToolRounds = 20;
    constexpr size_t kMaxToolCalls = 60;
    for (int round = 0; round < kMaxToolRounds; ++round) {
        AiChatResult result;
        try {
            result = AiClient::chat(cfg, system_prompt, wire_messages, use_terminal_tool ? tools : json());
        } catch (...) {
            cleanup_cfg();
            throw;
        }
        total_latency += result.latency_ms;
        final_model = result.model;
        if (!use_terminal_tool || result.tool_calls.empty()) {
            final_reply = result.content;
            finished = true;
            break;
        }
        json calls_json = json::array();
        std::vector<std::string> call_ids;
        for (size_t i = 0; i < result.tool_calls.size(); ++i) {
            const auto& tc = result.tool_calls[i];
            const std::string call_id = tc.id.empty()
                                            ? ("call_" + std::to_string(round + 1) + "_" + std::to_string(i + 1))
                                            : tc.id;
            call_ids.push_back(call_id);
            calls_json.push_back({{"id", call_id},
                                  {"type", "function"},
                                  {"function", {{"name", tc.name}, {"arguments", tc.arguments}}}});
        }
        json assistant_msg;
        assistant_msg["role"] = "assistant";
        assistant_msg["content"] = result.content.empty() ? json(nullptr) : json(result.content);
        assistant_msg["tool_calls"] = calls_json;
        wire_messages.push_back(std::move(assistant_msg));

        for (size_t i = 0; i < result.tool_calls.size(); ++i) {
            const auto& tc = result.tool_calls[i];
            json tool_result;
            std::string command_for_event;
            if (tc.name != "execute_command") {
                tool_result = {{"ok", false}, {"error_code", "unknown_tool"}, {"error", "未知工具：" + tc.name}};
            } else if (total_tool_calls >= kMaxToolCalls) {
                tool_result = {{"ok", false}, {"error_code", "too_many_tool_calls"}, {"error", "工具调用次数超过上限（最多 60 次）"}};
            } else {
                json args_json;
                bool args_ok = false;
                try {
                    args_json = json::parse(tc.arguments.empty() ? "{}" : tc.arguments);
                    args_ok = args_json.is_object();
                } catch (const std::exception&) {
                }
                if (!args_ok) {
                    tool_result = {{"ok", false}, {"error_code", "invalid_arguments"}, {"error", "工具参数必须为 JSON 对象"}};
                } else if (!args_json.contains("command") || !args_json["command"].is_string() ||
                           trim(args_json["command"].get<std::string>()).empty()) {
                    tool_result = {{"ok", false}, {"error_code", "invalid_arguments"}, {"error", "缺少非空字符串参数 command"}};
                } else {
                    const std::string cmd = args_json["command"].get<std::string>();
                    command_for_event = cmd;
                    if (cmd.size() > 256 * 1024 || cmd.find('\0') != std::string::npos) {
                        tool_result = {{"ok", false}, {"error_code", "invalid_arguments"}, {"error", "command 过长（最多 256KB）或包含非法字符"}};
                    } else {
                        ++total_tool_calls;
                        json review;
                        bool review_ok = true;
                        try {
                            json review_params;
                            review_params["kind"] = "terminal";
                            review_params["command"] = cmd;
                            if (params.contains("context") && params["context"].is_object()) {
                                review_params["context"] = params["context"];
                            }
                            review = ai_review(review_params);
                        } catch (const Error& e) {
                            review_ok = false;
                            review = {{"status", "error"}, {"verdict", "warn"}, {"risk_level", "unknown"},
                                      {"summary", std::string("AI 安全预审核失败：") + e.what()}};
                        } catch (const std::exception& e) {
                            review_ok = false;
                            review = {{"status", "error"}, {"verdict", "warn"}, {"risk_level", "unknown"},
                                      {"summary", std::string("AI 安全预审核失败：") + e.what()}};
                        }
                        const std::string review_status = review.is_object() ? review.value("status", "") : "";
                        const std::string review_verdict = review.is_object() ? review.value("verdict", "") : "";
                        const bool allowed = review_ok && (review_status == "skipped" ||
                                                           (review_status == "ok" && review_verdict == "allow"));
                        if (!allowed) {
                            tool_result = {
                                {"ok", false},
                                {"blocked", true},
                                {"error_code", "blocked_by_ai_review"},
                                {"error", "命令未执行：AI 安全预审核结果为 " + review_verdict + "（" +
                                              (review.is_object() ? review.value("summary", "") : "") +
                                              "）。请将命令放入代码块让用户确认后手动执行。"},
                                {"review", {{"status", review_status},
                                            {"verdict", review_verdict},
                                            {"risk_level", review.is_object() ? review.value("risk_level", "unknown") : "unknown"},
                                            {"summary", review.is_object() ? review.value("summary", "") : ""},
                                            {"reasons", review.is_object() && review.contains("reasons") ? review["reasons"] : json::array()}}},
                            };
                        } else {
                            try {
                                const bool auto_approved_by_review =
                                    review_status == "ok" && review_verdict == "allow";
                                tool_result = tool_executor(tc.name, args_json, auto_approved_by_review);
                                if (!tool_result.is_object()) {
                                    tool_result = {{"ok", false}, {"error_code", "tool_failed"}, {"error", "工具返回格式无效"}};
                                }
                            } catch (const Error& e) {
                                tool_result = {{"ok", false}, {"error_code", e.code}, {"error", e.what()}};
                            } catch (const std::exception& e) {
                                tool_result = {{"ok", false}, {"error_code", "tool_failed"}, {"error", e.what()}};
                            }
                        }
                    }
                }
            }
            json safe_result = redact::json_value(tool_result, 32000);
            wire_messages.push_back({{"role", "tool"},
                                     {"tool_call_id", call_ids[i]},
                                     {"content", safe_result.dump(-1, ' ', false, json::error_handler_t::replace)}});
            json ev;
            ev["name"] = tc.name;
            ev["command"] = redact::text(command_for_event, 500);
            ev["ok"] = safe_result.is_object() ? safe_result.value("ok", false) : false;
            if (safe_result.is_object()) {
                if (safe_result.contains("blocked")) ev["blocked"] = safe_result["blocked"];
                if (safe_result.contains("exit_code")) ev["exit_code"] = safe_result["exit_code"];
                if (safe_result.contains("timed_out")) ev["timed_out"] = safe_result["timed_out"];
                if (safe_result.contains("truncated")) ev["truncated"] = safe_result["truncated"];
                if (safe_result.contains("error_code")) ev["error_code"] = safe_result["error_code"];
                if (safe_result.contains("error") && safe_result["error"].is_string()) {
                    ev["error"] = redact::text(safe_result["error"].get<std::string>(), 500);
                }
                std::string output;
                if (safe_result.contains("stdout") && safe_result["stdout"].is_string()) {
                    output += safe_result["stdout"].get<std::string>();
                }
                if (safe_result.contains("stderr") && safe_result["stderr"].is_string() &&
                    !safe_result["stderr"].get<std::string>().empty()) {
                    if (!output.empty()) output += "\n";
                    output += "[stderr]\n" + safe_result["stderr"].get<std::string>();
                }
                if (!output.empty()) ev["output"] = redact::truncate_utf8(output, 2000);
            }
            tool_events.push_back(std::move(ev));
        }
    }
    if (!finished) final_reply = "已达到当前设备命令执行工具调用上限，请缩小问题范围后重试。";
    cleanup_cfg();
    json out;
    out["reply"] = redact::truncate_utf8(final_reply, 12000);
    out["model"] = final_model;
    out["latency_ms"] = total_latency;
    out["context_included"] = !context_text.empty();
    out["tool_events"] = tool_events;
    return out;
}

nlohmann::json Service::ai_review(const json& params) {
    AiConfig cfg;
    {
        std::lock_guard<std::recursive_mutex> lk(mu_);
        require_unlocked();
        cfg = load_ai_config_locked();
    }
    auto cleanup_cfg = [&]() { crypto::secure_zero(cfg.api_key); };
    json skipped;
    skipped["status"] = "skipped";
    skipped["configured"] = cfg.configured();
    skipped["enabled"] = cfg.enabled;
    skipped["security_review_enabled"] = cfg.security_review_enabled;
    skipped["verdict"] = "skipped";
    skipped["risk_level"] = "unknown";
    skipped["reasons"] = json::array();
    if (!cfg.enabled || !cfg.configured() || !cfg.security_review_enabled) {
        skipped["summary"] = !cfg.configured()
                                 ? "尚未配置大模型，已跳过 AI 安全预审核（仅使用本地规则提示）"
                                 : (!cfg.enabled ? "大模型未启用，已跳过 AI 安全预审核"
                                                 : "大模型安全预审核已关闭，已跳过 AI 安全预审核");
        skipped["model"] = cfg.model;
        cleanup_cfg();
        return skipped;
    }
    if (!params.is_object()) {
        cleanup_cfg();
        invalid("请求参数必须为 JSON 对象");
    }
    json input = json::object();
    std::string kind = params.contains("kind") && params["kind"].is_string()
                           ? lower(trim(params["kind"].get<std::string>()))
                           : "action";
    input["kind"] = redact::text(kind, 40);
    if (params.contains("command") && params["command"].is_string()) {
        input["command"] = redact::text(params["command"].get<std::string>(), 64000);
    }
    if (params.contains("commands") && !params["commands"].is_null()) {
        input["commands"] = redact::json_value(params["commands"], 1000);
    }
    if (params.contains("context") && params["context"].is_object()) {
        input["context"] = redact::json_value(params["context"], 1000);
    }
    if (params.contains("duration_seconds") && params["duration_seconds"].is_number_integer()) {
        input["duration_seconds"] = params["duration_seconds"].get<int64_t>();
    }
    if (params.contains("heuristic") && params["heuristic"].is_object()) {
        input["heuristic"] = redact::json_value(params["heuristic"], 500);
    }
    const std::string input_text = redact::truncate_utf8(
        input.dump(-1, ' ', false, json::error_handler_t::replace), 80000);

    const std::string system_prompt =
        "你是 Keybox 的安全预审核模型。请对给定的 MCP 调用 / 终端命令 / 操作请求做执行前安全审核。\n"
        "只输出一个 JSON 对象，不要 Markdown 代码块或额外解释文字。格式：\n"
        "{\"verdict\":\"allow|warn|block\",\"risk_level\":\"none|low|high\",\"summary\":\"一句话结论\",\"reasons\":[\"原因1\",\"原因2\"]}\n"
        "风险等级标准：none=只读访问，不写入数据、不改变系统状态；"
        "low=会写入数据，但不破坏目标系统启动、服务环境、文件状态等（例如 /tmp 等临时目录写入、删除）；"
        "high=预期会导致数据完整性破坏、服务中断、注入启动进程、后台长期任务等（如 rm 持久文件、systemctl/重启、crontab、systemd/authorized_keys 写入、nohup/后台常驻、删除数据库等）。\n"
        "结论标准：block=明显破坏性操作、凭据窃取、持久化后门、绕过授权或其他不可接受风险；"
        "warn=有副作用或涉及敏感信息，需要人工确认；allow=无风险只读或可自动审批的低风险操作。\n"
        "只依据给定内容判断，不要编造；reasons 使用简体中文，最多 5 条。";
    json messages = json::array({{{"role", "user"}, {"content", input_text}}});
    AiChatResult result;
    try {
        result = AiClient::chat(cfg, system_prompt, messages);
    } catch (...) {
        cleanup_cfg();
        throw;
    }
    cleanup_cfg();

    std::string raw = trim(result.content);
    if (raw.rfind("```", 0) == 0) {
        const size_t first_nl = raw.find('\n');
        if (first_nl != std::string::npos) raw = raw.substr(first_nl + 1);
        const size_t end_fence = raw.rfind("```");
        if (end_fence != std::string::npos) raw = raw.substr(0, end_fence);
        raw = trim(raw);
    }
    const size_t first_brace = raw.find('{');
    const size_t last_brace = raw.rfind('}');
    if (first_brace == std::string::npos || last_brace == std::string::npos || last_brace <= first_brace) {
        throw Error("ai_invalid_response", "模型未返回可解析的安全预审核结果", 502);
    }
    json parsed;
    try {
        parsed = json::parse(raw.substr(first_brace, last_brace - first_brace + 1));
    } catch (const std::exception&) {
        throw Error("ai_invalid_response", "模型未返回可解析的安全预审核结果", 502);
    }
    if (!parsed.is_object()) throw Error("ai_invalid_response", "模型返回的安全预审核结果格式无效", 502);
    std::string verdict = parsed.contains("verdict") && parsed["verdict"].is_string()
                              ? lower(trim(parsed["verdict"].get<std::string>()))
                              : "";
    if (verdict == "deny" || verdict == "reject" || verdict == "rejected" || verdict == "unsafe" || verdict == "blocked") {
        verdict = "block";
    } else if (verdict == "safe" || verdict == "ok" || verdict == "pass" || verdict == "allowed") {
        verdict = "allow";
    } else if (verdict == "caution" || verdict == "warning" || verdict == "review") {
        verdict = "warn";
    }
    if (verdict != "allow" && verdict != "warn" && verdict != "block") {
        throw Error("ai_invalid_response", "模型安全预审核结果缺少有效的 verdict", 502);
    }
    std::string risk = parsed.contains("risk_level") && parsed["risk_level"].is_string()
                           ? lower(trim(parsed["risk_level"].get<std::string>()))
                           : "";
    if (risk == "critical" || risk == "severe") risk = "high";
    if (risk == "medium" || risk == "caution" || risk == "warning") risk = "low";
    if (risk == "safe" || risk == "readonly" || risk == "read-only") risk = "none";
    if (risk != "none" && risk != "low" && risk != "high") {
        risk = verdict == "block" ? "high" : (verdict == "warn" ? "low" : "none");
    }
    std::string summary;
    if (parsed.contains("summary") && parsed["summary"].is_string()) {
        summary = trim(parsed["summary"].get<std::string>());
    }
    if (summary.empty()) summary = verdict == "block" ? "AI 预审核建议阻止" : (verdict == "warn" ? "AI 预审核提示需注意" : "AI 预审核未发现明显风险");
    summary = redact::truncate_utf8(summary, 500);
    json reasons = json::array();
    auto add_reason = [&](const std::string& value) {
        const std::string trimmed = trim(value);
        if (trimmed.empty() || reasons.size() >= 8) return;
        reasons.push_back(redact::truncate_utf8(trimmed, 300));
    };
    if (parsed.contains("reasons")) {
        if (parsed["reasons"].is_array()) {
            for (const auto& r : parsed["reasons"]) {
                if (r.is_string()) add_reason(r.get<std::string>());
            }
        } else if (parsed["reasons"].is_string()) {
            add_reason(parsed["reasons"].get<std::string>());
        }
    }
    if (reasons.empty() && verdict != "allow") reasons.push_back(summary);
    json out;
    out["status"] = "ok";
    out["configured"] = true;
    out["enabled"] = true;
    out["security_review_enabled"] = true;
    out["verdict"] = verdict;
    out["risk_level"] = risk;
    out["summary"] = summary;
    out["reasons"] = std::move(reasons);
    out["model"] = result.model;
    out["latency_ms"] = result.latency_ms;
    return out;
}

void Service::insert_request_log_locked(const RequestLogEntry& entry) {
    Statement st(db_->raw(),
                 "INSERT INTO request_log(ts, duration_ms, status, source, method, path, query, operation, client, payload, "
                 "error_code, error_message) VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10,?11,?12)");
    st.bind(1, entry.ts > 0 ? entry.ts : now_ts())
        .bind(2, entry.duration_ms < 0 ? 0 : entry.duration_ms)
        .bind(3, entry.status)
        .bind(4, db_encrypt_text(entry.source, false))
        .bind(5, db_encrypt_text(entry.method, false))
        .bind(6, db_encrypt_text(entry.path, false))
        .bind(7, db_encrypt_text(entry.query, false))
        .bind(8, db_encrypt_text(entry.operation, false))
        .bind(9, db_encrypt_text(entry.client, false))
        .bind(10, db_encrypt_text(entry.payload, false))
        .bind(11, db_encrypt_text(entry.error_code, false))
        .bind(12, db_encrypt_text(entry.error_message, false));
    st.exec();
    ++request_log_writes_;
    if (request_log_writes_ % 64 == 0) {
        Statement prune(db_->raw(),
                        "DELETE FROM request_log WHERE id <= (SELECT id FROM request_log ORDER BY id DESC LIMIT 1 OFFSET ?1)");
        prune.bind(1, static_cast<int64_t>(kMaxRequestLogRows));
        prune.exec();
    }
}

void Service::flush_pending_request_logs_locked() {
    if (!unlocked_ || pending_request_logs_.empty()) return;
    std::vector<RequestLogEntry> pending;
    pending.swap(pending_request_logs_);
    for (const auto& entry : pending) {
        try {
            insert_request_log_locked(entry);
        } catch (...) {
        }
    }
}

void Service::record_request_log(RequestLogEntry entry) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    entry.source = redact::text(entry.source, 32);
    entry.method = redact::text(entry.method, 16);
    entry.path = redact::text(entry.path, 320);
    entry.query = redact::text(entry.query, 1024);
    entry.operation = redact::text(entry.operation, 200);
    entry.client = redact::text(entry.client, 180);
    if (!entry.payload.empty()) {
        try {
            entry.payload = redact::json_value(json::parse(entry.payload), 500).dump(-1, ' ', false, json::error_handler_t::replace);
        } catch (const std::exception&) {
            entry.payload = redact::text(entry.payload, 4096);
        }
        if (entry.payload.size() > 4096) {
            json summary;
            summary["_truncated"] = true;
            summary["_bytes"] = entry.payload.size();
            summary["_preview"] = redact::truncate_utf8(entry.payload, 2000);
            entry.payload = summary.dump(-1, ' ', false, json::error_handler_t::replace);
        }
    }
    entry.error_code = redact::text(entry.error_code, 80);
    entry.error_message = redact::text(entry.error_message, 600);
    if (entry.ts <= 0) entry.ts = now_ts();
    if (entry.duration_ms < 0) entry.duration_ms = 0;
    if (!unlocked_) {
        if (pending_request_logs_.size() >= kMaxPendingRequestLogs) pending_request_logs_.erase(pending_request_logs_.begin());
        pending_request_logs_.push_back(std::move(entry));
        return;
    }
    insert_request_log_locked(entry);
}

json Service::list_request_log(int limit) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    if (limit < 1) limit = 1;
    if (limit > 500) limit = 500;
    json arr = json::array();
    Statement st(db_->raw(),
                 "SELECT id, ts, duration_ms, status, source, method, path, query, operation, client, payload, error_code, "
                 "error_message FROM request_log ORDER BY ts DESC, id DESC LIMIT ?1");
    st.bind(1, limit);
    while (st.step()) {
        json e;
        e["id"] = st.integer(0);
        e["ts"] = st.integer(1);
        e["duration_ms"] = st.integer(2);
        e["status"] = st.integer(3);
        e["source"] = db_decrypt_text(st.text(4));
        e["method"] = db_decrypt_text(st.text(5));
        e["path"] = db_decrypt_text(st.text(6));
        e["query"] = db_decrypt_text(st.text(7));
        e["operation"] = db_decrypt_text(st.text(8));
        e["client"] = db_decrypt_text(st.text(9));
        e["payload"] = db_decrypt_text(st.text(10));
        e["error_code"] = db_decrypt_text(st.text(11));
        e["error_message"] = db_decrypt_text(st.text(12));
        arr.push_back(e);
    }
    return {{"entries", arr}, {"now", now_ts()}};
}

// ---------------------------------------------------------------------------
// Account password vault
// ---------------------------------------------------------------------------
namespace {

std::string password_text_field(const json& params, const char* key, const std::string& fallback, size_t max_len,
                                bool allow_newlines) {
    if (!params.contains(key) || params[key].is_null()) return fallback;
    if (!params[key].is_string()) invalid(std::string("参数 ") + key + " 必须为字符串");
    std::string v = trim(params[key].get<std::string>());
    if (v.size() > max_len) invalid(std::string("参数 ") + key + " 过长（最多 " + std::to_string(max_len) + " 个字符）");
    if (allow_newlines) {
        if (v.find('\0') != std::string::npos) invalid(std::string("参数 ") + key + " 包含非法字符");
    } else if (has_control_chars(v)) {
        invalid(std::string("参数 ") + key + " 不能包含控制字符");
    }
    return v;
}

void validate_password_entry(const std::string& name, const std::string& account, const std::string& url,
                             const std::string& category, const std::string& notes) {
    if (name.empty() || name.size() > 120) invalid("账号名称长度需在 1 到 120 个字符之间");
    if (has_control_chars(name)) invalid("账号名称不能包含控制字符");
    if (account.size() > 200) invalid("账号内容过长（最多 200 个字符）");
    if (has_control_chars(account)) invalid("账号不能包含控制字符");
    if (url.size() > 500) invalid("地址过长（最多 500 个字符）");
    if (has_control_chars(url)) invalid("地址不能包含控制字符");
    if (category.size() > 60) invalid("分类过长（最多 60 个字符）");
    if (has_control_chars(category)) invalid("分类不能包含控制字符");
    if (notes.size() > 4000) invalid("备注过长（最多 4000 个字符）");
    if (notes.find('\0') != std::string::npos) invalid("备注包含非法字符");
}

void validate_password_value(const std::string& password) {
    if (password.empty() || password.size() > 4096) invalid("密码长度需在 1 到 4096 个字符之间");
    if (password.find('\0') != std::string::npos) invalid("密码包含非法字符");
}

} // namespace

PasswordEntryRow Service::load_password_entry(int64_t id) {
    Statement st(db_->raw(), std::string("SELECT ") + kPasswordEntryCols + " FROM password_entries WHERE id = ?1");
    st.bind(1, id);
    if (!st.step()) throw Error("not_found", "账号密码条目不存在", 404);
    return read_password_entry_row(*this, st);
}

PasswordGroupRow Service::load_password_group(int64_t id) {
    Statement st(db_->raw(),
                 "SELECT g.id, g.name, g.created_at, "
                 "(SELECT COUNT(*) FROM password_entries e WHERE e.group_id = g.id) "
                 "FROM password_groups g WHERE g.id = ?1");
    st.bind(1, id);
    if (!st.step()) throw Error("not_found", "密码箱分组不存在", 404);
    PasswordGroupRow g;
    g.id = st.integer(0);
    g.name = db_decrypt_text(st.text(1));
    g.created_at = st.integer(2);
    g.entry_count = static_cast<int>(st.integer(3));
    return g;
}

std::vector<PasswordGroupRow> Service::list_password_group_rows() {
    std::vector<PasswordGroupRow> out;
    Statement st(db_->raw(),
                 "SELECT g.id, g.name, g.created_at, "
                 "(SELECT COUNT(*) FROM password_entries e WHERE e.group_id = g.id) "
                 "FROM password_groups g ORDER BY g.id ASC");
    while (st.step()) {
        PasswordGroupRow g;
        g.id = st.integer(0);
        g.name = db_decrypt_text(st.text(1));
        g.created_at = st.integer(2);
        g.entry_count = static_cast<int>(st.integer(3));
        out.push_back(std::move(g));
    }
    return out;
}

json Service::password_entry_full_json(const PasswordEntryRow& entry) {
    json j = password_entry_json(entry);
    if (entry.group_id) {
        try {
            PasswordGroupRow g = load_password_group(*entry.group_id);
            j["group"] = {{"id", g.id}, {"name", g.name}};
        } catch (const Error&) {
            j["group"] = nullptr;
            j["group_id"] = nullptr;
        }
    }
    j["mcp_access"] = {{"request_count", 0}, {"last_requested_at", nullptr},
                       {"retrieved_count", 0}, {"last_retrieved_at", nullptr}};
    try {
        Statement st(db_->raw(),
                     "SELECT "
                     "COALESCE(SUM(CASE WHEN event IN ('requested', 'policy_denied') THEN 1 ELSE 0 END), 0), "
                     "MAX(CASE WHEN event IN ('requested', 'policy_denied') THEN ts END), "
                     "COALESCE(SUM(CASE WHEN event = 'retrieved' THEN 1 ELSE 0 END), 0), "
                     "MAX(CASE WHEN event = 'retrieved' THEN ts END) "
                     "FROM password_access_events WHERE entry_id = ?1");
        st.bind(1, entry.id);
        if (st.step()) {
            j["mcp_access"] = {{"request_count", st.integer(0)},
                               {"last_requested_at", st.is_null(1) ? json(nullptr) : json(st.integer(1))},
                               {"retrieved_count", st.integer(2)},
                               {"last_retrieved_at", st.is_null(3) ? json(nullptr) : json(st.integer(3))}};
        }
    } catch (...) {
    }
    return j;
}

void Service::migrate_password_categories_locked() {
    struct PendingMove {
        int64_t id;
        std::string category;
    };
    std::vector<PendingMove> pending;
    {
        Statement st(db_->raw(), "SELECT id, category FROM password_entries WHERE group_id IS NULL ORDER BY id ASC");
        while (st.step()) {
            std::string category = trim(db_decrypt_text(st.text(1)));
            if (!category.empty()) pending.push_back({st.integer(0), std::move(category)});
        }
    }
    if (pending.empty()) return;
    auto lower_name = [](std::string v) {
        for (char& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return v;
    };
    std::map<std::string, int64_t> by_name;
    for (const auto& g : list_password_group_rows()) by_name[lower_name(g.name)] = g.id;
    Transaction tx(*db_);
    for (const auto& item : pending) {
        std::string category = item.category;
        if (category.size() > 40) category.resize(40);
        const std::string key = lower_name(category);
        int64_t gid = 0;
        auto it = by_name.find(key);
        if (it != by_name.end()) {
            gid = it->second;
        } else {
            Statement ins(db_->raw(), "INSERT INTO password_groups(name, created_at) VALUES(?1, ?2)");
            ins.bind(1, db_encrypt_text(category, false)).bind(2, now_ts());
            ins.exec();
            gid = sqlite3_last_insert_rowid(db_->raw());
            by_name[key] = gid;
        }
        Statement up(db_->raw(), "UPDATE password_entries SET group_id = ?1, category = '' WHERE id = ?2");
        up.bind(1, gid).bind(2, item.id);
        up.exec();
    }
    tx.commit();
}

json Service::list_password_entries(bool include_denied) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    migrate_password_categories_locked();
    std::string sql = std::string("SELECT ") + kPasswordEntryCols + " FROM password_entries";
    if (!include_denied) sql += " WHERE auth_policy <> 'deny'";
    sql += " ORDER BY updated_at DESC, id DESC";
    Statement st(db_->raw(), sql);
    json entries = json::array();
    while (st.step()) entries.push_back(password_entry_full_json(read_password_entry_row(*this, st)));
    int hidden_denied = 0;
    if (!include_denied) {
        Statement cnt(db_->raw(), "SELECT COUNT(*) FROM password_entries WHERE auth_policy = 'deny'");
        if (cnt.step()) hidden_denied = static_cast<int>(cnt.integer(0));
    }
    return {{"entries", entries}, {"count", entries.size()}, {"hidden_denied_count", hidden_denied}, {"now", now_ts()}};
}

json Service::get_password_entry(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    migrate_password_categories_locked();
    return {{"entry", password_entry_full_json(load_password_entry(id))}};
}

json Service::list_password_groups() {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    migrate_password_categories_locked();
    json arr = json::array();
    for (const auto& g : list_password_group_rows()) {
        arr.push_back({{"id", g.id}, {"name", g.name}, {"created_at", g.created_at}, {"entry_count", g.entry_count}});
    }
    return {{"groups", arr}};
}

json Service::create_password_group(const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    const std::string name = validate_group_name(require_string(params, "name"));
    auto lower_name = [](std::string v) {
        for (char& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return v;
    };
    const std::string needle = lower_name(name);
    for (const auto& g : list_password_group_rows()) {
        if (lower_name(g.name) == needle) throw Error("group_exists", "已存在同名分组「" + name + "」", 409);
    }
    int64_t id = 0;
    {
        Statement ins(db_->raw(), "INSERT INTO password_groups(name, created_at) VALUES(?1, ?2)");
        ins.bind(1, db_encrypt_text(name, false)).bind(2, now_ts());
        ins.exec();
        id = sqlite3_last_insert_rowid(db_->raw());
    }
    audit("password_group.create", "password_group", id, name, "新建密码箱分组「" + name + "」");
    PasswordGroupRow g = load_password_group(id);
    return {{"group", {{"id", g.id}, {"name", g.name}, {"created_at", g.created_at}, {"entry_count", g.entry_count}}}};
}

json Service::rename_password_group(int64_t id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    const std::string name = validate_group_name(require_string(params, "name"));
    PasswordGroupRow group = load_password_group(id);
    auto lower_name = [](std::string v) {
        for (char& c : v) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
        return v;
    };
    const std::string needle = lower_name(name);
    for (const auto& g : list_password_group_rows()) {
        if (g.id != id && lower_name(g.name) == needle) {
            throw Error("group_exists", "已存在同名分组「" + name + "」", 409);
        }
    }
    if (name != group.name) {
        Statement up(db_->raw(), "UPDATE password_groups SET name = ?1 WHERE id = ?2");
        up.bind(1, db_encrypt_text(name, false)).bind(2, id);
        up.exec();
        audit("password_group.rename", "password_group", id, name,
              "密码箱分组重命名：「" + group.name + "」→「" + name + "」");
    }
    PasswordGroupRow updated = load_password_group(id);
    return {{"group", {{"id", updated.id}, {"name", updated.name}, {"created_at", updated.created_at},
                        {"entry_count", updated.entry_count}}}};
}

json Service::delete_password_group(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    PasswordGroupRow group = load_password_group(id);
    int moved = 0;
    {
        Transaction tx(*db_);
        Statement up(db_->raw(), "UPDATE password_entries SET group_id = NULL, updated_at = ?1 WHERE group_id = ?2");
        up.bind(1, now_ts()).bind(2, id);
        up.exec();
        moved = sqlite3_changes(db_->raw());
        Statement del(db_->raw(), "DELETE FROM password_groups WHERE id = ?1");
        del.bind(1, id);
        del.exec();
        tx.commit();
    }
    std::string detail = "删除密码箱分组「" + group.name + "」";
    detail += moved > 0 ? "，" + std::to_string(moved) + " 条账号移至未分组" : "（分组内没有账号）";
    audit("password_group.delete", "password_group", id, group.name, detail);
    return {{"deleted", true}, {"moved_entries", moved}};
}

json Service::assign_password_entries_to_group(int64_t group_id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    PasswordGroupRow group = load_password_group(group_id);
    if (!params.contains("entry_ids") || !params["entry_ids"].is_array()) invalid("缺少参数 entry_ids");
    const auto& raw_ids = params["entry_ids"];
    if (raw_ids.empty()) invalid("entry_ids 不能为空");
    if (raw_ids.size() > 500) invalid("单次最多移动 500 条账号密码");
    json skipped = json::array();
    std::vector<int64_t> targets;
    std::set<int64_t> seen;
    for (const auto& item : raw_ids) {
        if (!item.is_number_integer() && !item.is_number_unsigned()) {
            skipped.push_back({{"entry_id", nullptr}, {"code", "invalid_input"}, {"message", "条目 ID 必须为整数"}});
            continue;
        }
        const int64_t eid = item.get<int64_t>();
        if (!seen.insert(eid).second) continue;
        try {
            load_password_entry(eid);
            targets.push_back(eid);
        } catch (const Error&) {
            skipped.push_back({{"entry_id", eid}, {"code", "not_found"}, {"message", "账号密码条目不存在"}});
        }
    }
    const int64_t now = now_ts();
    {
        Transaction tx(*db_);
        for (int64_t eid : targets) {
            Statement up(db_->raw(), "UPDATE password_entries SET group_id = ?1, updated_at = ?2 WHERE id = ?3");
            up.bind(1, group_id).bind(2, now).bind(3, eid);
            up.exec();
        }
        tx.commit();
    }
    if (!targets.empty()) {
        audit("password_group.assign", "password_group", group_id, group.name,
              "将 " + std::to_string(targets.size()) + " 条账号密码加入分组「" + group.name + "」");
    }
    json entries = json::array();
    for (int64_t eid : targets) entries.push_back(password_entry_full_json(load_password_entry(eid)));
    PasswordGroupRow updated = load_password_group(group_id);
    return {{"assigned", targets.size()},
            {"skipped", skipped},
            {"group", {{"id", updated.id}, {"name", updated.name}, {"created_at", updated.created_at},
                        {"entry_count", updated.entry_count}}},
            {"entries", entries}};
}

namespace {
std::string password_auth_policy_value(const std::string& value) {
    if (value == "allow" || value == "approve" || value == "deny") return value;
    invalid("auth_policy 必须为 allow / approve / deny");
    return "deny";
}

std::string password_auth_policy_arg(const json& params, const std::string& fallback) {
    if (!params.contains("auth_policy") || params["auth_policy"].is_null()) return fallback;
    if (!params["auth_policy"].is_string()) invalid("auth_policy 必须为字符串");
    return password_auth_policy_value(params["auth_policy"].get<std::string>());
}
} // namespace

json Service::create_password_entry(const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    std::string name = password_text_field(params, "name", "", 120, false);
    std::string account = password_text_field(params, "account", "", 200, false);
    std::string url = password_text_field(params, "url", "", 500, false);
    std::string category = password_text_field(params, "category", "", 60, false);
    std::string notes = password_text_field(params, "notes", "", 4000, true);
    const std::string auth_policy = password_auth_policy_arg(params, "deny");
    validate_password_entry(name, account, url, category, notes);
    std::optional<int64_t> group_id;
    if (params.contains("group_id") && !params["group_id"].is_null()) {
        auto gid = optional_int(params, "group_id");
        if (!gid || *gid <= 0) invalid("group_id 必须为正整数");
        load_password_group(*gid);
        group_id = *gid;
    }
    if (!params.contains("password") || params["password"].is_null()) invalid("缺少字符串参数 password");
    if (!params["password"].is_string()) invalid("参数 password 必须为字符串");
    std::string password = params["password"].get<std::string>();
    validate_password_value(password);
    const int64_t now = now_ts();
    std::string sealed = db_encrypt_text(password, false);
    crypto::secure_zero(password);
    Statement st(db_->raw(),
                 "INSERT INTO password_entries(name, account, password_enc, url, category, group_id, notes, auth_policy, created_at, updated_at) "
                 "VALUES(?1,?2,?3,?4,?5,?6,?7,?8,?9,?10)");
    st.bind(1, db_encrypt_text(name, false))
        .bind(2, db_encrypt_text(account, false))
        .bind(3, sealed)
        .bind(4, db_encrypt_text(url, false))
        .bind(5, db_encrypt_text(category, false));
    if (group_id) st.bind(6, *group_id);
    else st.bind_null(6);
    st.bind(7, db_encrypt_text(notes, false)).bind(8, auth_policy).bind(9, now).bind(10, now);
    st.exec();
    const int64_t id = sqlite3_last_insert_rowid(db_->raw());
    std::string detail = "新增账号密码「" + name + "」";
    if (group_id) detail += "，分组「" + load_password_group(*group_id).name + "」";
    else if (!category.empty()) detail += "，分类「" + category + "」";
    audit("password.create", "password", id, name, detail);
    json out;
    out["entry"] = password_entry_full_json(load_password_entry(id));
    return out;
}

json Service::update_password_entry(int64_t id, const json& params) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    if (!params.is_object()) invalid("请求参数必须为 JSON 对象");
    PasswordEntryRow current = load_password_entry(id);
    std::string name = password_text_field(params, "name", current.name, 120, false);
    std::string account = password_text_field(params, "account", current.account, 200, false);
    std::string url = password_text_field(params, "url", current.url, 500, false);
    std::string category = password_text_field(params, "category", current.category, 60, false);
    std::string notes = password_text_field(params, "notes", current.notes, 4000, true);
    const std::string auth_policy = password_auth_policy_arg(params, current.auth_policy);
    validate_password_entry(name, account, url, category, notes);
    std::optional<int64_t> group_id = current.group_id;
    if (params.contains("group_id")) {
        if (params["group_id"].is_null()) {
            group_id.reset();
        } else {
            auto gid = optional_int(params, "group_id");
            if (!gid || *gid <= 0) invalid("group_id 必须为正整数");
            load_password_group(*gid);
            group_id = *gid;
        }
    }
    std::string sealed = current.password_enc;
    bool password_changed = false;
    if (params.contains("password") && !params["password"].is_null()) {
        if (!params["password"].is_string()) invalid("参数 password 必须为字符串");
        std::string password = params["password"].get<std::string>();
        if (!password.empty()) {
            validate_password_value(password);
            sealed = db_encrypt_text(password, false);
            password_changed = true;
        }
        crypto::secure_zero(password);
    }
    const int64_t now = now_ts();
    Statement st(db_->raw(),
                 "UPDATE password_entries SET name=?1, account=?2, password_enc=?3, url=?4, category=?5, "
                 "group_id=?6, notes=?7, auth_policy=?8, updated_at=?9 WHERE id=?10");
    st.bind(1, db_encrypt_text(name, false))
        .bind(2, db_encrypt_text(account, false))
        .bind(3, sealed)
        .bind(4, db_encrypt_text(url, false))
        .bind(5, db_encrypt_text(category, false));
    if (group_id) st.bind(6, *group_id);
    else st.bind_null(6);
    st.bind(7, db_encrypt_text(notes, false)).bind(8, auth_policy).bind(9, now).bind(10, id);
    st.exec();
    std::vector<std::string> changes;
    if (name != current.name) changes.push_back("名称");
    if (account != current.account) changes.push_back("账号");
    if (url != current.url) changes.push_back("地址");
    if (category != current.category) changes.push_back("分类");
    if (group_id != current.group_id) changes.push_back("分组");
    if (notes != current.notes) changes.push_back("备注");
    if (auth_policy != current.auth_policy) changes.push_back("授权策略");
    if (password_changed) changes.push_back("密码");
    std::string detail = "更新账号密码「" + name + "」";
    if (!changes.empty()) {
        detail += "（";
        for (size_t i = 0; i < changes.size(); ++i) {
            if (i > 0) detail += "、";
            detail += changes[i];
        }
        detail += "）";
    }
    audit("password.update", "password", id, name, detail);
    json out;
    out["entry"] = password_entry_full_json(load_password_entry(id));
    return out;
}

json Service::delete_password_entry(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    PasswordEntryRow entry = load_password_entry(id);
    Statement st(db_->raw(), "DELETE FROM password_entries WHERE id = ?1");
    st.bind(1, id);
    st.exec();
    {
        Statement del_events(db_->raw(), "DELETE FROM password_access_events WHERE entry_id = ?1");
        del_events.bind(1, id);
        del_events.exec();
    }
    audit("password.delete", "password", id, entry.name, "删除账号密码「" + entry.name + "」");
    return {{"deleted", true}, {"id", id}};
}

json Service::reveal_password_entry(int64_t id, const std::string& master_password) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    PasswordEntryRow entry = load_password_entry(id);
    if (entry.password_enc.empty()) throw Error("password_not_stored", "该账号未保存密码", 404);
    if (master_password.empty()) {
        throw Error("reauth_required", "查看账号密码需要再次输入主密码确认", 401);
    }
    auto verifier = db_->get_meta("vault_verifier");
    if (!verifier) throw Error("vault_corrupt", "保险库元数据不完整", 500);
    wait_unlock_backoff(*db_);
    const VaultKdfMeta kdf = read_vault_kdf_meta(*db_, options_.kdf_iterations);
    crypto::Key256 key = derive_vault_key(master_password, kdf);
    bool ok = verify_vault_verifier(*verifier, key);
    crypto::secure_zero(key.data(), key.size());
    if (!ok) {
        record_failed_unlock(*db_);
        throw Error("bad_password", "主密码错误，二次确权失败", 401);
    }
    clear_unlock_failures(*db_);

    std::string plain = db_decrypt_text(entry.password_enc);
    audit("password.revealed", "password", id, entry.name, "二次确权后查看账号密码「" + entry.name + "」");
    json out;
    out["id"] = id;
    out["password"] = plain;
    crypto::secure_zero(plain);
    return out;
}

json Service::get_password_entry_secret_for_mcp(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    PasswordEntryRow entry = load_password_entry(id);
    if (entry.auth_policy == "deny") {
        throw Error("policy_denied", "密码箱条目的授权策略为「禁止」，已拒绝 MCP 获取", 403);
    }
    if (entry.password_enc.empty()) throw Error("password_not_stored", "该账号未保存密码", 404);
    std::string plain = db_decrypt_text(entry.password_enc);
    json out;
    out["id"] = entry.id;
    out["name"] = entry.name;
    out["account"] = entry.account;
    out["url"] = entry.url;
    out["password"] = plain;
    out["retrieved_at"] = now_ts();
    if (entry.group_id) {
        try {
            PasswordGroupRow g = load_password_group(*entry.group_id);
            out["group"] = {{"id", g.id}, {"name", g.name}};
        } catch (...) {
            out["group"] = nullptr;
        }
    } else {
        out["group"] = nullptr;
    }
    crypto::secure_zero(plain);
    return out;
}

std::string Service::password_entry_auth_policy(int64_t id) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    Statement st(db_->raw(), "SELECT auth_policy FROM password_entries WHERE id = ?1");
    st.bind(1, id);
    if (!st.step()) throw Error("not_found", "账号密码条目不存在", 404);
    const std::string value = st.text(0);
    return (value == "allow" || value == "approve") ? value : "deny";
}

void Service::record_password_access_event(int64_t entry_id, const std::string& event, const std::string& risk_level) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    if (!unlocked_) return;
    static const std::set<std::string> allowed_events = {
        "requested", "approved", "denied", "policy_denied", "expired", "retrieved"};
    if (allowed_events.count(event) == 0) return;
    const std::string risk = (risk_level == "low" || risk_level == "high" || risk_level == "none") ? risk_level : "high";
    Statement st(db_->raw(),
                 "INSERT INTO password_access_events(entry_id, ts, event, risk_level, source) VALUES(?1, ?2, ?3, ?4, 'mcp')");
    st.bind(1, entry_id).bind(2, now_ts()).bind(3, event).bind(4, risk);
    st.exec();
}

json Service::list_password_access_events(int64_t entry_id, int limit) {
    std::lock_guard<std::recursive_mutex> lk(mu_);
    require_unlocked();
    enforce_lifecycle();
    load_password_entry(entry_id);
    const int bounded = std::max(1, std::min(limit, 500));
    json events = json::array();
    Statement st(db_->raw(),
                 "SELECT id, ts, event, risk_level, source FROM password_access_events "
                 "WHERE entry_id = ?1 ORDER BY ts DESC, id DESC LIMIT ?2");
    st.bind(1, entry_id).bind(2, bounded);
    while (st.step()) {
        events.push_back({{"id", st.integer(0)},
                          {"ts", st.integer(1)},
                          {"event", st.text(2)},
                          {"risk_level", st.text(3)},
                          {"source", st.text(4)}});
    }
    return {{"entry_id", entry_id}, {"events", events}};
}
} // namespace keybox
