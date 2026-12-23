#include "database.h"

#include "error.h"

#include <sqlite3.h>

#include <cstring>
#include <utility>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace km {

Statement::Statement(sqlite3* db, std::string_view sql) : db_(db) {
    if (sqlite3_prepare_v2(db_, sql.data(), static_cast<int>(sql.size()), &stmt_, nullptr) != SQLITE_OK) {
        throw Error("internal", std::string("SQL 预处理失败: ") + sqlite3_errmsg(db_), 500);
    }
}

Statement::~Statement() {
    if (stmt_) sqlite3_finalize(stmt_);
}

Statement& Statement::bind(int idx, const std::string& value) {
    if (sqlite3_bind_text(stmt_, idx, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT) != SQLITE_OK) {
        throw Error("internal", std::string("SQL 绑定失败: ") + sqlite3_errmsg(db_), 500);
    }
    return *this;
}

Statement& Statement::bind(int idx, std::string_view value) {
    if (sqlite3_bind_text(stmt_, idx, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT) != SQLITE_OK) {
        throw Error("internal", std::string("SQL 绑定失败: ") + sqlite3_errmsg(db_), 500);
    }
    return *this;
}

Statement& Statement::bind(int idx, int64_t value) {
    if (sqlite3_bind_int64(stmt_, idx, value) != SQLITE_OK) {
        throw Error("internal", std::string("SQL 绑定失败: ") + sqlite3_errmsg(db_), 500);
    }
    return *this;
}

Statement& Statement::bind(int idx, int value) {
    return bind(idx, static_cast<int64_t>(value));
}

Statement& Statement::bind(int idx, double value) {
    if (sqlite3_bind_double(stmt_, idx, value) != SQLITE_OK) {
        throw Error("internal", std::string("SQL 绑定失败: ") + sqlite3_errmsg(db_), 500);
    }
    return *this;
}

Statement& Statement::bind_blob(int idx, const std::string& value) {
    if (sqlite3_bind_blob(stmt_, idx, value.data(), static_cast<int>(value.size()), SQLITE_TRANSIENT) != SQLITE_OK) {
        throw Error("internal", std::string("SQL 绑定失败: ") + sqlite3_errmsg(db_), 500);
    }
    return *this;
}

Statement& Statement::bind_null(int idx) {
    if (sqlite3_bind_null(stmt_, idx) != SQLITE_OK) {
        throw Error("internal", std::string("SQL 绑定失败: ") + sqlite3_errmsg(db_), 500);
    }
    return *this;
}

bool Statement::step() {
    int rc = sqlite3_step(stmt_);
    if (rc == SQLITE_ROW) return true;
    if (rc == SQLITE_DONE) return false;
    if (rc == SQLITE_CONSTRAINT) {
        throw Error("conflict", "数据唯一性约束冲突", 409);
    }
    throw Error("internal", std::string("数据库错误: ") + sqlite3_errmsg(db_), 500);
}

void Statement::exec() {
    while (step()) {
    }
}

std::string Statement::text(int col) const {
    const unsigned char* p = sqlite3_column_text(stmt_, col);
    int n = sqlite3_column_bytes(stmt_, col);
    if (!p || n <= 0) return {};
    return std::string(reinterpret_cast<const char*>(p), static_cast<size_t>(n));
}

std::string Statement::blob(int col) const {
    const void* p = sqlite3_column_blob(stmt_, col);
    int n = sqlite3_column_bytes(stmt_, col);
    if (!p || n <= 0) return {};
    return std::string(static_cast<const char*>(p), static_cast<size_t>(n));
}

int64_t Statement::integer(int col) const {
    return sqlite3_column_int64(stmt_, col);
}

double Statement::real(int col) const {
    return sqlite3_column_double(stmt_, col);
}

bool Statement::is_null(int col) const {
    return sqlite3_column_type(stmt_, col) == SQLITE_NULL;
}

Database::Database(const std::string& path) {
    int rc = sqlite3_open_v2(path.c_str(), &db_, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE | SQLITE_OPEN_FULLMUTEX,
                             nullptr);
    if (rc != SQLITE_OK) {
        std::string msg = db_ ? sqlite3_errmsg(db_) : "未知错误";
        if (db_) {
            sqlite3_close(db_);
            db_ = nullptr;
        }
        throw Error("internal", "无法打开数据库: " + msg, 500);
    }
#ifndef _WIN32
    ::chmod(path.c_str(), 0600);
#endif
    exec("PRAGMA foreign_keys = ON;");
    exec("PRAGMA journal_mode = WAL;");
    exec("PRAGMA synchronous = NORMAL;");
    exec("PRAGMA busy_timeout = 5000;");
    migrate();
#ifndef _WIN32
    ::chmod((path + "-wal").c_str(), 0600);
    ::chmod((path + "-shm").c_str(), 0600);
#endif
}

Database::~Database() {
    if (db_) sqlite3_close(db_);
}

void Database::exec(std::string_view sql) {
    char* err = nullptr;
    if (sqlite3_exec(db_, std::string(sql).c_str(), nullptr, nullptr, &err) != SQLITE_OK) {
        std::string msg = err ? err : "未知错误";
        if (err) sqlite3_free(err);
        throw Error("internal", "数据库执行失败: " + msg, 500);
    }
}

void Database::migrate() {
    exec(R"SQL(
CREATE TABLE IF NOT EXISTS meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS keys (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    type_id TEXT NOT NULL,
    bits INTEGER NOT NULL,
    comment TEXT NOT NULL DEFAULT '',
    public_key TEXT NOT NULL,
    fingerprint TEXT NOT NULL UNIQUE,
    private_blob BLOB NOT NULL,
    passphrase_enc TEXT,
    has_passphrase INTEGER NOT NULL DEFAULT 0,
    is_ephemeral INTEGER NOT NULL DEFAULT 0,
    status TEXT NOT NULL DEFAULT 'active',
    created_at INTEGER NOT NULL,
    expires_at INTEGER,
    rotate_after_days INTEGER,
    rotated_from INTEGER,
    last_used_at INTEGER,
    revoked_at INTEGER,
    notes TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_keys_status ON keys(status);
CREATE INDEX IF NOT EXISTS idx_keys_expires ON keys(expires_at);
CREATE TABLE IF NOT EXISTS host_groups (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL COLLATE NOCASE UNIQUE,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS hosts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    hostname TEXT NOT NULL,
    port INTEGER NOT NULL DEFAULT 22,
    username TEXT NOT NULL,
    auth_type TEXT NOT NULL DEFAULT 'key',
    key_id INTEGER REFERENCES keys(id) ON DELETE SET NULL,
    password_enc TEXT,
    notes TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    last_connected_at INTEGER,
    group_id INTEGER REFERENCES host_groups(id) ON DELETE SET NULL,
    is_jump INTEGER NOT NULL DEFAULT 0,
    jump_host_id INTEGER REFERENCES hosts(id) ON DELETE SET NULL,
    probe_status TEXT NOT NULL DEFAULT 'unknown',
    last_probe_at INTEGER,
    last_probe_error TEXT NOT NULL DEFAULT '',
    last_probe_latency_ms INTEGER,
    last_probe_banner TEXT NOT NULL DEFAULT '',
    kind TEXT NOT NULL DEFAULT 'standard',
    sudo_password_enc TEXT,
    mac_address TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS port_forwards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    via_host_id INTEGER NOT NULL REFERENCES hosts(id) ON DELETE CASCADE,
    local_port INTEGER NOT NULL,
    remote_host TEXT NOT NULL,
    remote_port INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_port_forwards_via ON port_forwards(via_host_id);
CREATE TABLE IF NOT EXISTS kube_configs (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name TEXT NOT NULL,
    filename TEXT NOT NULL,
    content_enc TEXT NOT NULL,
    content_sha256 TEXT NOT NULL UNIQUE,
    size INTEGER NOT NULL DEFAULT 0,
    current_context TEXT NOT NULL DEFAULT '',
    cluster_count INTEGER NOT NULL DEFAULT 0,
    context_count INTEGER NOT NULL DEFAULT 0,
    user_count INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL,
    server TEXT NOT NULL DEFAULT '',
    jump_host_id INTEGER REFERENCES hosts(id) ON DELETE SET NULL
);
CREATE TABLE IF NOT EXISTS deployments (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    key_id INTEGER NOT NULL REFERENCES keys(id) ON DELETE CASCADE,
    path TEXT NOT NULL,
    public_path TEXT NOT NULL,
    exported_at INTEGER NOT NULL,
    private_sha256 TEXT NOT NULL,
    public_sha256 TEXT NOT NULL,
    UNIQUE(key_id, path)
);
CREATE INDEX IF NOT EXISTS idx_deployments_path ON deployments(path);
CREATE TABLE IF NOT EXISTS audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    action TEXT NOT NULL,
    entity_type TEXT NOT NULL DEFAULT '',
    entity_id INTEGER,
    subject TEXT NOT NULL DEFAULT '',
    detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_log(ts DESC, id DESC);
CREATE TABLE IF NOT EXISTS request_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    duration_ms INTEGER NOT NULL DEFAULT 0,
    status INTEGER NOT NULL DEFAULT 0,
    source TEXT NOT NULL DEFAULT '',
    method TEXT NOT NULL DEFAULT '',
    path TEXT NOT NULL DEFAULT '',
    query TEXT NOT NULL DEFAULT '',
    operation TEXT NOT NULL DEFAULT '',
    client TEXT NOT NULL DEFAULT '',
    payload TEXT NOT NULL DEFAULT '',
    error_code TEXT NOT NULL DEFAULT '',
    error_message TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_request_log_ts ON request_log(ts DESC, id DESC);
CREATE TABLE IF NOT EXISTS ai_config (
    id INTEGER PRIMARY KEY CHECK(id = 1),
    enabled INTEGER NOT NULL DEFAULT 0,
    base_url TEXT NOT NULL DEFAULT '',
    api_key_enc TEXT NOT NULL DEFAULT '',
    model TEXT NOT NULL DEFAULT '',
    temperature REAL NOT NULL DEFAULT 0.2,
    timeout_seconds INTEGER NOT NULL DEFAULT 60,
    security_review_enabled INTEGER NOT NULL DEFAULT 1,
    updated_at INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS mcp_grants (
    id TEXT PRIMARY KEY,
    token_hash TEXT NOT NULL UNIQUE,
    token_enc TEXT NOT NULL,
    client_name TEXT NOT NULL,
    client_version TEXT NOT NULL DEFAULT '',
    scopes_json TEXT NOT NULL,
    commands_json TEXT NOT NULL,
    duration_seconds INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL,
    last_used_at INTEGER,
    request_id TEXT NOT NULL DEFAULT '',
    auto_approved INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_mcp_grants_expires ON mcp_grants(expires_at);
CREATE TABLE IF NOT EXISTS mcp_auto_rules (
    id TEXT PRIMARY KEY,
    fingerprint_hash TEXT NOT NULL UNIQUE,
    client_name TEXT NOT NULL,
    client_version TEXT NOT NULL DEFAULT '',
    allow_low_risk INTEGER NOT NULL DEFAULT 1,
    allow_high_risk INTEGER NOT NULL DEFAULT 0,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_mcp_auto_rules_expires ON mcp_auto_rules(expires_at);
)SQL");

    // Existing databases need new host columns added in place (SQLite cannot add them via IF NOT EXISTS).
    bool has_group_column = false;
    bool has_is_jump_column = false;
    bool has_jump_host_column = false;
    bool has_probe_status_column = false;
    bool has_last_probe_at_column = false;
    bool has_last_probe_error_column = false;
    bool has_last_probe_latency_column = false;
    bool has_last_probe_banner_column = false;
    bool has_kind_column = false;
    bool has_sudo_password_column = false;
    bool has_mac_column = false;
    {
        Statement st(db_, "PRAGMA table_info(hosts)");
        while (st.step()) {
            const std::string col = st.text(1);
            if (col == "group_id") has_group_column = true;
            if (col == "is_jump") has_is_jump_column = true;
            if (col == "jump_host_id") has_jump_host_column = true;
            if (col == "probe_status") has_probe_status_column = true;
            if (col == "last_probe_at") has_last_probe_at_column = true;
            if (col == "last_probe_error") has_last_probe_error_column = true;
            if (col == "last_probe_latency_ms") has_last_probe_latency_column = true;
            if (col == "last_probe_banner") has_last_probe_banner_column = true;
            if (col == "kind") has_kind_column = true;
            if (col == "sudo_password_enc") has_sudo_password_column = true;
            if (col == "mac_address") has_mac_column = true;
        }
    }
    if (!has_group_column) {
        exec("ALTER TABLE hosts ADD COLUMN group_id INTEGER REFERENCES host_groups(id) ON DELETE SET NULL;");
    }
    if (!has_is_jump_column) {
        exec("ALTER TABLE hosts ADD COLUMN is_jump INTEGER NOT NULL DEFAULT 0;");
    }
    if (!has_jump_host_column) {
        exec("ALTER TABLE hosts ADD COLUMN jump_host_id INTEGER REFERENCES hosts(id) ON DELETE SET NULL;");
    }
    if (!has_probe_status_column) {
        exec("ALTER TABLE hosts ADD COLUMN probe_status TEXT NOT NULL DEFAULT 'unknown';");
    }
    if (!has_last_probe_at_column) {
        exec("ALTER TABLE hosts ADD COLUMN last_probe_at INTEGER;");
    }
    if (!has_last_probe_error_column) {
        exec("ALTER TABLE hosts ADD COLUMN last_probe_error TEXT NOT NULL DEFAULT '';");
    }
    if (!has_last_probe_latency_column) {
        exec("ALTER TABLE hosts ADD COLUMN last_probe_latency_ms INTEGER;");
    }
    if (!has_last_probe_banner_column) {
        exec("ALTER TABLE hosts ADD COLUMN last_probe_banner TEXT NOT NULL DEFAULT '';");
    }
    if (!has_kind_column) {
        exec("ALTER TABLE hosts ADD COLUMN kind TEXT NOT NULL DEFAULT 'standard';");
    }
    if (!has_sudo_password_column) {
        exec("ALTER TABLE hosts ADD COLUMN sudo_password_enc TEXT;");
    }
    if (!has_mac_column) {
        exec("ALTER TABLE hosts ADD COLUMN mac_address TEXT NOT NULL DEFAULT '';");
    }
    exec("CREATE INDEX IF NOT EXISTS idx_hosts_mac ON hosts(mac_address);");
    // Rename the legacy "kubenet" kind to "kubernetes" in existing databases.
    exec("UPDATE hosts SET kind = 'kubernetes' WHERE kind = 'kubenet';");
    exec("CREATE INDEX IF NOT EXISTS idx_hosts_group ON hosts(group_id);");
    exec("CREATE INDEX IF NOT EXISTS idx_hosts_jump_host ON hosts(jump_host_id);");

    bool has_kube_server = false;
    bool has_kube_jump_host = false;
    {
        Statement st(db_, "PRAGMA table_info(kube_configs)");
        while (st.step()) {
            const std::string col = st.text(1);
            if (col == "server") has_kube_server = true;
            if (col == "jump_host_id") has_kube_jump_host = true;
        }
    }
    if (!has_kube_server) {
        exec("ALTER TABLE kube_configs ADD COLUMN server TEXT NOT NULL DEFAULT '';");
    }
    if (!has_kube_jump_host) {
        exec("ALTER TABLE kube_configs ADD COLUMN jump_host_id INTEGER REFERENCES hosts(id) ON DELETE SET NULL;");
    }
    exec("CREATE INDEX IF NOT EXISTS idx_kube_configs_jump ON kube_configs(jump_host_id);");

    bool has_auto_low_risk = false;
    bool has_auto_high_risk = false;
    {
        Statement st(db_, "PRAGMA table_info(mcp_auto_rules)");
        while (st.step()) {
            const std::string col = st.text(1);
            if (col == "allow_low_risk") has_auto_low_risk = true;
            if (col == "allow_high_risk") has_auto_high_risk = true;
        }
    }
    if (!has_auto_low_risk) {
        exec("ALTER TABLE mcp_auto_rules ADD COLUMN allow_low_risk INTEGER NOT NULL DEFAULT 1;");
    }
    if (!has_auto_high_risk) {
        exec("ALTER TABLE mcp_auto_rules ADD COLUMN allow_high_risk INTEGER NOT NULL DEFAULT 0;");
    }
}

std::optional<std::string> Database::get_meta(const std::string& key) {
    Statement st(db_, "SELECT value FROM meta WHERE key = ?1");
    st.bind(1, key);
    if (!st.step()) return std::nullopt;
    return st.text(0);
}

void Database::set_meta(const std::string& key, const std::string& value) {
    Statement st(db_, "INSERT INTO meta(key, value) VALUES(?1, ?2) ON CONFLICT(key) DO UPDATE SET value = excluded.value");
    st.bind(1, key).bind(2, value);
    st.exec();
}

Transaction::Transaction(Database& db) : db_(db) {
    db_.exec("BEGIN IMMEDIATE;");
}

Transaction::~Transaction() {
    if (active_) {
        try {
            db_.exec("ROLLBACK;");
        } catch (...) {
        }
    }
}

void Transaction::commit() {
    if (!active_) return;
    db_.exec("COMMIT;");
    active_ = false;
}

} // namespace km
