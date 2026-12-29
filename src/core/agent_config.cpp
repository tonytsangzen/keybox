#include "agent_config.h"

#include "crypto.h"
#include "error.h"
#include "fsutil.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <optional>
#include <string>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace fs = std::filesystem;
using json = nlohmann::json;

namespace keybox::agent_config {
namespace {

enum class Format { Json, Toml, Manual };

struct AgentDef {
    std::string id;
    std::string name;
    Format format = Format::Json;
    std::string config_path;
    std::string config_root;    // JSON root key ("mcpServers" or "servers") / TOML table
    std::string detection_dir;  // additional directory used for installed detection
    std::string description;
};

#if !defined(__APPLE__)
std::string env_or_empty(const char* name) {
    const char* v = std::getenv(name);
    return v ? std::string(v) : std::string();
}
#endif

#if !defined(__APPLE__) && !defined(_WIN32)
std::string xdg_config_dir() {
    const std::string env = env_or_empty("XDG_CONFIG_HOME");
    if (!env.empty()) return env;
    return fsutil::join_path(fsutil::home_dir(), ".config");
}
#endif

std::vector<AgentDef> definitions() {
    const std::string home = fsutil::home_dir();
    std::vector<AgentDef> out;
    // Claude Code user scope
    out.push_back({"claude-code", "Claude Code", Format::Json, fsutil::join_path(home, ".claude.json"),
                   "mcpServers", fsutil::join_path(home, ".claude"),
                   "~/.claude.json · mcpServers（HTTP 传输）"});
    // Qoder (CLI / IDE Connectors user-level configuration)
    out.push_back({"qoder", "Qoder", Format::Json, fsutil::join_path(fsutil::join_path(home, ".qoder"), "settings.json"),
                   "mcpServers", fsutil::join_path(home, ".qoder"), "~/.qoder/settings.json · mcpServers（type=http）"});
    // Cursor
    out.push_back({"cursor", "Cursor", Format::Json, fsutil::join_path(fsutil::join_path(home, ".cursor"), "mcp.json"),
                   "mcpServers", fsutil::join_path(home, ".cursor"), "~/.cursor/mcp.json · mcpServers（url）"});
    // VS Code (Copilot / built-in MCP support)
#if defined(_WIN32)
    {
        std::string appdata = env_or_empty("APPDATA");
        if (appdata.empty()) appdata = fsutil::join_path(home, "AppData/Roaming");
        const std::string dir = fsutil::join_path(fsutil::join_path(appdata, "Code"), "User");
        out.push_back({"vscode", "VS Code", Format::Json, fsutil::join_path(dir, "mcp.json"),
                       "servers", dir, "%APPDATA%/Code/User/mcp.json · servers（type=http）"});
    }
#elif defined(__APPLE__)
    {
        const std::string dir = fsutil::join_path(
            fsutil::join_path(fsutil::join_path(home, "Library"), "Application Support"), "Code/User");
        out.push_back({"vscode", "VS Code", Format::Json, fsutil::join_path(dir, "mcp.json"),
                       "servers", dir, "~/Library/Application Support/Code/User/mcp.json · servers（type=http）"});
    }
#else
    {
        const std::string dir = fsutil::join_path(fsutil::join_path(xdg_config_dir(), "Code"), "User");
        out.push_back({"vscode", "VS Code", Format::Json, fsutil::join_path(dir, "mcp.json"),
                       "servers", dir, "~/.config/Code/User/mcp.json · servers（type=http）"});
    }
#endif
    // GitHub Copilot CLI
    out.push_back({"copilot", "GitHub Copilot CLI", Format::Json,
                   fsutil::join_path(fsutil::join_path(home, ".copilot"), "mcp-config.json"),
                   "mcpServers", fsutil::join_path(home, ".copilot"), "~/.copilot/mcp-config.json · mcpServers"});
    // Windsurf
    out.push_back({"windsurf", "Windsurf", Format::Json,
                   fsutil::join_path(fsutil::join_path(fsutil::join_path(home, ".codeium"), "windsurf"), "mcp_config.json"),
                   "mcpServers", fsutil::join_path(fsutil::join_path(home, ".codeium"), "windsurf"),
                   "~/.codeium/windsurf/mcp_config.json · mcpServers（serverUrl）"});
    // Gemini CLI
    out.push_back({"gemini", "Gemini CLI", Format::Json, fsutil::join_path(fsutil::join_path(home, ".gemini"), "settings.json"),
                   "mcpServers", fsutil::join_path(home, ".gemini"), "~/.gemini/settings.json · mcpServers（httpUrl）"});
    // OpenAI Codex CLI
    out.push_back({"codex", "Codex CLI", Format::Toml, fsutil::join_path(fsutil::join_path(home, ".codex"), "config.toml"),
                   "mcp_servers.keybox", fsutil::join_path(home, ".codex"),
                   "~/.codex/config.toml · [mcp_servers.keybox] url"});
    // Claude Desktop supports remote MCP via Connectors, not the JSON file.
#if defined(__APPLE__)
    {
        const std::string dir = fsutil::join_path(
            fsutil::join_path(fsutil::join_path(home, "Library"), "Application Support"), "Claude");
        out.push_back({"claude-desktop", "Claude Desktop", Format::Manual,
                       fsutil::join_path(dir, "claude_desktop_config.json"), "", dir,
                       "远程 MCP 请在 Claude Desktop「设置 → Connectors」添加自定义连接器并填入端点 URL"});
    }
#elif defined(_WIN32)
    {
        std::string appdata = env_or_empty("APPDATA");
        if (appdata.empty()) appdata = fsutil::join_path(home, "AppData/Roaming");
        const std::string dir = fsutil::join_path(appdata, "Claude");
        out.push_back({"claude-desktop", "Claude Desktop", Format::Manual,
                       fsutil::join_path(dir, "claude_desktop_config.json"), "", dir,
                       "远程 MCP 请在 Claude Desktop「设置 → Connectors」添加自定义连接器并填入端点 URL"});
    }
#else
    {
        const std::string dir = fsutil::join_path(xdg_config_dir(), "Claude");
        out.push_back({"claude-desktop", "Claude Desktop", Format::Manual,
                       fsutil::join_path(dir, "claude_desktop_config.json"), "", dir,
                       "远程 MCP 请在 Claude Desktop「设置 → Connectors」添加自定义连接器并填入端点 URL"});
    }
#endif
    return out;
}

bool valid_endpoint(const std::string& endpoint) {
    if (endpoint.size() < 12 || endpoint.size() > 500) return false;
    if (endpoint.rfind("http://127.0.0.1:", 0) != 0 && endpoint.rfind("http://localhost:", 0) != 0) return false;
    for (unsigned char c : endpoint) {
        if (c <= 0x20 || c >= 0x7f || c == '"' || c == '\\') return false;
    }
    return true;
}

bool parent_has_symlink(const fs::path& path) {
    std::error_code ec;
    fs::path cur = path.parent_path();
    while (!cur.empty()) {
        auto st = fs::symlink_status(cur, ec);
        if (!ec && fs::is_symlink(st)) return true;
        if (!ec && fs::exists(st)) break;
        fs::path parent = cur.parent_path();
        if (parent == cur) break;
        cur = parent;
    }
    return false;
}

bool safe_target(const std::string& path, bool& exists, std::string& error) {
    std::error_code ec;
    const fs::path p(path);
    const auto st = fs::symlink_status(p, ec);
    if (!ec && fs::is_symlink(st)) {
        error = "目标配置文件是符号链接，拒绝写入";
        return false;
    }
    if (!ec && fs::exists(st) && !fs::is_regular_file(p, ec)) {
        error = "目标路径不是普通文件";
        return false;
    }
    if (parent_has_symlink(p)) {
        error = "目标配置目录包含符号链接，拒绝写入";
        return false;
    }
    exists = !ec && fs::is_regular_file(p, ec);
    return true;
}

std::string file_read(const std::string& path, bool& exists, std::string& error) {
    std::error_code ec;
    exists = fs::exists(fs::symlink_status(path, ec));
    if (!exists) return {};
    auto content = fsutil::read_text_file(path, 4u * 1024 * 1024);
    if (!content) {
        error = "无法读取配置文件（可能不是普通文件或超过 4MB）";
        return {};
    }
    return *content;
}

bool atomic_write(const std::string& path, const std::string& content, std::string& error) {
    std::error_code ec;
    const fs::path target(path);
    const fs::path parent = target.parent_path();
    if (!parent.empty()) {
        if (fs::exists(parent, ec)) {
            if (!fs::is_directory(parent, ec)) {
                error = "配置目录路径不是目录";
                return false;
            }
        } else if (!fs::create_directories(parent, ec) && ec) {
            error = "无法创建配置目录：" + ec.message();
            return false;
        }
    }
    unsigned mode = 0600;
#ifndef _WIN32
    struct stat st {};
    if (::stat(path.c_str(), &st) == 0 && S_ISREG(st.st_mode)) {
        mode = static_cast<unsigned>(st.st_mode & 0777);
    }
#endif
    const std::string temp = path + ".keybox-" + crypto::random_hex(6) + ".tmp";
    auto ws = fsutil::write_secure_file(temp, content, mode, false);
    if (ws != fsutil::WriteStatus::Ok) {
        fsutil::remove_regular_file(temp);
        error = "无法写入临时配置文件";
        return false;
    }
    std::error_code rename_ec;
    fs::rename(temp, path, rename_ec);
    if (rename_ec) {
        fsutil::remove_regular_file(temp);
        error = "无法替换配置文件：" + rename_ec.message();
        return false;
    }
    return true;
}

json entry_for_agent(const AgentDef& def, const std::string& endpoint) {
    if (def.id == "windsurf") return json{{"serverUrl", endpoint}};
    if (def.id == "gemini") return json{{"httpUrl", endpoint}};
    if (def.id == "cursor") return json{{"url", endpoint}};
    if (def.id == "vscode") return json{{"type", "http"}, {"url", endpoint}};
    return json{{"type", "http"}, {"url", endpoint}};
}

bool json_configured(const json& root, const AgentDef& def, const std::string& endpoint) {
    if (!root.is_object() || !root.contains(def.config_root) || !root[def.config_root].is_object()) return false;
    const auto& servers = root[def.config_root];
    if (!servers.contains("keybox") || !servers["keybox"].is_object()) return false;
    const auto& entry = servers["keybox"];
    const std::string url = entry.contains("url") && entry["url"].is_string()
                                ? entry["url"].get<std::string>()
                                : (entry.contains("serverUrl") && entry["serverUrl"].is_string()
                                       ? entry["serverUrl"].get<std::string>()
                                       : (entry.contains("httpUrl") && entry["httpUrl"].is_string()
                                              ? entry["httpUrl"].get<std::string>()
                                              : ""));
    return url == endpoint;
}

bool toml_configured(const std::string& content, const std::string& endpoint) {
    const std::string section = "[mcp_servers.keybox]";
    const std::string needle = "url = \"" + endpoint + "\"";
    const size_t pos = content.find(section);
    if (pos == std::string::npos) return false;
    size_t end = content.find("\n[", pos + section.size());
    if (end == std::string::npos) end = content.size();
    return content.find(needle, pos) != std::string::npos && content.find(needle, pos) < end;
}

std::string update_toml(const std::string& content, const std::string& endpoint) {
    const std::string section = "[mcp_servers.keybox]";
    const std::string block = section + "\nurl = \"" + endpoint + "\"\n";
    const size_t pos = content.find(section);
    if (pos == std::string::npos) {
        std::string out = content;
        if (!out.empty() && out.back() != '\n') out.push_back('\n');
        if (!out.empty() && out.size() >= 2 && out.substr(out.size() - 2) != "\n\n") out.push_back('\n');
        out += block;
        return out;
    }
    size_t end = content.find("\n[", pos + section.size());
    if (end == std::string::npos) end = content.size();
    else ++end; // keep the next table header
    return content.substr(0, pos) + block + content.substr(end);
}

json agent_json(const AgentDef& def, const std::string& endpoint) {
    json j;
    j["id"] = def.id;
    j["name"] = def.name;
    j["config_path"] = def.config_path;
    j["format"] = def.format == Format::Json ? "json" : (def.format == Format::Toml ? "toml" : "manual");
    j["injectable"] = def.format != Format::Manual;
    j["description"] = def.description;
    bool found_file = false;
    std::error_code ec;
    found_file = fs::exists(fs::symlink_status(def.config_path, ec));
    bool detected = found_file;
    if (!detected && !def.detection_dir.empty()) {
        detected = fs::exists(fs::symlink_status(def.detection_dir, ec));
    }
    j["detected"] = detected;
    bool configured = false;
    std::string status_error;
    if (found_file) {
        if (def.format == Format::Json) {
            auto content = fsutil::read_text_file(def.config_path, 4u * 1024 * 1024);
            if (!content) {
                status_error = "配置文件不可读或不是普通文件";
            } else {
                try {
                    json root = content->empty() ? json::object() : json::parse(*content);
                    configured = json_configured(root, def, endpoint);
                } catch (const std::exception&) {
                    status_error = "配置文件不是有效 JSON";
                }
            }
        } else if (def.format == Format::Toml) {
            auto content = fsutil::read_text_file(def.config_path, 4u * 1024 * 1024);
            if (!content) status_error = "配置文件不可读或不是普通文件";
            else configured = toml_configured(*content, endpoint);
        }
    }
    j["configured"] = configured;
    if (!status_error.empty()) j["status_error"] = status_error;
    return j;
}

std::optional<AgentDef> lookup(const std::string& id) {
    for (const auto& d : definitions()) {
        if (d.id == id) return d;
    }
    return std::nullopt;
}

json inject_one(const AgentDef& def, const std::string& endpoint, bool dry_run_unchanged) {
    if (def.format == Format::Manual) {
        throw Error("unsupported_agent", "该 Agent 请手动在应用设置中添加 Keybox MCP 端点：" + endpoint, 400);
    }
    bool exists = false;
    std::string err;
    if (!safe_target(def.config_path, exists, err)) {
        throw Error("io_error", err, 409);
    }
    std::string before;
    bool file_exists = false;
    std::string read_err;
    if (def.format == Format::Json) {
        before = file_read(def.config_path, file_exists, read_err);
        if (!read_err.empty()) throw Error("io_error", read_err, 409);
        json root = json::object();
        if (!before.empty() && !std::all_of(before.begin(), before.end(), [](unsigned char c) { return std::isspace(c) != 0; })) {
            try {
                root = json::parse(before);
            } catch (const std::exception&) {
                throw Error("invalid_config", "现有配置文件不是有效 JSON，未修改", 409);
            }
            if (!root.is_object()) throw Error("invalid_config", "现有配置文件顶层不是 JSON 对象，未修改", 409);
        }
        if (!root.contains(def.config_root)) {
            root[def.config_root] = json::object();
        } else if (!root[def.config_root].is_object()) {
            throw Error("invalid_config", "现有配置中的 " + def.config_root + " 不是对象，未修改", 409);
        }
        root[def.config_root]["keybox"] = entry_for_agent(def, endpoint);
        const std::string after = root.dump(2) + "\n";
        if (dry_run_unchanged && file_exists && before == after) {
            return {{"changed", false}, {"config_path", def.config_path}};
        }
        if (!atomic_write(def.config_path, after, err)) throw Error("io_error", err, 500);
    } else if (def.format == Format::Toml) {
        before = file_read(def.config_path, file_exists, read_err);
        if (!read_err.empty()) throw Error("io_error", read_err, 409);
        const std::string after = update_toml(before, endpoint);
        if (dry_run_unchanged && file_exists && before == after) {
            return {{"changed", false}, {"config_path", def.config_path}};
        }
        if (!atomic_write(def.config_path, after, err)) throw Error("io_error", err, 500);
    }
    return {{"changed", true}, {"config_path", def.config_path}};
}

} // namespace

json list_agents(const std::string& endpoint) {
    json agents = json::array();
    for (const auto& def : definitions()) {
        agents.push_back(agent_json(def, endpoint));
    }
    return {{"endpoint", endpoint}, {"agents", agents}};
}

json inject_agent(const std::string& agent_id, const std::string& endpoint) {
    if (!valid_endpoint(endpoint)) throw Error("invalid_endpoint", "MCP 端点无效", 400);
    auto def = lookup(agent_id);
    if (!def) throw Error("not_found", "未知 Agent：" + agent_id, 404);
    json r = inject_one(*def, endpoint, true);
    json agent = agent_json(*def, endpoint);
    return {{"agent", agent}, {"changed", r.value("changed", true)}, {"config_path", def->config_path}};
}

json inject_detected(const std::string& endpoint) {
    if (!valid_endpoint(endpoint)) throw Error("invalid_endpoint", "MCP 端点无效", 400);
    json results = json::array();
    for (const auto& def : definitions()) {
        if (def.format == Format::Manual) continue;
        const json info = agent_json(def, endpoint);
        if (!info.value("detected", false)) continue;
        try {
            json r = inject_one(def, endpoint, true);
            results.push_back({{"id", def.id},
                               {"name", def.name},
                               {"ok", true},
                               {"changed", r.value("changed", true)},
                               {"config_path", def.config_path},
                               {"message", r.value("changed", true) ? "已写入配置" : "配置已是最新"}});
        } catch (const Error& e) {
            results.push_back({{"id", def.id},
                               {"name", def.name},
                               {"ok", false},
                               {"config_path", def.config_path},
                               {"message", std::string(e.what())}});
        }
    }
    int ok_count = 0;
    for (const auto& r : results) {
        if (r.value("ok", false)) ++ok_count;
    }
    return {{"results", results}, {"injected", ok_count}, {"total", results.size()}};
}

} // namespace keybox::agent_config
