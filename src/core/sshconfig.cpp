#include "sshconfig.h"

#include "fsutil.h"

#include <algorithm>
#include <cctype>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <optional>
#include <set>
#include <sstream>
#include <system_error>

#ifndef _WIN32
#include <sys/stat.h>
#endif

namespace fs = std::filesystem;

namespace keybox::sshconfig {
namespace {

constexpr int kMaxIncludeDepth = 4;
constexpr size_t kMaxConfigBytes = 1u << 20;
constexpr size_t kMaxKnownHostsBytes = 4u << 20;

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

bool has_control(const std::string& s) {
    for (unsigned char c : s) {
        if (c < 0x20 || c == 0x7f) return true;
    }
    return false;
}

std::optional<std::string> read_text(const std::string& path, size_t max_bytes) {
    std::error_code ec;
    auto st = fs::status(path, ec); // follows symlinks for read-only config access
    if (ec || !fs::is_regular_file(st)) return std::nullopt;
    auto size = fs::file_size(path, ec);
    if (ec || size > max_bytes) return std::nullopt;
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (content.size() > max_bytes) return std::nullopt;
    return content;
}

// Removes a '#' comment that starts a token outside of quotes.
std::string strip_comment(const std::string& line) {
    bool in_single = false;
    bool in_double = false;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (c == '\'' && !in_double) in_single = !in_single;
        else if (c == '"' && !in_single) in_double = !in_double;
        else if (c == '#' && !in_single && !in_double && (i == 0 || std::isspace(static_cast<unsigned char>(line[i - 1])))) {
            return line.substr(0, i);
        }
    }
    return line;
}

std::vector<std::string> split_args(const std::string& s) {
    std::vector<std::string> out;
    std::string cur;
    bool in_single = false;
    bool in_double = false;
    bool has_token = false;
    for (char c : s) {
        if (in_single) {
            if (c == '\'') in_single = false;
            else cur.push_back(c);
            continue;
        }
        if (in_double) {
            if (c == '"') in_double = false;
            else cur.push_back(c);
            continue;
        }
        if (c == '\'') {
            in_single = true;
            has_token = true;
        } else if (c == '"') {
            in_double = true;
            has_token = true;
        } else if (std::isspace(static_cast<unsigned char>(c))) {
            if (has_token) {
                out.push_back(cur);
                cur.clear();
                has_token = false;
            }
        } else {
            cur.push_back(c);
            has_token = true;
        }
    }
    if (has_token) out.push_back(cur);
    return out;
}

std::string join_args(const std::vector<std::string>& args) {
    std::string out;
    for (size_t i = 0; i < args.size(); ++i) {
        if (i) out.push_back(' ');
        out += args[i];
    }
    return out;
}

std::string expand_tilde(const std::string& value, const std::string& home_dir) {
    if (value == "~") return home_dir;
    if (value.size() >= 2 && value[0] == '~' && (value[1] == '/' || value[1] == '\\')) {
        return (fs::path(home_dir) / value.substr(2)).lexically_normal().string();
    }
    return value;
}

// h_token = %h value (alias while resolving HostName, final hostname afterwards)
std::string expand_tokens(const std::string& value, const std::string& h_token, const std::string& r_token,
                          const std::string& p_token, const std::string& local_user, const std::string& home_dir) {
    std::string out;
    out.reserve(value.size() + 16);
    for (size_t i = 0; i < value.size(); ++i) {
        if (value[i] != '%' || i + 1 >= value.size()) {
            out.push_back(value[i]);
            continue;
        }
        char code = value[++i];
        switch (code) {
            case '%': out.push_back('%'); break;
            case 'h': out += h_token; break;
            case 'r': out += r_token; break;
            case 'p': out += p_token; break;
            case 'd': out += home_dir; break;
            case 'u': out += local_user; break;
            default:
                out.push_back('%');
                out.push_back(code);
                break;
        }
    }
    return out;
}

bool wildcard_match(const std::string& pattern, const std::string& text) {
    size_t p = 0;
    size_t t = 0;
    size_t star = std::string::npos;
    size_t mark = 0;
    while (t < text.size()) {
        if (p < pattern.size() && (pattern[p] == '?' || pattern[p] == text[t])) {
            ++p;
            ++t;
        } else if (p < pattern.size() && pattern[p] == '*') {
            star = p++;
            mark = t;
        } else if (star != std::string::npos) {
            p = star + 1;
            t = ++mark;
        } else {
            return false;
        }
    }
    while (p < pattern.size() && pattern[p] == '*') ++p;
    return p == pattern.size();
}

bool valid_hostname(const std::string& host) {
    if (host.empty() || host.size() > 253 || has_control(host)) return false;
    for (unsigned char c : host) {
        if (std::isspace(c) || c == '/' || c == '\\') return false;
    }
    return true;
}

bool valid_username(const std::string& user) {
    if (user.empty() || user.size() > 64 || has_control(user)) return false;
    for (unsigned char c : user) {
        if (std::isspace(c) || c == '@' || c == '/' || c == ':') return false;
    }
    return true;
}

bool concrete_alias(const std::string& alias) {
    if (alias.empty() || alias.size() > 80 || has_control(alias)) return false;
    for (unsigned char c : alias) {
        if (std::isspace(c) || c == '*' || c == '?' || c == '!' || c == '/' || c == '\\') return false;
    }
    return true;
}

struct Block {
    std::vector<std::string> patterns;
    std::optional<std::string> hostname;
    std::optional<std::string> user;
    std::optional<int> port;
    std::vector<std::string> identities;
};

struct ParseState {
    std::string ssh_dir;
    std::string home_dir;
    std::string local_user;
    std::optional<std::string> global_hostname;
    std::optional<std::string> global_user;
    std::optional<int> global_port;
    std::vector<std::string> global_identities;
    std::vector<Block> blocks;
    Block current;
    bool in_block = false;
    bool in_match = false;
    std::set<std::string> visited;
};

void flush_block(ParseState& st) {
    if (st.in_block) st.blocks.push_back(std::move(st.current));
    st.current = Block{};
    st.in_block = false;
}

int parse_port(const std::string& raw) {
    try {
        size_t used = 0;
        int v = std::stoi(trim(raw), &used);
        if (used != trim(raw).size() || v < 1 || v > 65535) return -1;
        return v;
    } catch (...) {
        return -1;
    }
}

void process_file(const std::string& path, int depth, ParseState& st);

void handle_include(const std::vector<std::string>& args, int depth, ParseState& st) {
    if (depth >= kMaxIncludeDepth) return;
    for (const auto& raw : args) {
        if (raw.empty()) continue;
        std::string expanded = expand_tilde(raw, st.home_dir);
        fs::path target = fs::path(expanded).is_absolute() ? fs::path(expanded) : fs::path(st.ssh_dir) / expanded;
        const std::string pattern = target.filename().string();
        if (pattern.find('*') != std::string::npos || pattern.find('?') != std::string::npos) {
            fs::path dir = target.parent_path();
            std::vector<std::string> matches;
            std::error_code ec;
            for (fs::directory_iterator it(dir, fs::directory_options::skip_permission_denied, ec), end;
                 !ec && it != end; it.increment(ec)) {
                const std::string name = it->path().filename().string();
                if (!wildcard_match(pattern, name)) continue;
                std::error_code sec;
                if (!fs::is_regular_file(it->path(), sec)) continue;
                matches.push_back(it->path().lexically_normal().string());
            }
            std::sort(matches.begin(), matches.end());
            for (const auto& m : matches) process_file(m, depth + 1, st);
        } else {
            process_file(target.lexically_normal().string(), depth + 1, st);
        }
    }
}

void apply_option(ParseState& st, const std::string& keyword, const std::vector<std::string>& args) {
    if (st.in_match || args.empty()) return;
    const std::string value = args.size() == 1 ? args[0] : join_args(args);
    if (keyword == "hostname") {
        if (st.in_block) {
            if (!st.current.hostname) st.current.hostname = value;
        } else if (!st.global_hostname) {
            st.global_hostname = value;
        }
    } else if (keyword == "user") {
        if (st.in_block) {
            if (!st.current.user) st.current.user = value;
        } else if (!st.global_user) {
            st.global_user = value;
        }
    } else if (keyword == "port") {
        int p = parse_port(value);
        if (p < 0) return;
        if (st.in_block) {
            if (!st.current.port) st.current.port = p;
        } else if (!st.global_port) {
            st.global_port = p;
        }
    } else if (keyword == "identityfile") {
        if (st.in_block) st.current.identities.push_back(value);
        else st.global_identities.push_back(value);
    }
}

void process_file(const std::string& path, int depth, ParseState& st) {
    if (depth > kMaxIncludeDepth) return;
    std::string key = fs::path(path).lexically_normal().string();
    if (!st.visited.insert(key).second) return; // include loop protection
    auto content = read_text(path, kMaxConfigBytes);
    if (!content) return;

    std::istringstream in(*content);
    std::string raw_line;
    while (std::getline(in, raw_line)) {
        if (!raw_line.empty() && raw_line.back() == '\r') raw_line.pop_back();
        std::string line = trim(strip_comment(raw_line));
        if (line.empty()) continue;

        size_t pos = 0;
        while (pos < line.size() && !std::isspace(static_cast<unsigned char>(line[pos])) && line[pos] != '=') ++pos;
        std::string keyword = lower(line.substr(0, pos));
        while (pos < line.size() && std::isspace(static_cast<unsigned char>(line[pos]))) ++pos;
        if (pos < line.size() && line[pos] == '=') {
            ++pos;
            while (pos < line.size() && std::isspace(static_cast<unsigned char>(line[pos]))) ++pos;
        }
        std::vector<std::string> args = split_args(line.substr(pos));

        if (keyword == "host") {
            flush_block(st);
            st.in_match = false;
            st.in_block = true;
            st.current = Block{};
            st.current.patterns = std::move(args);
        } else if (keyword == "match") {
            flush_block(st);
            st.in_match = true;
        } else if (keyword == "include") {
            handle_include(args, depth, st);
        } else {
            apply_option(st, keyword, args);
        }
    }
}


struct ConfigDirective {
    std::string keyword;
    std::vector<std::string> args;
    bool present = false;
};

ConfigDirective parse_config_directive(const std::string& raw_line) {
    ConfigDirective out;
    std::string line = trim(strip_comment(raw_line));
    if (line.empty()) return out;
    size_t pos = 0;
    while (pos < line.size() && !std::isspace(static_cast<unsigned char>(line[pos])) && line[pos] != '=') ++pos;
    out.keyword = lower(line.substr(0, pos));
    while (pos < line.size() && std::isspace(static_cast<unsigned char>(line[pos]))) ++pos;
    if (pos < line.size() && line[pos] == '=') {
        ++pos;
        while (pos < line.size() && std::isspace(static_cast<unsigned char>(line[pos]))) ++pos;
    }
    out.args = split_args(line.substr(pos));
    out.present = true;
    return out;
}

bool iequals_ascii(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    for (size_t i = 0; i < a.size(); ++i) {
        if (std::tolower(static_cast<unsigned char>(a[i])) != std::tolower(static_cast<unsigned char>(b[i]))) return false;
    }
    return true;
}

std::string sanitize_alias(const std::string& raw) {
    std::string out;
    out.reserve(raw.size());
    bool last_dash = false;
    for (char ch : raw) {
        unsigned char uc = static_cast<unsigned char>(ch);
        bool bad = std::isspace(uc) || uc < 0x20 || uc == 0x7f || ch == '*' || ch == '?' || ch == '!' || ch == '/' ||
                   ch == '\\' || ch == '#' || ch == '"' || ch == '\'' || ch == ',' || ch == ':';
        if (bad) {
            if (!out.empty() && !last_dash) {
                out.push_back('-');
                last_dash = true;
            }
        } else {
            out.push_back(ch);
            last_dash = false;
        }
    }
    while (!out.empty() && out.back() == '-') out.pop_back();
    while (!out.empty() && out.front() == '-') out.erase(out.begin());
    if (out.size() > 80) out.resize(80);
    if (!concrete_alias(out) || out.find(':') != std::string::npos || out.front() == '-') return std::string();
    return out;
}

std::string config_quote(const std::string& value) {
    std::string escaped;
    escaped.reserve(value.size() + 8);
    for (char ch : value) {
        if (ch == '%') escaped += "%%";
        else escaped.push_back(ch);
    }
    bool needs_quotes = escaped.empty();
    for (unsigned char ch : escaped) {
        if (std::isspace(ch) || ch == '"' || ch == '#' || ch == '\'') {
            needs_quotes = true;
            break;
        }
    }
    if (!needs_quotes) return escaped;
    std::string out = "\"";
    for (char ch : escaped) {
        if (ch == '"' || ch == '\\') out.push_back('\\');
        out.push_back(ch);
    }
    out.push_back('"');
    return out;
}

std::string normalize_identity_value(const std::string& raw, const std::string& hostname, const std::string& user, int port,
                                     const std::string& local_user, const std::string& home_dir) {
    std::string expanded = trim(expand_tokens(raw, hostname, user, std::to_string(port), local_user, home_dir));
    if (expanded.empty()) return std::string();
    expanded = expand_tilde(expanded, home_dir);
    fs::path p(expanded);
    if (!p.is_absolute()) p = fs::path(home_dir) / p;
    return p.lexically_normal().string();
}

bool same_fs_path(const std::string& a, const std::string& b) {
    if (a == b) return true;
    std::error_code ec1, ec2;
    auto ca = fs::weakly_canonical(a, ec1);
    auto cb = fs::weakly_canonical(b, ec2);
    return !ec1 && !ec2 && ca == cb;
}

struct EditedBlock {
    size_t header = 0;
    size_t body_begin = 0;
    size_t body_end = 0;
    std::vector<std::string> patterns;
    bool concrete = false;
    std::string hostname;
    std::string user;
    int port = 22;
    std::vector<std::string> identities; // normalized paths
};

std::vector<EditedBlock> scan_edit_blocks(const std::vector<std::string>& lines, const std::string& home_dir,
                                          const std::string& local_user) {
    std::vector<EditedBlock> blocks;
    bool active = false;
    EditedBlock cur;
    auto flush = [&](size_t end) {
        if (active) {
            cur.body_end = end;
            blocks.push_back(std::move(cur));
        }
        active = false;
    };
    for (size_t i = 0; i < lines.size(); ++i) {
        ConfigDirective d = parse_config_directive(lines[i]);
        if (!d.present) continue;
        if (d.keyword == "host") {
            flush(i);
            active = true;
            cur = EditedBlock{};
            cur.header = i;
            cur.body_begin = i + 1;
            cur.patterns = d.args;
            for (const auto& p : d.args) {
                if (concrete_alias(p)) {
                    cur.concrete = true;
                    break;
                }
            }
        } else if (d.keyword == "match") {
            flush(i);
        }
    }
    flush(lines.size());

    for (auto& b : blocks) {
        std::string alias;
        for (const auto& p : b.patterns) {
            if (concrete_alias(p)) {
                alias = p;
                break;
            }
        }
        bool has_hostname = false;
        bool has_user = false;
        bool has_port = false;
        std::string raw_hostname;
        std::string raw_user;
        int raw_port = 22;
        for (size_t i = b.body_begin; i < b.body_end; ++i) {
            ConfigDirective d = parse_config_directive(lines[i]);
            if (!d.present || d.args.empty()) continue;
            std::string value = d.args.size() == 1 ? d.args[0] : join_args(d.args);
            if (d.keyword == "hostname") {
                if (!has_hostname) {
                    has_hostname = true;
                    raw_hostname = value;
                }
            } else if (d.keyword == "user") {
                if (!has_user) {
                    has_user = true;
                    raw_user = value;
                }
            } else if (d.keyword == "port") {
                if (!has_port) {
                    int p = parse_port(value);
                    if (p >= 0) {
                        has_port = true;
                        raw_port = p;
                    }
                }
            }
        }
        std::string user = trim(raw_user.empty() ? local_user : raw_user);
        if (!valid_username(user)) user = local_user;
        int port = has_port ? raw_port : 22;
        std::string raw_host = has_hostname ? raw_hostname : alias;
        std::string hostname = trim(expand_tokens(raw_host, alias, user, std::to_string(port), local_user, home_dir));
        if (hostname.empty()) hostname = alias;
        b.hostname = hostname;
        b.user = user;
        b.port = port;
        for (size_t i = b.body_begin; i < b.body_end; ++i) {
            ConfigDirective d = parse_config_directive(lines[i]);
            if (!d.present || d.keyword != "identityfile" || d.args.empty()) continue;
            std::string raw = d.args.size() == 1 ? d.args[0] : join_args(d.args);
            std::string norm = normalize_identity_value(raw, b.hostname, b.user, b.port, local_user, home_dir);
            if (!norm.empty()) b.identities.push_back(norm);
        }
    }
    return blocks;
}

std::string block_indent(const std::vector<std::string>& lines, const EditedBlock& b) {
    for (size_t i = b.body_begin; i < b.body_end; ++i) {
        if (trim(lines[i]).empty()) continue;
        size_t pos = 0;
        while (pos < lines[i].size() && std::isspace(static_cast<unsigned char>(lines[i][pos]))) ++pos;
        if (pos < lines[i].size() && lines[i][pos] == '#') continue;
        return lines[i].substr(0, pos);
    }
    return "    ";
}

std::string choose_new_alias(const BindHostIdentity& h, const std::set<std::string>& used) {
    std::vector<std::string> candidates;
    if (concrete_alias(h.name) && h.name.find(':') == std::string::npos && !h.name.empty() && h.name.front() != '-') {
        candidates.push_back(h.name);
    }
    std::string sane_name = sanitize_alias(h.name);
    if (!sane_name.empty()) candidates.push_back(sane_name);
    if (concrete_alias(h.hostname) && h.hostname.find(':') == std::string::npos && !h.hostname.empty() &&
        h.hostname.front() != '-') {
        candidates.push_back(h.hostname);
    }
    std::string sane_host = sanitize_alias(h.hostname);
    if (!sane_host.empty()) candidates.push_back(sane_host);
    for (const auto& c : candidates) {
        if (!used.count(lower(c))) return c;
    }
    std::string base = !sane_name.empty() ? sane_name : (!sane_host.empty() ? sane_host : std::string("keybox-host"));
    if (base.size() > 70) base.resize(70);
    for (int i = 2; i < 10000; ++i) {
        std::string cand = base + "-" + std::to_string(i);
        if (!used.count(lower(cand))) return cand;
    }
    return base + "-keybox";
}

} // namespace

std::string current_username() {
    const char* user = std::getenv("USER");
#ifdef _WIN32
    if (!user || !*user) user = std::getenv("USERNAME");
#endif
    return user && *user ? std::string(user) : std::string("user");
}

ConfigParseResult parse_config(const std::string& config_path, const std::string& ssh_dir,
                               const std::string& home_dir, const std::string& local_user) {
    ConfigParseResult result;
    ParseState st;
    st.ssh_dir = ssh_dir;
    st.home_dir = home_dir;
    st.local_user = local_user.empty() ? current_username() : local_user;

    std::error_code ec;
    result.exists = fs::is_regular_file(config_path, ec);
    if (!result.exists) return result;

    process_file(config_path, 0, st);
    flush_block(st);

    std::set<std::string> seen;
    for (const Block& block : st.blocks) {
        for (const std::string& alias : block.patterns) {
            if (!concrete_alias(alias)) continue;
            if (!seen.insert(alias).second) continue;

            const std::string raw_user = block.user ? *block.user
                                                    : (st.global_user ? *st.global_user : st.local_user);
            const std::string raw_host = block.hostname ? *block.hostname
                                                        : (st.global_hostname ? *st.global_hostname : alias);
            const int port = block.port ? *block.port : (st.global_port ? *st.global_port : 22);

            std::string user = trim(raw_user);
            if (!valid_username(user)) user = st.local_user;
            std::string hostname = trim(expand_tokens(raw_host, alias, user, std::to_string(port), st.local_user, st.home_dir));
            if (hostname.empty()) hostname = alias;
            if (!valid_hostname(hostname)) continue;

            ConfigHost host;
            host.alias = alias;
            host.hostname = hostname;
            host.port = port;
            host.username = user;

            const std::vector<std::string>& raw_idents =
                block.identities.empty() ? st.global_identities : block.identities;
            std::set<std::string> seen_idents;
            for (const std::string& raw_ident : raw_idents) {
                std::string expanded = trim(expand_tokens(raw_ident, hostname, user, std::to_string(port), st.local_user, st.home_dir));
                if (expanded.empty()) continue;
                expanded = expand_tilde(expanded, st.home_dir);
                fs::path p(expanded);
                if (!p.is_absolute()) p = fs::path(st.home_dir) / p;
                std::string normalized = p.lexically_normal().string();
                if (seen_idents.insert(normalized).second) host.identity_files.push_back(normalized);
            }
            result.hosts.push_back(std::move(host));
        }
    }
    return result;
}

ConfigBindResult bind_identity_in_config(const std::string& config_path, const std::string& ssh_dir,
                                         const std::vector<BindHostIdentity>& hosts, const std::string& identity_path,
                                         const std::string& home_dir, const std::string& local_user_in) {
    ConfigBindResult result;
    result.path = config_path;
    if (hosts.empty()) return result;

    const std::string home = home_dir.empty() ? fsutil::home_dir() : home_dir;
    const std::string local_user = local_user_in.empty() ? current_username() : local_user_in;
    const std::string ident = fs::path(identity_path).lexically_normal().string();
    if (ident.empty()) return result;

    std::error_code ec;
    auto st = fs::symlink_status(config_path, ec);
    const bool exists = !ec && st.type() != fs::file_type::not_found;
    if (exists) {
        if (st.type() == fs::file_type::symlink) {
            result.warnings.push_back("SSH 配置文件是符号链接，已跳过修改: " + config_path);
            return result;
        }
        if (st.type() != fs::file_type::regular) {
            result.warnings.push_back("SSH 配置路径不是普通文件，已跳过修改: " + config_path);
            return result;
        }
    }

    std::string original;
    unsigned mode = 0600;
    if (exists) {
        auto content = fsutil::read_text_file(config_path, kMaxConfigBytes);
        if (!content) {
            result.warnings.push_back("无法读取 SSH 配置文件（可能过大），已跳过修改: " + config_path);
            return result;
        }
        original = *content;
#ifndef _WIN32
        struct stat sttb {};
        if (::stat(config_path.c_str(), &sttb) == 0) {
            mode = static_cast<unsigned>(sttb.st_mode & 0777);
        }
#endif
        if (mode == 0) mode = 0600;
    }

    const std::string eol = original.find("\r\n") != std::string::npos ? "\r\n" : "\n";
    std::vector<std::string> lines;
    {
        std::istringstream in(original);
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            lines.push_back(line);
        }
    }

    std::set<std::string> used_aliases;
    auto refresh_used = [&]() {
        used_aliases.clear();
        for (const auto& b : scan_edit_blocks(lines, home, local_user)) {
            if (!b.concrete) continue;
            for (const auto& p : b.patterns) {
                if (concrete_alias(p)) used_aliases.insert(lower(p));
            }
        }
    };
    refresh_used();

    bool any_change = false;
    for (const auto& raw_host : hosts) {
        if (raw_host.hostname.empty() || raw_host.username.empty()) continue;
        std::vector<EditedBlock> blocks = scan_edit_blocks(lines, home, local_user);

        int match_idx = -1;
        std::string preferred;
        if (concrete_alias(raw_host.name) && raw_host.name.front() != '-') preferred = raw_host.name;
        else preferred = sanitize_alias(raw_host.name);

        if (!preferred.empty()) {
            for (size_t bi = 0; bi < blocks.size(); ++bi) {
                const auto& b = blocks[bi];
                if (!b.concrete) continue;
                bool alias_match = false;
                for (const auto& p : b.patterns) {
                    if (concrete_alias(p) && iequals_ascii(p, preferred)) {
                        alias_match = true;
                        break;
                    }
                }
                if (!alias_match) continue;
                if (iequals_ascii(b.hostname, raw_host.hostname) && b.port == raw_host.port && b.user == raw_host.username) {
                    match_idx = static_cast<int>(bi);
                    break;
                }
            }
        }
        if (match_idx < 0) {
            for (size_t bi = 0; bi < blocks.size(); ++bi) {
                const auto& b = blocks[bi];
                if (!b.concrete) continue;
                if (iequals_ascii(b.hostname, raw_host.hostname) && b.port == raw_host.port && b.user == raw_host.username) {
                    match_idx = static_cast<int>(bi);
                    break;
                }
            }
        }

        if (match_idx >= 0) {
            const EditedBlock& b = blocks[static_cast<size_t>(match_idx)];
            std::string alias;
            for (const auto& p : b.patterns) {
                if (concrete_alias(p)) {
                    alias = p;
                    break;
                }
            }
            bool present = false;
            for (const auto& existing : b.identities) {
                if (same_fs_path(existing, ident)) {
                    present = true;
                    break;
                }
            }
            if (present) {
                result.entries.push_back({raw_host.name, alias, "unchanged"});
                continue;
            }
            std::string indent = block_indent(lines, b);
            lines.insert(lines.begin() + static_cast<long>(b.header + 1), indent + "IdentityFile " + config_quote(ident));
            any_change = true;
            result.entries.push_back({raw_host.name, alias, "updated"});
            continue;
        }

        std::string alias = choose_new_alias(raw_host, used_aliases);
        if (!lines.empty() && !trim(lines.back()).empty()) lines.push_back("");
        lines.push_back("Host " + alias);
        lines.push_back("    HostName " + config_quote(raw_host.hostname));
        lines.push_back("    User " + raw_host.username);
        if (raw_host.port != 22) lines.push_back("    Port " + std::to_string(raw_host.port));
        lines.push_back("    IdentityFile " + config_quote(ident));
        used_aliases.insert(lower(alias));
        any_change = true;
        result.entries.push_back({raw_host.name, alias, "added"});
    }

    if (!any_change) return result;

    std::string dir = fs::path(config_path).parent_path().string();
    if (!dir.empty()) {
        std::string err;
        if (!fsutil::ensure_private_dir(dir, err)) {
            result.warnings.push_back("无法准备 SSH 配置目录: " + err);
            result.entries.clear();
            return result;
        }
    }
    std::string text;
    text.reserve(original.size() + 512);
    for (const auto& line : lines) {
        text += line;
        text += eol;
    }
    auto ws = fsutil::write_secure_file(config_path, text, mode, true);
    if (ws != fsutil::WriteStatus::Ok) {
        result.warnings.push_back("无法写入 SSH 配置文件: " + config_path);
        result.entries.clear();
        return result;
    }
    result.updated = true;
    return result;
}

ConfigTakeoverResult apply_takeover_config(const std::string& config_path, const std::string& ssh_dir,
                                           const std::vector<TakeoverHostIdentity>& hosts,
                                           const std::vector<std::string>& removed_identity_paths, bool enabled,
                                           const std::string& home_dir, const std::string& local_user_in) {
    ConfigTakeoverResult result;
    result.path = config_path;
    const std::string home = home_dir.empty() ? fsutil::home_dir() : home_dir;
    const std::string local_user = local_user_in.empty() ? current_username() : local_user_in;
    const std::string marker = "# keybox-managed";

    std::error_code ec;
    auto st = fs::symlink_status(config_path, ec);
    const bool exists = !ec && st.type() != fs::file_type::not_found;
    if (exists) {
        if (st.type() == fs::file_type::symlink) {
            result.warnings.push_back("SSH 配置文件是符号链接，已跳过修改: " + config_path);
            return result;
        }
        if (st.type() != fs::file_type::regular) {
            result.warnings.push_back("SSH 配置路径不是普通文件，已跳过修改: " + config_path);
            return result;
        }
    }
    std::string original;
    unsigned mode = 0600;
    if (exists) {
        auto content = fsutil::read_text_file(config_path, kMaxConfigBytes);
        if (!content) {
            result.warnings.push_back("无法读取 SSH 配置文件（可能过大），已跳过修改: " + config_path);
            return result;
        }
        original = *content;
#ifndef _WIN32
        struct stat sttb {};
        if (::stat(config_path.c_str(), &sttb) == 0) mode = static_cast<unsigned>(sttb.st_mode & 0777);
#endif
        if (mode == 0) mode = 0600;
    }
    const std::string eol = original.find("\r\n") != std::string::npos ? "\r\n" : "\n";
    std::vector<std::string> lines;
    {
        std::istringstream in(original);
        std::string line;
        while (std::getline(in, line)) {
            if (!line.empty() && line.back() == '\r') line.pop_back();
            lines.push_back(line);
        }
    }
    const std::vector<std::string> initial_lines = lines;

    auto has_identity = [&](const std::string& raw, const std::string& hostname, const std::string& user, int port) {
        std::string norm = normalize_identity_value(raw, hostname, user, port, local_user, home);
        if (norm.empty()) return false;
        for (const auto& removed : removed_identity_paths) {
            if (removed.empty()) continue;
            if (same_fs_path(norm, fs::path(removed).lexically_normal().string())) return true;
        }
        return false;
    };

    auto remove_lines = [&](std::set<size_t> to_remove) {
        if (to_remove.empty()) return false;
        for (auto it = to_remove.rbegin(); it != to_remove.rend(); ++it) {
            if (*it < lines.size()) lines.erase(lines.begin() + static_cast<long>(*it));
        }
        return true;
    };

    // 1) Purge IdentityFile lines that point to Keybox-exported key files.
    if (!removed_identity_paths.empty()) {
        std::vector<EditedBlock> blocks = scan_edit_blocks(lines, home, local_user);
        std::set<size_t> in_block;
        std::set<size_t> to_remove;
        for (const auto& b : blocks) {
            for (size_t i = b.body_begin; i < b.body_end && i < lines.size(); ++i) {
                in_block.insert(i);
                ConfigDirective d = parse_config_directive(lines[i]);
                if (!d.present || d.keyword != "identityfile" || d.args.empty()) continue;
                std::string raw = d.args.size() == 1 ? d.args[0] : join_args(d.args);
                if (has_identity(raw, b.hostname, b.user, b.port)) to_remove.insert(i);
            }
        }
        for (size_t i = 0; i < lines.size(); ++i) {
            if (in_block.count(i)) continue;
            ConfigDirective d = parse_config_directive(lines[i]);
            if (!d.present || d.keyword != "identityfile" || d.args.empty()) continue;
            std::string raw = d.args.size() == 1 ? d.args[0] : join_args(d.args);
            if (has_identity(raw, "", local_user, 22)) to_remove.insert(i);
        }
        remove_lines(to_remove);
    }

    std::set<std::string> matched_aliases;
    if (enabled) {
        for (const auto& raw_host : hosts) {
            if (raw_host.hostname.empty() || raw_host.username.empty()) continue;
            std::vector<std::string> desired;
            if (raw_host.auth_type == "password") {
                desired.push_back("IdentityAgent none " + marker);
                desired.push_back("PubkeyAuthentication no " + marker);
                desired.push_back("PreferredAuthentications password,keyboard-interactive " + marker);
            } else {
                if (raw_host.agent_socket.empty()) continue;
                desired.push_back("IdentityAgent " + config_quote(raw_host.agent_socket) + " " + marker);
                desired.push_back("IdentityFile none " + marker);
                desired.push_back("PubkeyAuthentication yes " + marker);
                desired.push_back("PreferredAuthentications publickey " + marker);
            }
            if (raw_host.ignore_known_hosts) {
                desired.push_back("StrictHostKeyChecking no " + marker);
                desired.push_back("UserKnownHostsFile /dev/null " + marker);
            }

            std::vector<EditedBlock> blocks = scan_edit_blocks(lines, home, local_user);
            int match_idx = -1;
            std::string preferred;
            if (concrete_alias(raw_host.name) && raw_host.name.front() != '-') preferred = raw_host.name;
            else preferred = sanitize_alias(raw_host.name);
            if (!preferred.empty()) {
                for (size_t bi = 0; bi < blocks.size(); ++bi) {
                    const auto& b = blocks[bi];
                    if (!b.concrete) continue;
                    bool alias_match = false;
                    for (const auto& p : b.patterns) {
                        if (concrete_alias(p) && iequals_ascii(p, preferred)) {
                            alias_match = true;
                            break;
                        }
                    }
                    if (!alias_match) continue;
                    if (iequals_ascii(b.hostname, raw_host.hostname) && b.port == raw_host.port &&
                        b.user == raw_host.username) {
                        match_idx = static_cast<int>(bi);
                        break;
                    }
                }
            }
            if (match_idx < 0) {
                for (size_t bi = 0; bi < blocks.size(); ++bi) {
                    const auto& b = blocks[bi];
                    if (!b.concrete) continue;
                    if (iequals_ascii(b.hostname, raw_host.hostname) && b.port == raw_host.port &&
                        b.user == raw_host.username) {
                        match_idx = static_cast<int>(bi);
                        break;
                    }
                }
            }

            if (match_idx >= 0) {
                const EditedBlock b = blocks[static_cast<size_t>(match_idx)];
                std::string alias;
                for (const auto& p : b.patterns) {
                    if (concrete_alias(p)) {
                        alias = p;
                        break;
                    }
                }
                matched_aliases.insert(lower(alias));

                bool clean_block = true;
                bool desired_present = true;
                std::set<std::string> desired_set(desired.begin(), desired.end());
                for (size_t i = b.body_begin; i < b.body_end && i < lines.size(); ++i) {
                    ConfigDirective d = parse_config_directive(lines[i]);
                    const std::string trimmed = trim(lines[i]);
                    if (d.present && d.keyword == "identityfile" && !desired_set.count(trimmed)) clean_block = false;
                    if (lines[i].find(marker) != std::string::npos && !desired_set.count(trimmed)) clean_block = false;
                }
                if (!clean_block) {
                    desired_present = false;
                } else {
                    for (const auto& want : desired) {
                        bool found = false;
                        for (size_t i = b.body_begin; i < b.body_end && i < lines.size(); ++i) {
                            if (trim(lines[i]) == want) {
                                found = true;
                                break;
                            }
                        }
                        if (!found) {
                            desired_present = false;
                            break;
                        }
                    }
                }
                if (clean_block && desired_present) {
                    result.entries.push_back({raw_host.name, alias, "unchanged", raw_host.host_id});
                    continue;
                }

                std::string indent = block_indent(lines, b);
                if (indent.empty() || trim(indent).size() != 0) indent = "    ";
                std::set<size_t> to_remove;
                for (size_t i = b.body_begin; i < b.body_end && i < lines.size(); ++i) {
                    ConfigDirective d = parse_config_directive(lines[i]);
                    if (lines[i].find(marker) != std::string::npos || (d.present && d.keyword == "identityfile")) {
                        to_remove.insert(i);
                    }
                }
                remove_lines(to_remove);
                std::vector<EditedBlock> refreshed = scan_edit_blocks(lines, home, local_user);
                size_t header = b.header;
                for (const auto& rb : refreshed) {
                    if (rb.header == b.header) {
                        header = rb.header;
                        break;
                    }
                }
                size_t insert_at = header + 1;
                for (const auto& dline : desired) {
                    lines.insert(lines.begin() + static_cast<long>(insert_at), indent + dline);
                    ++insert_at;
                }
                result.entries.push_back({raw_host.name, alias, "updated", raw_host.host_id});
                continue;
            }

            std::set<std::string> used;
            for (const auto& b : blocks) {
                if (!b.concrete) continue;
                for (const auto& p : b.patterns) {
                    if (concrete_alias(p)) used.insert(lower(p));
                }
            }
            BindHostIdentity bind_host;
            bind_host.name = raw_host.name;
            bind_host.hostname = raw_host.hostname;
            bind_host.port = raw_host.port;
            bind_host.username = raw_host.username;
            std::string alias = choose_new_alias(bind_host, used);
            if (!lines.empty() && !trim(lines.back()).empty()) lines.push_back("");
            lines.push_back("Host " + alias);
            lines.push_back("    HostName " + config_quote(raw_host.hostname));
            lines.push_back("    User " + raw_host.username);
            if (raw_host.port != 22) lines.push_back("    Port " + std::to_string(raw_host.port));
            for (const auto& dline : desired) lines.push_back("    " + dline);
            matched_aliases.insert(lower(alias));
            result.entries.push_back({raw_host.name, alias, "added", raw_host.host_id});
        }
    }

    // 2) Remove stale Keybox-managed lines (disabled mode removes all; enabled mode keeps only
    // blocks belonging to currently managed hosts).
    {
        std::vector<EditedBlock> blocks = scan_edit_blocks(lines, home, local_user);
        std::vector<bool> in_kept_block(lines.size(), false);
        for (const auto& b : blocks) {
            if (!enabled) break;
            bool keep = false;
            for (const auto& p : b.patterns) {
                if (concrete_alias(p) && matched_aliases.count(lower(p))) {
                    keep = true;
                    break;
                }
            }
            if (!keep) continue;
            for (size_t i = b.header; i < b.body_end && i < lines.size(); ++i) in_kept_block[i] = true;
        }
        std::set<size_t> to_remove;
        for (size_t i = 0; i < lines.size(); ++i) {
            if (in_kept_block[i]) continue;
            if (lines[i].find(marker) != std::string::npos) to_remove.insert(i);
        }
        remove_lines(to_remove);
    }

    if (lines == initial_lines) return result;

    std::string dir = fs::path(config_path).parent_path().string();
    if (!dir.empty()) {
        std::string err;
        if (!fsutil::ensure_private_dir(dir, err)) {
            result.warnings.push_back("无法准备 SSH 配置目录: " + err);
            result.entries.clear();
            return result;
        }
    }
    std::string text;
    text.reserve(original.size() + 1024);
    for (const auto& line : lines) {
        text += line;
        text += eol;
    }
    auto ws = fsutil::write_secure_file(config_path, text, mode, true);
    if (ws != fsutil::WriteStatus::Ok) {
        result.warnings.push_back("无法写入 SSH 配置文件: " + config_path);
        result.entries.clear();
        return result;
    }
    result.updated = true;
    return result;
}

std::vector<KnownHost> parse_known_hosts(const std::string& known_hosts_path) {
    std::vector<KnownHost> out;
    auto content = read_text(known_hosts_path, kMaxKnownHostsBytes);
    if (!content) return out;

    std::set<std::string> seen;
    std::istringstream in(*content);
    std::string raw_line;
    while (std::getline(in, raw_line)) {
        if (!raw_line.empty() && raw_line.back() == '\r') raw_line.pop_back();
        std::string line = trim(raw_line);
        if (line.empty() || line[0] == '#' || line[0] == '@') continue; // skip markers like @cert-authority
        std::istringstream fields(line);
        std::string field;
        std::string key_type;
        std::string key_data;
        if (!(fields >> field >> key_type >> key_data)) continue; // need: hostnames keytype base64

        size_t start = 0;
        while (start <= field.size()) {
            size_t comma = field.find(',', start);
            std::string token = field.substr(start, comma == std::string::npos ? std::string::npos : comma - start);
            start = comma == std::string::npos ? field.size() + 1 : comma + 1;
            if (token.empty() || token[0] == '|') continue; // hashed hostnames cannot be reversed
            if (token.find('*') != std::string::npos || token.find('?') != std::string::npos ||
                token.find('!') != std::string::npos) {
                continue;
            }
            std::string host;
            int port = 22;
            if (token.front() == '[') {
                size_t close = token.find(']');
                if (close == std::string::npos) continue;
                host = token.substr(1, close - 1);
                std::string rest = token.substr(close + 1);
                if (!rest.empty()) {
                    if (rest[0] != ':') continue;
                    int p = parse_port(rest.substr(1));
                    if (p < 0) continue;
                    port = p;
                }
            } else {
                host = token;
            }
            if (!valid_hostname(host)) continue;
            std::string alias = port == 22 ? host
                                           : (host.find(':') != std::string::npos
                                                  ? "[" + host + "]:" + std::to_string(port)
                                                  : host + ":" + std::to_string(port));
            if (alias.size() > 80) continue;
            std::string dedupe_key = host + "\x1f" + std::to_string(port);
            if (!seen.insert(dedupe_key).second) continue;
            out.push_back(KnownHost{alias, host, port});
        }
    }
    return out;
}

} // namespace keybox::sshconfig
