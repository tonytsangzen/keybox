#include "kubeconfig.h"

#include <nlohmann/json.hpp>

#include <algorithm>
#include <cctype>
#include <map>
#include <sstream>
#include <utility>

namespace keybox::kubeconfig {
namespace {

std::string trim(const std::string& s) {
    size_t a = 0;
    while (a < s.size() && std::isspace(static_cast<unsigned char>(s[a]))) ++a;
    size_t b = s.size();
    while (b > a && std::isspace(static_cast<unsigned char>(s[b - 1]))) --b;
    return s.substr(a, b - a);
}

std::string strip_quotes(std::string s) {
    s = trim(s);
    if (s.size() >= 2 && ((s.front() == '"' && s.back() == '"') || (s.front() == '\'' && s.back() == '\''))) {
        return s.substr(1, s.size() - 2);
    }
    return s;
}

int indent_of(const std::string& line) {
    int n = 0;
    for (char ch : line) {
        if (ch == ' ') n += 1;
        else if (ch == '\t') n += 2;
        else break;
    }
    return n;
}

Summary summarize_json(const std::string& content, bool& parsed) {
    Summary out;
    parsed = false;
    try {
        auto j = nlohmann::json::parse(content);
        if (!j.is_object()) return out;
        parsed = true;
        if (j.contains("current-context") && j["current-context"].is_string()) out.current_context = j["current-context"].get<std::string>();
        auto count_array = [&](const char* key) {
            if (j.contains(key) && j[key].is_array()) return static_cast<int>(j[key].size());
            return 0;
        };
        out.clusters = count_array("clusters");
        out.contexts = count_array("contexts");
        out.users = count_array("users");
        std::map<std::string, std::string> cluster_servers;
        std::map<std::string, std::string> context_clusters;
        if (j.contains("clusters") && j["clusters"].is_array()) {
            for (const auto& c : j["clusters"]) {
                if (!c.is_object()) continue;
                std::string name = c.value("name", "");
                std::string server;
                if (c.contains("cluster") && c["cluster"].is_object() && c["cluster"].contains("server") &&
                    c["cluster"]["server"].is_string()) {
                    server = c["cluster"]["server"].get<std::string>();
                }
                if (!server.empty()) out.servers.push_back(server);
                if (!name.empty()) cluster_servers[name] = server;
            }
        }
        if (j.contains("contexts") && j["contexts"].is_array()) {
            for (const auto& ctx : j["contexts"]) {
                if (!ctx.is_object()) continue;
                std::string name = ctx.value("name", "");
                std::string cluster;
                if (ctx.contains("context") && ctx["context"].is_object() && ctx["context"].contains("cluster") &&
                    ctx["context"]["cluster"].is_string()) {
                    cluster = ctx["context"]["cluster"].get<std::string>();
                }
                if (!name.empty()) context_clusters[name] = cluster;
            }
        }
        if (j.contains("contexts") && j["contexts"].is_array()) {
            for (const auto& ctx : j["contexts"]) {
                if (!ctx.is_object()) continue;
                ContextSummary detail;
                detail.name = ctx.value("name", "");
                if (ctx.contains("context") && ctx["context"].is_object() && ctx["context"].contains("cluster") &&
                    ctx["context"]["cluster"].is_string()) {
                    detail.cluster = ctx["context"]["cluster"].get<std::string>();
                }
                auto sit = cluster_servers.find(detail.cluster);
                if (sit != cluster_servers.end()) detail.server = sit->second;
                detail.current = !detail.name.empty() && detail.name == out.current_context;
                if (!detail.name.empty()) out.context_details.push_back(detail);
            }
        }
        if (!out.current_context.empty()) {
            auto cit = context_clusters.find(out.current_context);
            if (cit != context_clusters.end()) {
                out.current_cluster = cit->second;
                auto sit = cluster_servers.find(out.current_cluster);
                if (sit != cluster_servers.end()) out.current_server = sit->second;
            }
        }
        if (out.current_server.empty() && !out.servers.empty()) out.current_server = out.servers.front();
        out.valid = (j.contains("apiVersion") && j["apiVersion"].is_string()) ||
                    (j.contains("kind") && j["kind"] == "Config") ||
                    (j.contains("clusters") && j["clusters"].is_array());
        return out;
    } catch (...) {
        parsed = false;
        return out;
    }
}

} // namespace

Summary summarize(const std::string& content) {
    Summary out;
    std::string text = content;
    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF && static_cast<unsigned char>(text[1]) == 0xBB &&
        static_cast<unsigned char>(text[2]) == 0xBF) {
        text.erase(0, 3);
    }
    const std::string leading = trim(text);
    if (leading.empty()) return out;

    if (leading.front() == '{') {
        bool parsed = false;
        Summary json_summary = summarize_json(leading, parsed);
        if (parsed) return json_summary;
    }

    bool saw_api = false;
    bool saw_config_kind = false;
    bool saw_clusters = false;
    bool saw_contexts = false;
    std::string section;
    int list_indent = -1;

    struct RawCluster {
        std::string name;
        std::string server;
    };
    struct RawContext {
        std::string name;
        std::string cluster;
    };
    std::vector<RawCluster> cluster_items;
    std::vector<RawContext> context_items;
    RawCluster cur_cluster;
    RawContext cur_context;
    bool cluster_active = false;
    bool context_active = false;

    auto flush_item = [&]() {
        if (cluster_active) {
            cluster_items.push_back(cur_cluster);
            cur_cluster = RawCluster{};
            cluster_active = false;
        }
        if (context_active) {
            context_items.push_back(cur_context);
            cur_context = RawContext{};
            context_active = false;
        }
    };

    auto consume_kv = [&](const std::string& fragment) {
        const size_t colon = fragment.find(':');
        if (colon == std::string::npos) return;
        const std::string key = trim(fragment.substr(0, colon));
        const std::string raw_value = trim(fragment.substr(colon + 1));
        if (key.empty() || raw_value.empty()) return;
        if (section == "clusters" && cluster_active) {
            const std::string value = strip_quotes(raw_value);
            if (key == "name") {
                cur_cluster.name = value;
            } else if (key == "server") {
                if (!value.empty()) {
                    out.servers.push_back(value);
                    cur_cluster.server = value;
                }
            }
        } else if (section == "contexts" && context_active) {
            const std::string value = strip_quotes(raw_value);
            if (key == "name") {
                cur_context.name = value;
            } else if (key == "cluster") {
                cur_context.cluster = value;
            }
        }
    };

    std::istringstream in(text);
    std::string raw;
    while (std::getline(in, raw)) {
        if (!raw.empty() && raw.back() == '\r') raw.pop_back();
        if (trim(raw).empty()) continue;
        const std::string trimmed = trim(raw);
        if (trimmed[0] == '#') continue;
        const int indent = indent_of(raw);
        const bool list_item = trimmed.rfind("- ", 0) == 0 || trimmed == "-";

        if (indent == 0 && !list_item) {
            const size_t colon = trimmed.find(':');
            if (colon == std::string::npos) continue;
            const std::string key = trim(trimmed.substr(0, colon));
            const std::string value = trim(trimmed.substr(colon + 1));
            flush_item();
            section.clear();
            list_indent = -1;
            if (key == "apiVersion" && !value.empty()) saw_api = true;
            else if (key == "kind" && strip_quotes(value) == "Config") saw_config_kind = true;
            else if (key == "current-context") out.current_context = strip_quotes(value);
            else if (key == "clusters" || key == "contexts" || key == "users") {
                section = key;
                if (key == "clusters") saw_clusters = true;
                if (key == "contexts") saw_contexts = true;
            }
            continue;
        }

        if (section.empty()) continue;
        if (list_item) {
            if (list_indent < 0) list_indent = indent;
            if (indent == list_indent) {
                flush_item();
                if (section == "clusters") {
                    out.clusters += 1;
                    cluster_active = true;
                } else if (section == "contexts") {
                    out.contexts += 1;
                    context_active = true;
                } else if (section == "users") {
                    out.users += 1;
                }
                if (trimmed.size() > 2) consume_kv(trim(trimmed.substr(2)));
                continue;
            }
        }
        if (section == "clusters" || section == "contexts") {
            consume_kv(trimmed);
        }
    }
    flush_item();

    for (const auto& ctx : context_items) {
        if (ctx.name.empty()) continue;
        ContextSummary detail;
        detail.name = ctx.name;
        detail.cluster = ctx.cluster;
        for (const auto& cl : cluster_items) {
            if (cl.name == ctx.cluster) {
                detail.server = cl.server;
                break;
            }
        }
        detail.current = !out.current_context.empty() && ctx.name == out.current_context;
        out.context_details.push_back(detail);
    }
    if (!out.current_context.empty()) {
        for (const auto& ctx : context_items) {
            if (ctx.name != out.current_context) continue;
            out.current_cluster = ctx.cluster;
            for (const auto& cl : cluster_items) {
                if (cl.name == out.current_cluster) {
                    out.current_server = cl.server;
                    break;
                }
            }
            break;
        }
    }
    if (out.current_server.empty() && !out.servers.empty()) out.current_server = out.servers.front();

    out.valid = saw_api || saw_config_kind || (saw_clusters && saw_contexts);
    return out;
}

namespace {

struct YLine {
    int indent = 0;
    std::string text;
};

int yaml_line_indent(const std::string& line) {
    int n = 0;
    for (char ch : line) {
        if (ch == ' ') n += 1;
        else if (ch == '\t') n += 2;
        else break;
    }
    return n;
}

std::string yaml_line_body(const std::string& line) {
    size_t i = 0;
    while (i < line.size() && (line[i] == ' ' || line[i] == '\t')) ++i;
    return line.substr(i);
}

std::string strip_yaml_comment(const std::string& s) {
    bool sq = false, dq = false;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (sq) {
            if (c == '\'') {
                if (i + 1 < s.size() && s[i + 1] == '\'') {
                    ++i;
                } else {
                    sq = false;
                }
            }
            continue;
        }
        if (dq) {
            if (c == '\\') {
                ++i;
            } else if (c == '"') {
                dq = false;
            }
            continue;
        }
        if (c == '\'') {
            sq = true;
        } else if (c == '"') {
            dq = true;
        } else if (c == '#' && (i == 0 || std::isspace(static_cast<unsigned char>(s[i - 1])))) {
            return s.substr(0, i);
        }
    }
    return s;
}

bool yaml_ends_with(const std::string& s, const std::string& suffix) {
    return s.size() >= suffix.size() && s.compare(s.size() - suffix.size(), suffix.size(), suffix) == 0;
}

// Detects block scalar markers such as "key: |", "key: >-" or "- |".
bool yaml_block_marker(const std::string& s, size_t& marker_pos, std::string& marker) {
    static const char* kMarkers[] = {"|-", "|+", ">-", ">+", "|", ">"};
    for (const char* m : kMarkers) {
        const std::string suffix(m);
        if (!yaml_ends_with(s, suffix)) continue;
        const size_t pos = s.size() - suffix.size();
        if (pos == 0 || std::isspace(static_cast<unsigned char>(s[pos - 1])) || s[pos - 1] == ':') {
            marker_pos = pos;
            marker = suffix;
            return true;
        }
    }
    return false;
}

void push_yaml_line(int indent, const std::string& text, std::vector<YLine>& out) {
    const std::string t = trim(text);
    if (t.empty()) return;
    if (t == "-" || (t.size() >= 2 && t[0] == '-' && std::isspace(static_cast<unsigned char>(t[1])))) {
        out.push_back({indent, "-"});
        if (t.size() > 2) {
            const std::string rest = trim(t.substr(2));
            if (!rest.empty()) push_yaml_line(indent + 2, rest, out);
        }
        return;
    }
    out.push_back({indent, t});
}

std::vector<YLine> preprocess_yaml_lines(const std::string& text) {
    std::vector<std::string> raw;
    std::string cur;
    for (char c : text) {
        if (c == '\n') {
            raw.push_back(cur);
            cur.clear();
        } else if (c != '\r') {
            cur.push_back(c);
        }
    }
    if (!cur.empty()) raw.push_back(cur);

    std::vector<YLine> out;
    for (size_t idx = 0; idx < raw.size(); ++idx) {
        std::string line = raw[idx];
        if (idx == 0 && line.size() >= 3 && static_cast<unsigned char>(line[0]) == 0xEF &&
            static_cast<unsigned char>(line[1]) == 0xBB && static_cast<unsigned char>(line[2]) == 0xBF) {
            line.erase(0, 3);
        }
        const int indent = yaml_line_indent(line);
        const std::string body = yaml_line_body(line);
        std::string stripped = trim(strip_yaml_comment(body));
        if (stripped.empty()) continue;

        size_t marker_pos = 0;
        std::string marker;
        if (yaml_block_marker(stripped, marker_pos, marker)) {
            std::vector<std::string> collected;
            int min_indent = -1;
            size_t j = idx + 1;
            for (; j < raw.size(); ++j) {
                const std::string& r = raw[j];
                const std::string bt = trim(r);
                if (bt.empty()) {
                    collected.push_back("");
                    continue;
                }
                const int li = yaml_line_indent(r);
                if (li <= indent) break;
                if (min_indent < 0 || li < min_indent) min_indent = li;
                collected.push_back(r);
            }
            std::string value;
            if (marker[0] == '|') {
                for (size_t k = 0; k < collected.size(); ++k) {
                    std::string content;
                    if (!collected[k].empty() && min_indent >= 0) {
                        size_t skip = 0;
                        int removed = 0;
                        while (skip < collected[k].size() && removed < min_indent &&
                               (collected[k][skip] == ' ' || collected[k][skip] == '\t')) {
                            removed += collected[k][skip] == '\t' ? 2 : 1;
                            ++skip;
                        }
                        content = collected[k].substr(skip);
                    }
                    if (k > 0) value.push_back('\n');
                    value += content;
                }
                if (!value.empty() && marker.find('-') == std::string::npos) value.push_back('\n');
            } else {
                bool first = true;
                for (const auto& c : collected) {
                    std::string content;
                    if (!c.empty() && min_indent >= 0) {
                        size_t skip = 0;
                        int removed = 0;
                        while (skip < c.size() && removed < min_indent && (c[skip] == ' ' || c[skip] == '\t')) {
                            removed += c[skip] == '\t' ? 2 : 1;
                            ++skip;
                        }
                        content = c.substr(skip);
                    }
                    if (content.empty()) {
                        value.push_back('\n');
                        first = true;
                    } else {
                        if (!first) value.push_back(' ');
                        value += content;
                        first = false;
                    }
                }
                if (!value.empty() && marker.find('-') == std::string::npos) value.push_back('\n');
            }
            stripped = trim(stripped.substr(0, marker_pos)) + " " + nlohmann::json(value).dump();
            idx = j - 1;
        }
        push_yaml_line(indent, stripped, out);
    }
    return out;
}

size_t yaml_mapping_colon(const std::string& s) {
    bool sq = false, dq = false;
    for (size_t i = 0; i < s.size(); ++i) {
        const char c = s[i];
        if (sq) {
            if (c == '\'') {
                if (i + 1 < s.size() && s[i + 1] == '\'') ++i;
                else sq = false;
            }
            continue;
        }
        if (dq) {
            if (c == '\\') ++i;
            else if (c == '"') dq = false;
            continue;
        }
        if (c == '\'') {
            sq = true;
        } else if (c == '"') {
            dq = true;
        } else if (c == ':' && (i + 1 == s.size() || std::isspace(static_cast<unsigned char>(s[i + 1])))) {
            return i;
        }
    }
    return std::string::npos;
}

nlohmann::json parse_yaml_scalar(const std::string& raw, bool* parse_ok = nullptr) {
    const std::string v = trim(raw);
    if (v.empty()) return "";
    if (v == "{}") return nlohmann::json::object();
    if (v == "[]") return nlohmann::json::array();
    if (v.front() == '{' || v.front() == '[') {
        try {
            auto parsed = nlohmann::json::parse(v);
            if (parsed.is_object() || parsed.is_array()) return parsed;
        } catch (...) {
        }
        if (parse_ok) *parse_ok = false;
    }
    if (v.size() >= 2 && v.front() == '"' && v.back() == '"') {
        try {
            auto parsed = nlohmann::json::parse(v);
            if (parsed.is_string()) return parsed;
        } catch (...) {
        }
        std::string out;
        for (size_t i = 1; i + 1 < v.size(); ++i) {
            if (v[i] == '\\' && i + 2 < v.size()) {
                const char e = v[++i];
                switch (e) {
                    case 'n': out.push_back('\n'); break;
                    case 'r': out.push_back('\r'); break;
                    case 't': out.push_back('\t'); break;
                    case '"': out.push_back('"'); break;
                    case '\\': out.push_back('\\'); break;
                    default: out.push_back(e); break;
                }
            } else {
                out.push_back(v[i]);
            }
        }
        return out;
    }
    if (v.size() >= 2 && v.front() == '\'' && v.back() == '\'') {
        std::string out;
        for (size_t i = 1; i + 1 < v.size(); ++i) {
            if (v[i] == '\'' && i + 2 < v.size() && v[i + 1] == '\'') {
                out.push_back('\'');
                ++i;
            } else {
                out.push_back(v[i]);
            }
        }
        return out;
    }
    std::string low = v;
    for (char& c : low) c = static_cast<char>(std::tolower(static_cast<unsigned char>(c)));
    if (low == "true") return true;
    if (low == "false") return false;
    if (low == "null" || low == "~") return nullptr;
    return v;
}

std::string parse_yaml_key(const std::string& raw) {
    nlohmann::json k = parse_yaml_scalar(raw);
    if (k.is_string()) return k.get<std::string>();
    return trim(raw);
}

class YamlParser {
public:
    explicit YamlParser(const std::vector<YLine>& lines) : lines_(lines) {}

    nlohmann::json parse() {
        if (lines_.empty()) return nlohmann::json::object();
        size_t i = 0;
        auto out = parse_node(i, lines_[0].indent);
        return out;
    }

    bool ok() const { return ok_; }

private:
    const std::vector<YLine>& lines_;
    bool ok_ = true;

    nlohmann::json parse_node(size_t& i, int indent) {
        if (i >= lines_.size()) return nullptr;
        if (lines_[i].indent != indent) {
            // Unexpected dedent/indent: keep parser resilient and stop this node.
            return nullptr;
        }
        if (lines_[i].text == "-") return parse_sequence(i, indent);
        if (yaml_mapping_colon(lines_[i].text) != std::string::npos) return parse_mapping(i, indent);
        const std::string scalar_text = lines_[i].text;
        ++i;
        return parse_yaml_scalar(scalar_text, &ok_);
    }

    nlohmann::json parse_mapping(size_t& i, int indent) {
        nlohmann::json obj = nlohmann::json::object();
        while (i < lines_.size() && lines_[i].indent == indent && lines_[i].text != "-") {
            const std::string line = lines_[i].text;
            const size_t colon = yaml_mapping_colon(line);
            if (colon == std::string::npos) {
                ok_ = false;
                break;
            }
            const std::string key = parse_yaml_key(line.substr(0, colon));
            const std::string rest = trim(line.substr(colon + 1));
            ++i;
            if (!rest.empty()) {
                obj[key] = parse_yaml_scalar(rest, &ok_);
            } else if (i < lines_.size() && lines_[i].indent > indent) {
                obj[key] = parse_node(i, lines_[i].indent);
            } else if (i < lines_.size() && lines_[i].indent == indent && lines_[i].text == "-") {
                obj[key] = parse_sequence(i, indent);
            } else {
                obj[key] = nullptr;
            }
        }
        return obj;
    }

    nlohmann::json parse_sequence(size_t& i, int indent) {
        nlohmann::json arr = nlohmann::json::array();
        while (i < lines_.size() && lines_[i].indent == indent && lines_[i].text == "-") {
            ++i;
            if (i < lines_.size() && lines_[i].indent > indent) {
                arr.push_back(parse_node(i, lines_[i].indent));
            } else {
                arr.push_back(nullptr);
            }
        }
        return arr;
    }
};

std::string yaml_quote_string(const std::string& s) {
    return nlohmann::json(s).dump();
}

std::string yaml_key_text(const std::string& k) {
    bool plain = !k.empty();
    for (unsigned char c : k) {
        if (!(std::isalnum(c) || c == '.' || c == '_' || c == '-' || c == '/')) {
            plain = false;
            break;
        }
    }
    return plain ? k : yaml_quote_string(k);
}

std::string yaml_scalar_text(const nlohmann::json& v) {
    if (v.is_string()) return yaml_quote_string(v.get<std::string>());
    if (v.is_boolean()) return v.get<bool>() ? "true" : "false";
    if (v.is_null()) return "null";
    if (v.is_number()) return v.dump();
    return "null";
}

void emit_yaml_map(const nlohmann::json& obj, int indent, std::string& out, const std::string& first_prefix = "");
void emit_yaml_seq(const nlohmann::json& arr, int indent, std::string& out);

void emit_yaml_map(const nlohmann::json& obj, int indent, std::string& out, const std::string& first_prefix) {
    bool first = true;
    for (auto it = obj.begin(); it != obj.end(); ++it) {
        const std::string pad = first && !first_prefix.empty() ? first_prefix : std::string(static_cast<size_t>(indent), ' ');
        out += pad + yaml_key_text(it.key()) + ":";
        const nlohmann::json& v = it.value();
        if (v.is_object() && !v.empty()) {
            out.push_back('\n');
            emit_yaml_map(v, indent + 2, out);
        } else if (v.is_array() && !v.empty()) {
            out.push_back('\n');
            emit_yaml_seq(v, indent + 2, out);
        } else {
            out += " " + (v.is_object() ? std::string("{}") : (v.is_array() ? std::string("[]") : yaml_scalar_text(v)));
            out.push_back('\n');
        }
        first = false;
    }
}

void emit_yaml_seq(const nlohmann::json& arr, int indent, std::string& out) {
    const std::string pad(static_cast<size_t>(indent), ' ');
    for (const auto& item : arr) {
        if (item.is_object() && !item.empty()) {
            emit_yaml_map(item, indent + 2, out, pad + "- ");
        } else if (item.is_array() && !item.empty()) {
            out += pad + "-\n";
            emit_yaml_seq(item, indent + 2, out);
        } else {
            out += pad + "- " + (item.is_object() ? std::string("{}") : (item.is_array() ? std::string("[]") : yaml_scalar_text(item)));
            out.push_back('\n');
        }
    }
}

} // namespace

Document parse_document(const std::string& content) {
    Document doc;
    std::string text = content;
    if (text.size() >= 3 && static_cast<unsigned char>(text[0]) == 0xEF && static_cast<unsigned char>(text[1]) == 0xBB &&
        static_cast<unsigned char>(text[2]) == 0xBF) {
        text.erase(0, 3);
    }
    const std::string leading = trim(text);
    if (leading.empty()) return doc;
    if (leading.front() == '{') {
        try {
            auto parsed = nlohmann::json::parse(leading);
            if (!parsed.is_object()) return doc;
            doc.data = std::move(parsed);
            doc.is_json = true;
            doc.valid = true;
            return doc;
        } catch (...) {
            return doc;
        }
    }
    std::vector<YLine> lines = preprocess_yaml_lines(text);
    YamlParser parser(lines);
    nlohmann::json parsed = parser.parse();
    if (!parser.ok() || !parsed.is_object()) return doc;
    doc.data = std::move(parsed);
    doc.is_json = false;
    doc.valid = true;
    return doc;
}

std::string serialize_document(const nlohmann::json& data, bool as_json) {
    if (as_json) return data.dump(2) + "\n";
    if (!data.is_object()) return data.dump(2) + "\n";
    std::string out;
    emit_yaml_map(data, 0, out);
    if (out.empty()) out = "{}\n";
    return out;
}

} // namespace keybox::kubeconfig
