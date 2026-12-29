#pragma once

#include <cstdint>
#include <optional>
#include <type_traits>
#include <string>
#include <string_view>

struct sqlite3;
struct sqlite3_stmt;

namespace keybox {

class Statement {
public:
    Statement(sqlite3* db, std::string_view sql);
    ~Statement();
    Statement(const Statement&) = delete;
    Statement& operator=(const Statement&) = delete;

    Statement& bind(int idx, const std::string& value);
    Statement& bind(int idx, std::string_view value);
    Statement& bind(int idx, int64_t value);
    Statement& bind(int idx, double value);
    Statement& bind(int idx, bool value) = delete;
    template <typename T,
              typename std::enable_if<std::is_integral<T>::value && !std::is_same<T, bool>::value &&
                                          !std::is_same<T, int64_t>::value,
                                      int>::type = 0>
    Statement& bind(int idx, T value) {
        return bind(idx, static_cast<int64_t>(value));
    }
    Statement& bind_blob(int idx, const std::string& value);
    Statement& bind_null(int idx);

    bool step();
    void exec();

    std::string text(int col) const;
    std::string blob(int col) const;
    int64_t integer(int col) const;
    double real(int col) const;
    bool is_null(int col) const;

private:
    sqlite3* db_ = nullptr;
    sqlite3_stmt* stmt_ = nullptr;
};

class Database {
public:
    explicit Database(const std::string& path);
    ~Database();
    Database(const Database&) = delete;
    Database& operator=(const Database&) = delete;

    sqlite3* raw() { return db_; }
    void exec(std::string_view sql);

    std::optional<std::string> get_meta(const std::string& key);
    void set_meta(const std::string& key, const std::string& value);

private:
    void migrate();
    sqlite3* db_ = nullptr;
};

class Transaction {
public:
    explicit Transaction(Database& db);
    ~Transaction();
    Transaction(const Transaction&) = delete;
    Transaction& operator=(const Transaction&) = delete;
    void commit();

private:
    Database& db_;
    bool active_ = true;
};

} // namespace keybox
