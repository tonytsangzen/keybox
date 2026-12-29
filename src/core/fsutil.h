#pragma once

#include <cstddef>
#include <optional>
#include <string>

namespace keybox::fsutil {

enum class WriteStatus { Ok, Exists, Unsafe, Failed };
enum class RemoveStatus { Removed, Missing, Unsafe, Failed };

std::string home_dir();
std::string join_path(const std::string& dir, const std::string& name);
std::string sha256_hex(const std::string& data);

bool path_exists(const std::string& path);
bool is_regular_file(const std::string& path);
bool is_directory(const std::string& path);

// Creates the directory with 0700 permissions if missing. Returns false and sets error on failure.
bool ensure_private_dir(const std::string& path, std::string& error);

// Reads a regular file (never follows symlinks) up to max_bytes. Returns nullopt on failure.
std::optional<std::string> read_text_file(const std::string& path, size_t max_bytes);

// Never follows symlinks. Requires the target (if any) to be a regular file.
WriteStatus write_secure_file(const std::string& path, const std::string& content, unsigned mode, bool overwrite);

// Removes a regular file only (symlinks and directories are reported as Unsafe and left untouched).
RemoveStatus remove_regular_file(const std::string& path);

} // namespace keybox::fsutil
