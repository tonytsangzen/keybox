#include "fsutil.h"

#include "crypto.h"

#include <cerrno>
#include <cstdlib>
#include <filesystem>
#include <fstream>
#include <iterator>
#include <system_error>

#ifndef _WIN32
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
#endif

namespace fs = std::filesystem;

namespace keybox::fsutil {

std::string home_dir() {
    const char* home = std::getenv("HOME");
#ifdef _WIN32
    if (!home || !*home) home = std::getenv("USERPROFILE");
#endif
    return home && *home ? std::string(home) : std::string(".");
}

std::string join_path(const std::string& dir, const std::string& name) {
    return (fs::path(dir) / name).string();
}

std::string sha256_hex(const std::string& data) {
    return crypto::hex_encode(crypto::sha256(data));
}

bool path_exists(const std::string& path) {
    std::error_code ec;
    auto st = fs::symlink_status(path, ec);
    return !ec && st.type() != fs::file_type::not_found;
}

bool is_regular_file(const std::string& path) {
    std::error_code ec;
    auto st = fs::symlink_status(path, ec);
    return !ec && st.type() == fs::file_type::regular;
}

bool is_directory(const std::string& path) {
    std::error_code ec;
    return fs::is_directory(path, ec);
}

bool ensure_private_dir(const std::string& path, std::string& error) {
    std::error_code ec;
    if (fs::exists(path, ec)) {
        if (!fs::is_directory(path, ec)) {
            error = "路径不是目录: " + path;
            return false;
        }
        return true;
    }
    ec.clear();
    // create_directories does not treat a broken symlink as existing; creating it fails cleanly.
    if (!fs::create_directories(path, ec) && ec) {
        error = "无法创建目录 " + path + ": " + ec.message();
        return false;
    }
#ifndef _WIN32
    ::chmod(path.c_str(), 0700);
#endif
    return true;
}

std::optional<std::string> read_text_file(const std::string& path, size_t max_bytes) {
    std::error_code ec;
    auto st = fs::symlink_status(path, ec);
    if (ec || st.type() != fs::file_type::regular) return std::nullopt;
    auto size = fs::file_size(path, ec);
    if (ec || size > max_bytes) return std::nullopt;
    std::ifstream in(path, std::ios::binary);
    if (!in) return std::nullopt;
    std::string content((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (content.size() > max_bytes) return std::nullopt;
    return content;
}

WriteStatus write_secure_file(const std::string& path, const std::string& content, unsigned mode, bool overwrite) {
#ifndef _WIN32
    int flags = O_WRONLY | O_CREAT | O_NOFOLLOW | (overwrite ? O_TRUNC : O_EXCL);
    int fd = ::open(path.c_str(), flags, static_cast<mode_t>(mode));
    if (fd < 0) {
        if (errno == EEXIST) return WriteStatus::Exists;
        if (errno == ELOOP) return WriteStatus::Unsafe;
        return WriteStatus::Failed;
    }
    struct stat st {};
    if (::fstat(fd, &st) != 0 || !S_ISREG(st.st_mode)) {
        ::close(fd);
        return WriteStatus::Unsafe;
    }
    ::fchmod(fd, static_cast<mode_t>(mode));
    size_t off = 0;
    while (off < content.size()) {
        ssize_t n = ::write(fd, content.data() + off, content.size() - off);
        if (n < 0) {
            if (errno == EINTR) continue;
            ::close(fd);
            return WriteStatus::Failed;
        }
        off += static_cast<size_t>(n);
    }
    ::fsync(fd);
    ::close(fd);
    return WriteStatus::Ok;
#else
    std::error_code ec;
    if (path_exists(path)) {
        if (!is_regular_file(path)) return WriteStatus::Unsafe;
        if (!overwrite) return WriteStatus::Exists;
    }
    std::ofstream out(path, std::ios::binary | std::ios::trunc);
    if (!out) return WriteStatus::Failed;
    out.write(content.data(), static_cast<std::streamsize>(content.size()));
    if (!out) return WriteStatus::Failed;
    out.close();
    fs::permissions(path,
                    mode == 0600 ? (fs::perms::owner_read | fs::perms::owner_write)
                                 : (fs::perms::owner_read | fs::perms::owner_write | fs::perms::group_read |
                                    fs::perms::others_read),
                    fs::perm_options::replace, ec);
    return WriteStatus::Ok;
#endif
}

RemoveStatus remove_regular_file(const std::string& path) {
#ifndef _WIN32
    struct stat st {};
    if (::lstat(path.c_str(), &st) != 0) {
        return errno == ENOENT ? RemoveStatus::Missing : RemoveStatus::Failed;
    }
    if (!S_ISREG(st.st_mode)) return RemoveStatus::Unsafe;
    if (::unlink(path.c_str()) != 0) return errno == ENOENT ? RemoveStatus::Missing : RemoveStatus::Failed;
    return RemoveStatus::Removed;
#else
    std::error_code ec;
    if (!path_exists(path)) return RemoveStatus::Missing;
    if (!is_regular_file(path)) return RemoveStatus::Unsafe;
    return fs::remove(path, ec) ? RemoveStatus::Removed : RemoveStatus::Failed;
#endif
}

} // namespace keybox::fsutil
