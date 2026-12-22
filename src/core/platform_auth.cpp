#include "platform_auth.h"

namespace km::platform_auth {

bool biometric_available() {
    return false;
}

AuthResult authenticate_biometric(const std::string&) {
    AuthResult r;
    r.error = "当前平台不支持 macOS 指纹解锁";
    return r;
}

bool vault_keychain_store(const std::string&, const std::string&, std::string& error) {
    error = "当前平台不支持 macOS 指纹解锁";
    return false;
}

bool vault_keychain_load(const std::string&, std::string&, bool& not_found, std::string& error) {
    not_found = true;
    error = "当前平台不支持 macOS 指纹解锁";
    return false;
}

bool vault_keychain_delete(const std::string&, std::string& error) {
    error = "当前平台不支持 macOS 指纹解锁";
    return false;
}

} // namespace km::platform_auth
