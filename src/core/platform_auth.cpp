#include "platform_auth.h"

namespace keybox::platform_auth {

bool biometric_available() {
    return false;
}

AuthResult authenticate_biometric(const std::string&) {
    AuthResult r;
    r.error = "当前平台不支持 macOS 指纹解锁";
    return r;
}

void biometric_embedded_start(void*, double, double, double, double, const std::string&, BiometricCallback done) {
    AuthResult r;
    r.error = "当前平台不支持 macOS 内嵌指纹验证";
    if (done) done(r);
}

void biometric_embedded_reposition(void*, double, double, double, double) {}

void biometric_embedded_cancel() {}

bool consume_biometric_attestation(const std::string&, std::string& error) {
    error = "当前平台不支持 macOS 指纹解锁";
    return false;
}

std::string vault_keychain_code_identity() {
    return "";
}

bool vault_keychain_store(const std::string&, const std::string&, const std::string&, std::string& error) {
    error = "当前平台不支持 macOS 指纹解锁";
    return false;
}

bool vault_keychain_load(const std::string&, const std::string&, std::string&, bool& not_found, std::string& error) {
    not_found = true;
    error = "当前平台不支持 macOS 指纹解锁";
    return false;
}

bool vault_keychain_has_item(const std::string&, const std::string&, bool& exists, std::string& error) {
    exists = false;
    error = "当前平台不支持 macOS 指纹解锁";
    return false;
}

bool vault_keychain_delete(const std::string&, const std::string&, std::string& error) {
    error = "当前平台不支持 macOS 指纹解锁";
    return false;
}


} // namespace keybox::platform_auth
