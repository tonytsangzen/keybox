#pragma once

#include <string>

namespace km::platform_auth {

struct AuthResult {
    bool ok = false;
    bool cancelled = false;
    std::string error;
};

// True when the current platform exposes biometric authentication (macOS Touch ID) that can be evaluated.
bool biometric_available();

// Prompts the OS biometric authentication dialog (macOS Touch ID) and blocks until the user responds.
AuthResult authenticate_biometric(const std::string& reason);

// Keychain item holding the random wrapping key for Touch ID vault unlock (the vault key
// itself is only stored wrapped in SQLite). Device-only and readable only when unlocked;
// callers must require a successful authenticate_biometric() prompt before loading it.
bool vault_keychain_store(const std::string& account, const std::string& key, std::string& error);
bool vault_keychain_load(const std::string& account, std::string& key, bool& not_found, std::string& error);
bool vault_keychain_delete(const std::string& account, std::string& error);

} // namespace km::platform_auth
