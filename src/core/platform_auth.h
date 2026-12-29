#pragma once

#include <functional>
#include <string>

namespace keybox::platform_auth {

struct AuthResult {
    bool ok = false;
    bool cancelled = false;
    std::string error;
    std::string attestation; // short-lived one-time proof for embedded Touch ID success
};

// True when the current platform exposes biometric authentication (macOS Touch ID) that can be evaluated.
bool biometric_available();

// Prompts the OS biometric authentication dialog (macOS Touch ID) and blocks until the user responds.
AuthResult authenticate_biometric(const std::string& reason);

// Embedded macOS 12+ Touch ID: attaches an LAAuthenticationView to host_view (NSView*) at the
// given CSS-pixel rectangle and evaluates biometrics without showing the standard system alert.
// Callbacks and cancel/reposition must be invoked on the main thread.
using BiometricCallback = std::function<void(const AuthResult&)>;
void biometric_embedded_start(void* host_view, double x, double y, double width, double height,
                              const std::string& reason, BiometricCallback done);
void biometric_embedded_reposition(void* host_view, double x, double y, double width, double height);
void biometric_embedded_cancel();

// Consumes a one-time attestation produced by a successful embedded authentication.
bool consume_biometric_attestation(const std::string& attestation, std::string& error);

// Keychain item holding the random wrapping key for Touch ID vault unlock (the vault key
// itself is only stored wrapped in SQLite). Device-only and readable only when unlocked;
// callers must require a successful authenticate_biometric() prompt before loading it.
std::string vault_keychain_code_identity();
// Custom app-local keychain file (no login-keychain partition_id cdhash binding); survives rebuilds.
bool vault_keychain_store(const std::string& path, const std::string& account, const std::string& key, std::string& error);
bool vault_keychain_load(const std::string& path, const std::string& account, std::string& key, bool& not_found, std::string& error);
bool vault_keychain_has_item(const std::string& path, const std::string& account, bool& exists, std::string& error);
bool vault_keychain_delete(const std::string& path, const std::string& account, std::string& error);

} // namespace keybox::platform_auth
