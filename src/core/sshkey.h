#pragma once

#include <optional>
#include <string>
#include <vector>

namespace km::sshkey {

enum class KeyType { Ed25519, Rsa3072, Rsa4096, EcdsaP256, EcdsaP384, EcdsaP521 };

const std::vector<KeyType>& all_types();
std::string key_type_id(KeyType type);
std::optional<KeyType> key_type_from_id(const std::string& id);
std::string key_type_label(const std::string& id);
std::string ssh_type_of(KeyType type);
int key_bits(KeyType type);

struct KeyMaterial {
    std::string type_id;      // ed25519, rsa-3072, ecdsa-p256, ...
    std::string ssh_type;     // ssh-ed25519, ssh-rsa, ecdsa-sha2-nistp256, ...
    int bits = 0;
    std::string public_line;  // "<ssh_type> <base64 blob>"
    std::string public_blob;  // raw wire blob
    std::string fingerprint;  // "SHA256:..."
    std::string comment;
    std::string pem;          // armored OpenSSH private key
};

struct GenerateOptions {
    KeyType type = KeyType::Ed25519;
    std::string comment;
    std::string passphrase; // empty = unencrypted
};

struct ParseResult {
    std::string type_id;
    std::string ssh_type;
    int bits = 0;
    std::string public_line;
    std::string public_blob;
    std::string fingerprint;
    std::string comment;
    bool encrypted = false;
    std::string cipher;
    std::string pem; // normalized OpenSSH armor (legacy PEM is converted on import)
};

KeyMaterial generate(const GenerateOptions& opts);

bool is_private_key_text(const std::string& content);
bool is_encrypted(const std::string& pem);

// Reads the public blob from the container without requiring a passphrase.
ParseResult inspect(const std::string& pem);

// Decrypts (if needed) and validates the private section. Throws km::Error with
// code "bad_passphrase" / "passphrase_required" on failure.
ParseResult unlock_and_inspect(const std::string& pem, const std::string& passphrase);

// Re-keys the private key with new_passphrase (empty = remove passphrase).
std::string change_passphrase(const std::string& pem, const std::string& old_passphrase,
                              const std::string& new_passphrase);

std::string make_public_line(const std::string& ssh_type, const std::string& public_blob);
std::string make_pub_file_content(const std::string& public_line, const std::string& comment);
std::string comment_from_pub_file(const std::string& pub_content);

} // namespace km::sshkey
