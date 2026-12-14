#pragma once
// Windows DPAPI helpers. Secrets are never written in plain text.
#include <string>

namespace nsx::secrets {

// Encrypts UTF-8 to a base64 string bound to the current Windows user.
std::string protect(const std::string& plain);
// Returns an empty string when the blob cannot be decrypted (wrong user, tampering).
std::string unprotect(const std::string& base64);

std::string toBase64(const std::string& raw);
std::string fromBase64(const std::string& b64);

// Best-effort overwrite of a heap buffer holding a secret.
void wipe(std::string& s);

}  // namespace nsx::secrets
