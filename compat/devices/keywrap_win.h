// Copyright (C) 2026 The Gesher Authors
// SPDX-License-Identifier: Apache-2.0
// Gesher (devices track, ADR 0099): a persistent RSA wrapping key in the
// machine's TPM (Microsoft Platform Crypto Provider), for the AndroidKeyStore
// master key (ADR 0091 phase 3, first half). This protects bytes at rest;
// it does not authorize individual Android key operations. A Windows UI
// policy is requested, but providers that reject it as unsupported remain
// usable without a consent prompt. No Hello or per-use authentication is
// guaranteed. Nothing here falls back to a software provider: without a TPM
// the answer is kNoProvider. Callers must preserve an existing wrapped store
// when its key is unavailable. Fingerprint strength remains Class 2.
#pragma once

#include <windows.h>
#include <stdint.h>

#include <vector>

namespace gesher::devices::keywrap {

// Why an operation did not produce a key or a plaintext.
enum class Status {
  kReady,       // the key exists (or was created) and the operation worked
  kNoProvider,  // no TPM / the Platform Crypto Provider is unavailable
  kNoKey,       // no wrapping key by this name under the current Windows identity
  kNotHardware, // the provider's key is not hardware-backed after all
  kCanceled,    // the user dismissed Windows' consent prompt
  kError,       // a Windows call failed (*hr says which)
};

// The persistent wrapping key's name: "Gesher-KeyWrap-" + the app's package
// with dots as dashes, at most 128 wide chars. Naming is not an access-control
// boundary; isolation must be enforced by the runtime and Windows identity.
bool KeyName(const wchar_t* packageName, wchar_t* out, size_t outChars);

// Creates the wrapping key if it is missing (RSA-2048, decrypt-only, never
// exportable), or opens the existing one. A UI policy is requested after
// finalizing; lack of provider support does not prevent wrapping.
Status EnsureKey(const wchar_t* keyName, HRESULT* hr);

// Wraps `plain` (at most 190 bytes: RSA-2048 OAEP-SHA256) with the key's
// public part. Silent: the public part needs no authentication.
Status Wrap(const wchar_t* keyName, const uint8_t* plain, size_t plainLen,
            std::vector<uint8_t>* wrapped, HRESULT* hr);

// Unwraps with the TPM-held private part under the current Windows identity.
// A consent prompt depends on provider support for the requested UI policy.
Status Unwrap(const wchar_t* keyName, const uint8_t* wrapped, size_t wrappedLen,
              std::vector<uint8_t>* plain, HRESULT* hr);

// Whether the wrapping key exists, without creating it and without prompting:
// kReady when it exists and is hardware-backed, kNoKey when this Windows
// identity cannot find it, kNotHardware / kNoProvider / kError otherwise.
// kNoKey does not establish that the original identity's key is lost and
// must never authorize deleting or replacing the wrapped store.
Status KeyStatus(const wchar_t* keyName, HRESULT* hr);

// Deletes the wrapping key. Tests only: the keystore never calls this.
Status DeleteKey(const wchar_t* keyName, HRESULT* hr);

// True when the Platform Crypto Provider opens: a TPM is present. Creates
// nothing, and never prompts.
bool ProviderAvailable(HRESULT* hr);

// True when ncrypt.dll loaded and every function used here resolved.
bool Available();

}  // namespace gesher::devices::keywrap
