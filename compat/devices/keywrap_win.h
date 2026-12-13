// Copyright (C) 2026 The Gesher Authors
// SPDX-License-Identifier: Apache-2.0
// Gesher (devices track, ADR 0099): a persistent RSA wrapping key in the
// machine's TPM (Microsoft Platform Crypto Provider), for the AndroidKeyStore
// master key (ADR 0091 phase 3, first half). Every unwrap shows Windows' own
// consent prompt (NCRYPT_UI_PROTECT_KEY_FLAG): the key is used only after the
// signed-in user confirms with Hello. Nothing here falls back to a software
// provider: without a TPM the answer is kNoProvider, and the keystore stays in
// its unencrypted GKS1 form (today's behavior) — never a false claim of
// hardware backing. The strength claim stays Class 2 until phase 2 (auth
// tokens) lands; this phase only protects keys at rest.
#pragma once

#include <windows.h>
#include <stdint.h>

#include <vector>

namespace gesher::devices::keywrap {

// Why an operation did not produce a key or a plaintext.
enum class Status {
  kReady,       // the key exists (or was created) and the operation worked
  kNoProvider,  // no TPM / the Platform Crypto Provider is unavailable
  kNoKey,       // no wrapping key by this name (unwrap, delete and key status only)
  kNotHardware, // the provider's key is not hardware-backed after all
  kCanceled,    // the user dismissed Windows' consent prompt
  kError,       // a Windows call failed (*hr says which)
};

// The persistent wrapping key's name: "Gesher-KeyWrap-" + the app's package
// with dots as dashes, at most 128 wide chars. One key per app, so one app
// cannot unwrap another's master key by name.
bool KeyName(const wchar_t* packageName, wchar_t* out, size_t outChars);

// Creates the wrapping key if it is missing (RSA-2048, decrypt-only, never
// exportable, Windows asks for Hello on every use), or opens the existing one.
// The UI policy is set after finalizing, so creating the key shows no prompt;
// the first unwrap is the one that prompts.
Status EnsureKey(const wchar_t* keyName, HRESULT* hr);

// Wraps `plain` (at most 190 bytes: RSA-2048 OAEP-SHA256) with the key's
// public part. Silent: the public part needs no authentication.
Status Wrap(const wchar_t* keyName, const uint8_t* plain, size_t plainLen,
            std::vector<uint8_t>* wrapped, HRESULT* hr);

// Unwraps with the TPM-held private part. Shows Windows' consent prompt.
Status Unwrap(const wchar_t* keyName, const uint8_t* wrapped, size_t wrappedLen,
              std::vector<uint8_t>* plain, HRESULT* hr);

// Whether the wrapping key exists, without creating it and without prompting:
// kReady when it exists and is hardware-backed, kNoKey when no key by this
// name exists, kNotHardware / kNoProvider / kError otherwise. The keystore
// uses it to tell a wrapping key that is gone (its store is orphaned) from a
// transient unwrap failure.
Status KeyStatus(const wchar_t* keyName, HRESULT* hr);

// Deletes the wrapping key. Tests only: the keystore never calls this.
Status DeleteKey(const wchar_t* keyName, HRESULT* hr);

// True when the Platform Crypto Provider opens: a TPM is present. Creates
// nothing, and never prompts.
bool ProviderAvailable(HRESULT* hr);

// True when ncrypt.dll loaded and every function used here resolved.
bool Available();

}  // namespace gesher::devices::keywrap
