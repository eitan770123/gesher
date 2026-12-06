// Copyright (C) 2026 The Gesher Authors
// SPDX-License-Identifier: Apache-2.0
// Windows host contracts for compat/devices/keywrap_win.cc (ADR 0099), run
// without showing any UI:
//  - the key name: the package sanitized, one key per app, empty rejected;
//  - ncrypt.dll loads and every function used here resolves;
//  - on a machine without a TPM (a CI runner): the provider does not open,
//    EnsureKey/Wrap/Unwrap answer kNoProvider, nothing is created anywhere,
//    and no prompt ever appears;
//  - on a machine with a TPM: a scratch key is created, a 32-byte master key
//    wraps and unwraps to the same bytes, an oversized plaintext is refused,
//    garbage does not unwrap, EnsureKey is idempotent, and the key is deleted
//    at the end (unwrap after delete is kNoKey).
// The round-trip part is skipped, not faked, when there is no TPM: the test
// never opens the software provider, so a TPM-less run cannot pass by
// wrapping with a software key.

#include <windows.h>
#include <stdio.h>

#include <string>
#include <vector>

#include "keywrap_win.h"

using namespace gesher::devices;

static int failures, checks;

static void Check(bool ok, const char* what) {
  checks++;
  if (!ok) failures++;
  printf("%s %s\n", ok ? "PASS" : "FAIL", what);
  fflush(stdout);
}

static std::wstring TestKeyName() {
  // Unique per run, so a leftover key from an aborted run cannot collide.
  wchar_t name[128];
  if (!keywrap::KeyName(L"com.gesher.keywrap.test", name, 128)) return L"";
  std::wstring out(name);
  wchar_t suffix[16];
  swprintf_s(suffix, 16, L"-%lu", static_cast<unsigned long>(GetCurrentProcessId()));
  return out + suffix;
}

int main() {
  // --- the key name -------------------------------------------------------
  wchar_t name[128];
  Check(keywrap::KeyName(L"com.example.app", name, 128) &&
            wcscmp(name, L"Gesher-KeyWrap-com-example-app") == 0,
        "KeyName sanitizes a package to Gesher-KeyWrap-com-example-app");
  Check(keywrap::KeyName(L"com.example_app-2", name, 128) &&
            wcscmp(name, L"Gesher-KeyWrap-com-example-app-2") == 0,
        "KeyName turns underscores into dashes");
  Check(!keywrap::KeyName(L"", name, 128), "KeyName refuses an empty package");
  Check(!keywrap::KeyName(nullptr, name, 128), "KeyName refuses a null package");
  Check(!keywrap::KeyName(L"com.example.app", name, 10),
        "KeyName refuses a buffer too small for the prefix");

  // --- the API ------------------------------------------------------------
  Check(keywrap::Available(), "ncrypt.dll loads and the functions resolve");

  HRESULT hr = E_FAIL;
  Check(keywrap::ProviderAvailable(&hr) || hr != S_OK,
        "ProviderAvailable answers without crashing");
  bool tpm = keywrap::ProviderAvailable(&hr);
  printf("%s\n", tpm ? "TPM present: running the round-trip contracts"
                     : "no TPM on this machine: the round-trip contracts are skipped");
  fflush(stdout);

  std::wstring key = TestKeyName();
  Check(!key.empty(), "a scratch key name is built");

  if (!tpm) {
    // No TPM: every operation fails cleanly, nothing is created, no prompt.
    hr = E_FAIL;
    Check(keywrap::EnsureKey(key.c_str(), &hr) == keywrap::Status::kNoProvider,
          "EnsureKey without a TPM answers kNoProvider");
    std::vector<uint8_t> out;
    const uint8_t plain[32] = {0};
    hr = E_FAIL;
    Check(keywrap::Wrap(key.c_str(), plain, sizeof(plain), &out, &hr) ==
              keywrap::Status::kNoProvider,
          "Wrap without a TPM answers kNoProvider");
    hr = E_FAIL;
    Check(keywrap::Unwrap(key.c_str(), plain, sizeof(plain), &out, &hr) ==
              keywrap::Status::kNoProvider,
          "Unwrap without a TPM answers kNoProvider");
    hr = E_FAIL;
    Check(keywrap::DeleteKey(key.c_str(), &hr) == keywrap::Status::kNoProvider,
          "DeleteKey without a TPM answers kNoProvider");
    printf("%d checks, %d failures\n", checks, failures);
    fflush(stdout);
    ExitProcess(failures == 0 ? 0 : 1);
  }

  // --- round-trip (TPM present) -------------------------------------------
  hr = E_FAIL;
  Check(keywrap::EnsureKey(key.c_str(), &hr) == keywrap::Status::kReady,
        "EnsureKey creates the scratch wrapping key");
  hr = E_FAIL;
  Check(keywrap::EnsureKey(key.c_str(), &hr) == keywrap::Status::kReady,
        "EnsureKey opens the existing key a second time");

  std::vector<uint8_t> master(32);
  for (size_t i = 0; i < master.size(); i++) master[i] = static_cast<uint8_t>(i * 7 + 1);
  std::vector<uint8_t> wrapped;
  hr = E_FAIL;
  Check(keywrap::Wrap(key.c_str(), master.data(), master.size(), &wrapped, &hr) ==
            keywrap::Status::kReady,
        "Wrap wraps 32 bytes");
  Check(wrapped.size() == 256u, "the wrapped key is one RSA-2048 block");
  std::vector<uint8_t> plain;
  hr = E_FAIL;
  Check(keywrap::Unwrap(key.c_str(), wrapped.data(), wrapped.size(), &plain, &hr) ==
            keywrap::Status::kReady,
        "Unwrap unwraps it");
  Check(plain == master, "the unwrapped bytes are the master key");

  std::vector<uint8_t> big(191, 0x41);
  hr = E_FAIL;
  Check(keywrap::Wrap(key.c_str(), big.data(), big.size(), &wrapped, &hr) ==
            keywrap::Status::kError,
        "Wrap refuses 191 bytes (RSA-2048 OAEP-SHA256 takes 190)");
  std::vector<uint8_t> garbage(256, 0x55);
  hr = E_FAIL;
  Check(keywrap::Unwrap(key.c_str(), garbage.data(), garbage.size(), &plain, &hr) !=
            keywrap::Status::kReady,
        "garbage does not unwrap");
  hr = E_FAIL;
  Check(keywrap::Unwrap(key.c_str(), wrapped.data(), 0, &plain, &hr) !=
            keywrap::Status::kReady,
        "an empty blob does not unwrap");

  hr = E_FAIL;
  Check(keywrap::DeleteKey(key.c_str(), &hr) == keywrap::Status::kReady,
        "DeleteKey deletes the scratch key");
  hr = E_FAIL;
  Check(keywrap::Unwrap(key.c_str(), wrapped.data(), wrapped.size(), &plain, &hr) ==
            keywrap::Status::kNoKey,
        "unwrap after delete answers kNoKey");
  hr = E_FAIL;
  Check(keywrap::DeleteKey(key.c_str(), &hr) == keywrap::Status::kNoKey,
        "deleting a missing key answers kNoKey");

  printf("%d checks, %d failures\n", checks, failures);
  fflush(stdout);
  ExitProcess(failures == 0 ? 0 : 1);
}
