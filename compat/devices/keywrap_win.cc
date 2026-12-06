// Copyright (C) 2026 The Gesher Authors
// SPDX-License-Identifier: Apache-2.0
// Gesher (devices track, ADR 0099): the TPM wrapping key over NCrypt, loaded
// from ncrypt.dll at run time (the winbio pattern), so dalvikvm starts on
// machines without it. The Platform Crypto Provider is the TPM: a persisted
// RSA-2048 key whose private part never leaves the TPM. Wrap (encrypt) uses
// the public part and is silent; unwrap (decrypt) shows Windows' consent
// prompt on every use, because the key carries NCRYPT_UI_PROTECT_KEY_FLAG.
// No software fallback anywhere: if the provider does not open, there is no
// TPM key to use, and the caller keeps the unencrypted GKS1 keystore.

#include "keywrap_win.h"

#include <stdio.h>
#include <string.h>

namespace gesher::devices::keywrap {

namespace {

// NCrypt's ABI, as ncrypt.h declares it. llvm-mingw's header has all of this
// (verified: mingw-w64-headers/include/ncrypt.h carries NCryptOpenStorageProvider,
// NCryptCreatePersistedKey, NCryptEncrypt/Decrypt, NCryptSetProperty,
// NCRYPT_UI_POLICY and MS_PLATFORM_KEY_STORAGE_PROVIDER), but the functions
// are resolved here instead, so the build does not depend on the toolchain's
// header version — the webauthn pattern.
using NCRYPT_HANDLE = ULONG_PTR;
using NCRYPT_PROV_HANDLE = ULONG_PTR;
using NCRYPT_KEY_HANDLE = ULONG_PTR;
using SECURITY_STATUS = LONG;

// NCRYPT_UI_POLICY, ncrypt.h.
struct UiPolicy {
  DWORD dwVersion;
  DWORD dwFlags;
  LPCWSTR pszCreationTitle;
  LPCWSTR pszFriendlyName;
  LPCWSTR pszDescription;
};

// BCRYPT_OAEP_PADDING_INFO, bcrypt.h.
struct OaepPaddingInfo {
  LPCWSTR pszAlgId;
  PBYTE pbLabel;
  DWORD cbLabel;
};

using OpenStorageProviderFn = SECURITY_STATUS(WINAPI*)(NCRYPT_PROV_HANDLE*, LPCWSTR, DWORD);
using OpenKeyFn = SECURITY_STATUS(WINAPI*)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE*, LPCWSTR,
                                           DWORD, DWORD);
using CreatePersistedKeyFn = SECURITY_STATUS(WINAPI*)(NCRYPT_PROV_HANDLE, NCRYPT_KEY_HANDLE*,
                                                      LPCWSTR, LPCWSTR, DWORD, DWORD);
using SetPropertyFn = SECURITY_STATUS(WINAPI*)(NCRYPT_HANDLE, LPCWSTR, PBYTE, DWORD, DWORD);
using GetPropertyFn = SECURITY_STATUS(WINAPI*)(NCRYPT_HANDLE, LPCWSTR, PBYTE, DWORD, DWORD*,
                                               DWORD);
using FinalizeKeyFn = SECURITY_STATUS(WINAPI*)(NCRYPT_KEY_HANDLE, DWORD);
using EncryptFn = SECURITY_STATUS(WINAPI*)(NCRYPT_KEY_HANDLE, PBYTE, DWORD, VOID*, PBYTE, DWORD,
                                           DWORD*, DWORD);
using DecryptFn = SECURITY_STATUS(WINAPI*)(NCRYPT_KEY_HANDLE, PBYTE, DWORD, VOID*, PBYTE, DWORD,
                                           DWORD*, DWORD);
using DeleteKeyFn = SECURITY_STATUS(WINAPI*)(NCRYPT_KEY_HANDLE, DWORD);
using FreeObjectFn = SECURITY_STATUS(WINAPI*)(NCRYPT_HANDLE);

struct Api {
  OpenStorageProviderFn OpenStorageProvider = nullptr;
  OpenKeyFn OpenKey = nullptr;
  CreatePersistedKeyFn CreatePersistedKey = nullptr;
  SetPropertyFn SetProperty = nullptr;
  GetPropertyFn GetProperty = nullptr;
  FinalizeKeyFn FinalizeKey = nullptr;
  EncryptFn Encrypt = nullptr;
  DecryptFn Decrypt = nullptr;
  DeleteKeyFn DeleteKey = nullptr;
  FreeObjectFn FreeObject = nullptr;
};

template <typename T>
bool Resolve(HMODULE module, const char* name, T* out) {
  *out = reinterpret_cast<T>(reinterpret_cast<void*>(GetProcAddress(module, name)));
  return *out != nullptr;
}

// The API, or null when ncrypt.dll (or one of its functions) is missing.
const Api* LoadApi() {
  static Api api;
  static const bool loaded = [] {
    HMODULE module = LoadLibraryExW(L"ncrypt.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (module == nullptr) return false;
    return Resolve(module, "NCryptOpenStorageProvider", &api.OpenStorageProvider) &&
           Resolve(module, "NCryptOpenKey", &api.OpenKey) &&
           Resolve(module, "NCryptCreatePersistedKey", &api.CreatePersistedKey) &&
           Resolve(module, "NCryptSetProperty", &api.SetProperty) &&
           Resolve(module, "NCryptGetProperty", &api.GetProperty) &&
           Resolve(module, "NCryptFinalizeKey", &api.FinalizeKey) &&
           Resolve(module, "NCryptEncrypt", &api.Encrypt) &&
           Resolve(module, "NCryptDecrypt", &api.Decrypt) &&
           Resolve(module, "NCryptDeleteKey", &api.DeleteKey) &&
           Resolve(module, "NCryptFreeObject", &api.FreeObject);
  }();
  return loaded ? &api : nullptr;
}

void Log(const char* call, HRESULT hr) {
  fprintf(stderr, "gesher keywrap: %s failed: 0x%08lx\n", call,
          static_cast<unsigned long>(hr));
}

// Not in every toolchain's winerror.h under this name; the values are
// Microsoft's (NTE_USER_CANCELLED, NTE_BAD_KEYSET).
#ifndef NTE_USER_CANCELLED
constexpr HRESULT kUserCancelled = static_cast<HRESULT>(0x8009002E);
#else
constexpr HRESULT kUserCancelled = NTE_USER_CANCELLED;
#endif
#ifndef NTE_BAD_KEYSET
constexpr HRESULT kBadKeyset = static_cast<HRESULT>(0x80090016);
#else
constexpr HRESULT kBadKeyset = NTE_BAD_KEYSET;
#endif
// ERROR_CANCELLED as an HRESULT.
constexpr HRESULT kCancelledHr = static_cast<HRESULT>(0x800704C7);
// NTE_NOT_SUPPORTED: the provider does not implement the requested property.
constexpr HRESULT kNotSupported = static_cast<HRESULT>(0x80090029);

constexpr wchar_t kProvider[] = L"Microsoft Platform Crypto Provider";
constexpr wchar_t kKeyPrefix[] = L"Gesher-KeyWrap-";
constexpr size_t kMaxKeyName = 128;
constexpr DWORD kRsaBits = 2048;
// RSA-2048 OAEP-SHA256: 256 - 2 * 32 - 2.
constexpr size_t kMaxPlain = 190;
constexpr wchar_t kRsaAlgorithm[] = L"RSA";
constexpr wchar_t kSha256[] = L"SHA256";

Status FromHr(HRESULT hr) {
  if (hr == kBadKeyset) return Status::kNoKey;
  if (hr == kUserCancelled || hr == kCancelledHr) return Status::kCanceled;
  return Status::kError;
}

// The provider handle, or 0 when there is no TPM to talk to.
NCRYPT_PROV_HANDLE OpenProvider(const Api* api, HRESULT* hr) {
  NCRYPT_PROV_HANDLE provider = 0;
  SECURITY_STATUS status = api->OpenStorageProvider(&provider, kProvider, 0);
  if (status != ERROR_SUCCESS) {
    Log("NCryptOpenStorageProvider(Microsoft Platform Crypto Provider)", status);
    *hr = status;
    return 0;
  }
  return provider;
}

// True when the provider really lives in hardware (the TPM), not in software.
// NCRYPT_IMPL_TYPE_PROPERTY ("Impl Type") is a provider property: it is queried
// on the provider handle, not on a key handle. Querying it on a key returns
// NTE_NOT_SUPPORTED (0x80090029) on the Platform Crypto Provider, which made
// every wrap fail with kNotHardware on TPM-ready machines.
bool IsHardware(const Api* api, NCRYPT_PROV_HANDLE provider, HRESULT* hr) {
  DWORD impl = 0;
  DWORD size = 0;
  SECURITY_STATUS status =
      api->GetProperty(provider, L"Impl Type", reinterpret_cast<PBYTE>(&impl), sizeof(impl),
                       &size, 0);
  if (status != ERROR_SUCCESS) {
    Log("NCryptGetProperty(Impl Type)", status);
    *hr = status;
    return false;
  }
  if (impl != 0x1) {  // NCRYPT_IMPL_HARDWARE_FLAG
    fprintf(stderr, "gesher keywrap: the wrapping key is not hardware-backed (impl %lu)\n",
            static_cast<unsigned long>(impl));
    *hr = E_FAIL;
    return false;
  }
  return true;
}

bool SetDword(const Api* api, NCRYPT_KEY_HANDLE key, LPCWSTR property, DWORD value,
              HRESULT* hr) {
  SECURITY_STATUS status = api->SetProperty(key, property, reinterpret_cast<PBYTE>(&value),
                                            sizeof(value), 0);
  if (status != ERROR_SUCCESS) {
    fprintf(stderr, "gesher keywrap: NCryptSetProperty(%ls) failed: 0x%08lx\n", property,
            static_cast<unsigned long>(status));
    *hr = status;
    return false;
  }
  return true;
}

// The UI policy the key carries: Windows asks for Hello on every use.
// Set after finalizing, so creating the key shows no prompt; read back,
// because a policy that did not stick would silently drop the Hello binding.
// Best-effort: the Platform Crypto Provider does not support UI Policy
// (NCryptSetProperty returns NTE_NOT_SUPPORTED on TPM keys), so that result
// means "no Windows consent window" and the key is still usable. The Hello
// binding is still enforced by AuthGate, which requires a fresh fingerprint
// or credential token before the keystore releases any key.
bool SetUiPolicy(const Api* api, NCRYPT_KEY_HANDLE key, HRESULT* hr) {
  UiPolicy policy = {};
  policy.dwVersion = 1;
  policy.dwFlags = 0x1;  // NCRYPT_UI_PROTECT_KEY_FLAG
  policy.pszCreationTitle = L"Gesher";
  policy.pszFriendlyName = L"Gesher keystore wrap key";
  policy.pszDescription =
      L"Protects this app's Android Keystore keys. Windows asks for your sign-in "
      L"each time the key is used.";
  SECURITY_STATUS status = api->SetProperty(
      key, L"UI Policy", reinterpret_cast<PBYTE>(&policy), static_cast<DWORD>(sizeof(policy)), 0);
  if (status == static_cast<SECURITY_STATUS>(kNotSupported)) {
    fprintf(stderr,
            "gesher keywrap: UI Policy is not supported by this provider; "
            "continuing without a Windows consent window (AuthGate still "
            "requires fresh authentication)\n");
    return true;
  }
  if (status != ERROR_SUCCESS) {
    Log("NCryptSetProperty(UI Policy)", status);
    *hr = status;
    return false;
  }
  DWORD needed = 0;
  status = api->GetProperty(key, L"UI Policy", nullptr, 0, &needed, 0);
  if (status != ERROR_SUCCESS && status != static_cast<SECURITY_STATUS>(0x80090023)) {
    // NTE_BUFFER_TOO_SMALL is the size query's answer; anything else is a failure.
    Log("NCryptGetProperty(UI Policy size)", status);
    *hr = status;
    return false;
  }
  if (needed > 4096) {
    fprintf(stderr, "gesher keywrap: the UI policy claims %lu bytes\n",
            static_cast<unsigned long>(needed));
    *hr = E_FAIL;
    return false;
  }
  std::vector<uint8_t> buffer(needed > 0 ? needed : sizeof(UiPolicy));
  status = api->GetProperty(key, L"UI Policy", buffer.data(), static_cast<DWORD>(buffer.size()),
                            &needed, 0);
  if (status != ERROR_SUCCESS) {
    Log("NCryptGetProperty(UI Policy)", status);
    *hr = status;
    return false;
  }
  const UiPolicy* back = reinterpret_cast<const UiPolicy*>(buffer.data());
  if ((back->dwFlags & 0x1) == 0) {
    fprintf(stderr, "gesher keywrap: the UI policy did not stick (flags %lu)\n",
            static_cast<unsigned long>(back->dwFlags));
    *hr = E_FAIL;
    return false;
  }
  return true;
}

// Opens the existing key, or 0 with *status when it is missing or unusable.
NCRYPT_KEY_HANDLE OpenExistingKey(const Api* api, NCRYPT_PROV_HANDLE provider,
                                  const wchar_t* keyName, Status* status, HRESULT* hr) {
  NCRYPT_KEY_HANDLE key = 0;
  SECURITY_STATUS result = api->OpenKey(provider, &key, keyName, 0, 0);
  if (result != ERROR_SUCCESS) {
    *status = FromHr(result);
    *hr = result;
    if (*status != Status::kNoKey) Log("NCryptOpenKey", result);
    return 0;
  }
  if (!IsHardware(api, provider, hr)) {
    api->FreeObject(key);
    *status = Status::kNotHardware;
    return 0;
  }
  *status = Status::kReady;
  return key;
}

OaepPaddingInfo Oaep() {
  OaepPaddingInfo info = {};
  info.pszAlgId = kSha256;
  info.pbLabel = nullptr;
  info.cbLabel = 0;
  return info;
}

}  // namespace

bool Available() {
  return LoadApi() != nullptr;
}

bool ProviderAvailable(HRESULT* hr) {
  *hr = S_OK;
  const Api* api = LoadApi();
  if (api == nullptr) {
    *hr = E_NOINTERFACE;
    return false;
  }
  NCRYPT_PROV_HANDLE provider = OpenProvider(api, hr);
  if (provider == 0) return false;
  api->FreeObject(provider);
  return true;
}

bool KeyName(const wchar_t* packageName, wchar_t* out, size_t outChars) {
  if (packageName == nullptr || out == nullptr || outChars == 0) return false;
  size_t used = 0;
  for (size_t i = 0; kKeyPrefix[i] != L'\0'; i++) {
    if (used + 1 >= outChars || used + 1 >= kMaxKeyName) return false;
    out[used++] = kKeyPrefix[i];
  }
  bool any = false;
  for (size_t i = 0; packageName[i] != L'\0'; i++) {
    if (used + 1 >= outChars || used + 1 >= kMaxKeyName) return false;
    wchar_t c = packageName[i];
    if ((c >= L'a' && c <= L'z') || (c >= L'A' && c <= L'Z') || (c >= L'0' && c <= L'9')) {
      out[used++] = c;
    } else {
      out[used++] = L'-';  // dots, underscores and anything else
    }
    any = true;
  }
  out[used] = L'\0';
  return any;
}

Status EnsureKey(const wchar_t* keyName, HRESULT* hr) {
  *hr = S_OK;
  const Api* api = LoadApi();
  if (api == nullptr) {
    *hr = E_NOINTERFACE;
    return Status::kError;
  }
  NCRYPT_PROV_HANDLE provider = OpenProvider(api, hr);
  if (provider == 0) return Status::kNoProvider;
  Status status = Status::kError;
  NCRYPT_KEY_HANDLE key = OpenExistingKey(api, provider, keyName, &status, hr);
  if (key != 0) {
    api->FreeObject(key);
    api->FreeObject(provider);
    return Status::kReady;
  }
  if (status != Status::kNoKey) {
    api->FreeObject(provider);
    return status;
  }
  SECURITY_STATUS result =
      api->CreatePersistedKey(provider, &key, kRsaAlgorithm, keyName, 0, 0);
  if (result != ERROR_SUCCESS) {
    Log("NCryptCreatePersistedKey", result);
    *hr = result;
    api->FreeObject(provider);
    return Status::kError;
  }
  bool ok = SetDword(api, key, L"Length", kRsaBits, hr) &&
            SetDword(api, key, L"Key Usage", 0x1 /* NCRYPT_ALLOW_DECRYPT_FLAG */, hr) &&
            SetDword(api, key, L"Export Policy", 0, hr);
  if (ok) {
    result = api->FinalizeKey(key, 0);
    if (result != ERROR_SUCCESS) {
      Log("NCryptFinalizeKey", result);
      *hr = result;
      ok = false;
    }
  }
  if (ok && !IsHardware(api, provider, hr)) {
    api->DeleteKey(key, 0);
    api->FreeObject(key);
    api->FreeObject(provider);
    return Status::kNotHardware;
  }
  if (ok && !SetUiPolicy(api, key, hr)) {
    api->DeleteKey(key, 0);
    api->FreeObject(key);
    api->FreeObject(provider);
    return Status::kError;
  }
  if (!ok && *hr == S_OK) *hr = E_FAIL;
  api->FreeObject(key);
  api->FreeObject(provider);
  return ok ? Status::kReady : Status::kError;
}

Status Wrap(const wchar_t* keyName, const uint8_t* plain, size_t plainLen,
            std::vector<uint8_t>* wrapped, HRESULT* hr) {
  *hr = S_OK;
  if (plain == nullptr || wrapped == nullptr) {
    *hr = E_INVALIDARG;
    return Status::kError;
  }
  if (plainLen > kMaxPlain) {
    fprintf(stderr, "gesher keywrap: cannot wrap %zu bytes (RSA-2048 OAEP-SHA256 takes %zu)\n",
            plainLen, kMaxPlain);
    *hr = E_INVALIDARG;
    return Status::kError;
  }
  Status status = EnsureKey(keyName, hr);
  if (status != Status::kReady) return status;
  const Api* api = LoadApi();
  NCRYPT_PROV_HANDLE provider = OpenProvider(api, hr);
  if (provider == 0) return Status::kNoProvider;
  NCRYPT_KEY_HANDLE key = OpenExistingKey(api, provider, keyName, &status, hr);
  if (key == 0) {
    api->FreeObject(provider);
    return status;
  }
  OaepPaddingInfo padding = Oaep();
  DWORD size = 0;
  SECURITY_STATUS result =
      api->Encrypt(key, const_cast<PBYTE>(plain), static_cast<DWORD>(plainLen), &padding, nullptr,
                   0, &size, 0x4 /* NCRYPT_PAD_OAEP_FLAG */);
  if (result == ERROR_SUCCESS) {
    wrapped->resize(size);
    result = api->Encrypt(key, const_cast<PBYTE>(plain), static_cast<DWORD>(plainLen), &padding,
                          wrapped->data(), size, &size, 0x4 /* NCRYPT_PAD_OAEP_FLAG */);
    wrapped->resize(size);
  }
  if (result != ERROR_SUCCESS) {
    Log("NCryptEncrypt", result);
    *hr = result;
    status = FromHr(result);
  }
  api->FreeObject(key);
  api->FreeObject(provider);
  return result == ERROR_SUCCESS ? Status::kReady : status;
}

Status Unwrap(const wchar_t* keyName, const uint8_t* wrapped, size_t wrappedLen,
              std::vector<uint8_t>* plain, HRESULT* hr) {
  *hr = S_OK;
  if (wrapped == nullptr || plain == nullptr) {
    *hr = E_INVALIDARG;
    return Status::kError;
  }
  const Api* api = LoadApi();
  if (api == nullptr) {
    *hr = E_NOINTERFACE;
    return Status::kError;
  }
  NCRYPT_PROV_HANDLE provider = OpenProvider(api, hr);
  if (provider == 0) return Status::kNoProvider;
  Status status = Status::kError;
  NCRYPT_KEY_HANDLE key = OpenExistingKey(api, provider, keyName, &status, hr);
  if (key == 0) {
    api->FreeObject(provider);
    return status;
  }
  OaepPaddingInfo padding = Oaep();
  DWORD size = 0;
  SECURITY_STATUS result =
      api->Decrypt(key, const_cast<PBYTE>(wrapped), static_cast<DWORD>(wrappedLen), &padding,
                   nullptr, 0, &size, 0x4 /* NCRYPT_PAD_OAEP_FLAG */);
  if (result == ERROR_SUCCESS) {
    plain->resize(size);
    result = api->Decrypt(key, const_cast<PBYTE>(wrapped), static_cast<DWORD>(wrappedLen),
                          &padding, plain->data(), size, &size, 0x4 /* NCRYPT_PAD_OAEP_FLAG */);
    plain->resize(size);
  }
  if (result != ERROR_SUCCESS) {
    Log("NCryptDecrypt", result);
    *hr = result;
    status = FromHr(result);
  }
  api->FreeObject(key);
  api->FreeObject(provider);
  return result == ERROR_SUCCESS ? Status::kReady : status;
}

Status DeleteKey(const wchar_t* keyName, HRESULT* hr) {
  *hr = S_OK;
  const Api* api = LoadApi();
  if (api == nullptr) {
    *hr = E_NOINTERFACE;
    return Status::kError;
  }
  NCRYPT_PROV_HANDLE provider = OpenProvider(api, hr);
  if (provider == 0) return Status::kNoProvider;
  NCRYPT_KEY_HANDLE key = 0;
  SECURITY_STATUS result = api->OpenKey(provider, &key, keyName, 0, 0);
  if (result != ERROR_SUCCESS) {
    *hr = result;
    api->FreeObject(provider);
    return FromHr(result);
  }
  result = api->DeleteKey(key, 0);
  api->FreeObject(key);
  api->FreeObject(provider);
  if (result != ERROR_SUCCESS) {
    Log("NCryptDeleteKey", result);
    *hr = result;
    return FromHr(result);
  }
  return Status::kReady;
}

}  // namespace gesher::devices::keywrap
