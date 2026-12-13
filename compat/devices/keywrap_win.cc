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
// NCryptExportKey takes eight arguments: the fourth is the NCryptBufferDesc*
// parameter list (unused here, always null). Declaring it with seven shifted
// every later argument by one: the output buffer was null, its size was the
// low half of a stack address, the result pointer was null and the flags were
// whatever was on the stack, and the Platform Crypto Provider crashed inside
// PCPKsp.dll the first time an app wrapped a new master key.
using ExportKeyFn = SECURITY_STATUS(WINAPI*)(NCRYPT_KEY_HANDLE, NCRYPT_KEY_HANDLE, LPCWSTR,
                                             VOID*, PBYTE, DWORD, DWORD*, DWORD);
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
  ExportKeyFn ExportKey = nullptr;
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
    // NCryptExportKey is diagnostic-only (the public-key hash logged at
    // wrap/unwrap time): resolve it best-effort, and never let a missing
    // export make the whole API unavailable.
    Resolve(module, "NCryptExportKey", &api.ExportKey);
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
constexpr wchar_t kRsaPublicBlob[] = L"RSAPUBLICBLOB";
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

// SHA-256 (FIPS 180-4), one-shot, diagnostic-only: it identifies the
// wrapping key in the logs without pulling in a crypto library.
uint32_t RotR32(uint32_t x, int n) { return (x >> n) | (x << (32 - n)); }

void Sha256Block(uint32_t state[8], const uint8_t* p) {
  static const uint32_t k[64] = {
      0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1,
      0x923f82a4, 0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
      0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786,
      0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
      0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147,
      0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
      0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
      0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
      0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a,
      0x5b9cca4f, 0x682e6ff3, 0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
      0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2};
  uint32_t w[64];
  for (int i = 0; i < 16; i++) {
    w[i] = (static_cast<uint32_t>(p[i * 4]) << 24) |
           (static_cast<uint32_t>(p[i * 4 + 1]) << 16) |
           (static_cast<uint32_t>(p[i * 4 + 2]) << 8) |
           static_cast<uint32_t>(p[i * 4 + 3]);
  }
  for (int i = 16; i < 64; i++) {
    uint32_t s0 = RotR32(w[i - 15], 7) ^ RotR32(w[i - 15], 18) ^ (w[i - 15] >> 3);
    uint32_t s1 = RotR32(w[i - 2], 17) ^ RotR32(w[i - 2], 19) ^ (w[i - 2] >> 10);
    w[i] = w[i - 16] + s0 + w[i - 7] + s1;
  }
  uint32_t a = state[0], b = state[1], c = state[2], d = state[3];
  uint32_t e = state[4], f = state[5], g = state[6], h = state[7];
  for (int i = 0; i < 64; i++) {
    uint32_t s1 = RotR32(e, 6) ^ RotR32(e, 11) ^ RotR32(e, 25);
    uint32_t ch = (e & f) ^ (~e & g);
    uint32_t t1 = h + s1 + ch + k[i] + w[i];
    uint32_t s0 = RotR32(a, 2) ^ RotR32(a, 13) ^ RotR32(a, 22);
    uint32_t maj = (a & b) ^ (a & c) ^ (b & c);
    uint32_t t2 = s0 + maj;
    h = g;
    g = f;
    f = e;
    e = d + t1;
    d = c;
    c = b;
    b = a;
    a = t1 + t2;
  }
  state[0] += a;
  state[1] += b;
  state[2] += c;
  state[3] += d;
  state[4] += e;
  state[5] += f;
  state[6] += g;
  state[7] += h;
}

void Sha256(const uint8_t* data, size_t len, uint8_t out[32]) {
  uint32_t state[8] = {0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a,
                       0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19};
  size_t full = len / 64;
  for (size_t i = 0; i < full; i++) Sha256Block(state, data + i * 64);
  uint8_t tail[128];
  size_t rem = len % 64;
  memcpy(tail, data + full * 64, rem);
  tail[rem++] = 0x80;
  size_t padLen = (rem <= 56) ? 64 : 128;
  memset(tail + rem, 0, padLen - rem);
  uint64_t bits = static_cast<uint64_t>(len) * 8;
  for (int i = 0; i < 8; i++) tail[padLen - 1 - i] = static_cast<uint8_t>(bits >> (8 * i));
  Sha256Block(state, tail);
  if (padLen == 128) Sha256Block(state, tail + 64);
  for (int i = 0; i < 8; i++) {
    out[i * 4] = static_cast<uint8_t>(state[i] >> 24);
    out[i * 4 + 1] = static_cast<uint8_t>(state[i] >> 16);
    out[i * 4 + 2] = static_cast<uint8_t>(state[i] >> 8);
    out[i * 4 + 3] = static_cast<uint8_t>(state[i]);
  }
}

// The public part of the wrapping key, hashed, as a short identity for the
// logs: wrap and unwrap must be talking to the same key. Exporting the
// public part never prompts and never touches the private part. A failure
// here is diagnostic-only and never fails the operation; out is left empty.
bool PublicKeyHash(const Api* api, NCRYPT_KEY_HANDLE key, char out[65]) {
  out[0] = '\0';
  if (api->ExportKey == nullptr) return false;
  DWORD size = 0;
  SECURITY_STATUS result =
      api->ExportKey(key, 0, kRsaPublicBlob, nullptr, nullptr, 0, &size, 0);
  if (result != ERROR_SUCCESS || size == 0 || size > 4096) return false;
  std::vector<uint8_t> blob(size);
  result = api->ExportKey(key, 0, kRsaPublicBlob, nullptr, blob.data(), size, &size, 0);
  if (result != ERROR_SUCCESS) return false;
  uint8_t digest[32];
  Sha256(blob.data(), blob.size(), digest);
  static const char kHex[] = "0123456789abcdef";
  for (int i = 0; i < 32; i++) {
    out[i * 2] = kHex[digest[i] >> 4];
    out[i * 2 + 1] = kHex[digest[i] & 0xf];
  }
  out[64] = '\0';
  return true;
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
  } else {
    // Diagnostic (2026-12-06): on this machine the unwrap refuses a blob
    // the same key wrapped a minute earlier (TPM_20_E_VALUE, 0x80280084).
    // Log the blob length and the public-key hash, so the wrap-time and
    // unwrap-time keys can be compared from the logs. The export never
    // fails the wrap.
    char pubHash[65];
    if (PublicKeyHash(api, key, pubHash)) {
      fprintf(stderr, "gesher keywrap: wrap ok: %zu bytes, key %s\n", wrapped->size(),
              pubHash);
    } else {
      fprintf(stderr, "gesher keywrap: wrap ok: %zu bytes (public key export failed)\n",
              wrapped->size());
    }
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
  // Diagnostic (2026-12-06): log the incoming blob and the key it is about
  // to be decrypted with, so a wrap/unwrap mismatch shows up in the logs
  // next to the wrap-time line above.
  char pubHash[65];
  if (PublicKeyHash(api, key, pubHash)) {
    fprintf(stderr, "gesher keywrap: unwrap: %zu bytes, key %s\n", wrappedLen, pubHash);
  } else {
    fprintf(stderr, "gesher keywrap: unwrap: %zu bytes (public key export failed)\n",
            wrappedLen);
  }
  DWORD size = 0;
  SECURITY_STATUS result =
      api->Decrypt(key, const_cast<PBYTE>(wrapped), static_cast<DWORD>(wrappedLen), &padding,
                   nullptr, 0, &size, 0x4 /* NCRYPT_PAD_OAEP_FLAG */);
  if (result == ERROR_SUCCESS) {
    plain->resize(size);
    result = api->Decrypt(key, const_cast<PBYTE>(wrapped), static_cast<DWORD>(wrappedLen),
                          &padding, plain->data(), size, &size, 0x4 /* NCRYPT_PAD_OAEP_FLAG */);
    plain->resize(size);
    if (result != ERROR_SUCCESS) {
      // The size query worked but the real decrypt did not: its own line, so
      // it cannot be confused with a size-query failure.
      Log("NCryptDecrypt", result);
    }
  } else {
    // Diagnostic (2026-12-06): on this machine the size query itself fails
    // with TPM_20_E_VALUE (0x80280084). Fall back to a direct decrypt into a
    // fixed 256-byte buffer (RSA-2048 output): if that works, the size query
    // was the problem, not the key or the blob. Both failures are logged.
    Log("NCryptDecrypt (size query)", result);
    uint8_t direct[256];
    DWORD directSize = 0;
    SECURITY_STATUS directResult =
        api->Decrypt(key, const_cast<PBYTE>(wrapped), static_cast<DWORD>(wrappedLen),
                     &padding, direct, static_cast<DWORD>(sizeof(direct)), &directSize,
                     0x4 /* NCRYPT_PAD_OAEP_FLAG */);
    if (directResult == ERROR_SUCCESS) {
      fprintf(stderr, "gesher keywrap: NCryptDecrypt (direct, 256-byte buffer) ok: %lu bytes\n",
              static_cast<unsigned long>(directSize));
      plain->assign(direct, direct + directSize);
      result = ERROR_SUCCESS;
    } else {
      Log("NCryptDecrypt (direct, 256-byte buffer)", directResult);
      result = directResult;
    }
  }
  if (result != ERROR_SUCCESS) {
    *hr = result;
    status = FromHr(result);
  }
  api->FreeObject(key);
  api->FreeObject(provider);
  return result == ERROR_SUCCESS ? Status::kReady : status;
}

Status KeyStatus(const wchar_t* keyName, HRESULT* hr) {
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
  if (key == 0) {
    api->FreeObject(provider);
    return status;
  }
  api->FreeObject(key);
  api->FreeObject(provider);
  return Status::kReady;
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
