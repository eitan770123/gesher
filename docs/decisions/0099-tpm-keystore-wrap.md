# ADR 0099: TPM-wrapped AndroidKeyStore master key (phase 1 of ADR 0091 phase 3)

- Status: accepted (phase 1 implemented; phase 2 open)
- Date: 2026-12-04
- Context: ADR 0091 phase 3 ("Keystore: a real key-bound path"), ADR 0098
  (fingerprint is Class 2, "never a key"), the TPM keystore plan
  (`tpm-keystore-plan.md` in the known-bugs work).

## Problem

`AndroidKeyStore` (`app/java/com/gesher/app/AndroidKeyStore.java`) is a
provider inside the app's own process. Its keys live in
`.gesher-keystore` **unencrypted** (format GKS1): the Windows user's profile
is the only thing protecting them, nothing binds them to the hardware or to
the user's authentication, and the authorizations in the spec (user
authentication, StrongBox, attestation) are not enforced. There is no
KeyMint, no Gatekeeper, no keystore2 service.

The user asked for a STRONG fingerprint. A STRONG claim needs a key the
fingerprint actually unlocks. Phase 0 (known-bugs fix) made the honest
answer Class 2 and records real authentication times. This phase builds the
first half of the key-bound path: the keys at rest are encrypted under a
master key that only the TPM can unwrap.

## Decision

1. **One persistent RSA-2048 wrapping key per app, in the TPM.**
   `compat/devices/keywrap_win.{h,cc}` opens the Microsoft Platform Crypto
   Provider (the TPM) and creates `Gesher-KeyWrap-<package>` with
   `NCryptCreatePersistedKey`, decrypt-only, never exportable
   (`NCRYPT_EXPORT_POLICY_PROPERTY` 0). The private part never leaves the
   TPM. The key carries `NCRYPT_UI_POLICY_PROPERTY` with
   `NCRYPT_UI_PROTECT_KEY_FLAG`, so **every unwrap shows Windows' own
   consent prompt** (Hello PIN / fingerprint / face) — that prompt is the
   binding between the user authenticating and the key being released.
   The UI policy is set after finalizing (creation shows no prompt) and
   read back; a policy that did not stick is a clean failure, never a
   silent loss of the Hello binding.
2. **The Platform Crypto Provider, not the Passport KSP / KeyCredentialManager.**
   The Passport KSP holds Windows Hello keys behind WinRT async APIs
   (`KeyCredentialManager`, ADR 0091's research); the Platform Crypto
   Provider holds a plain persisted RSA key usable from synchronous native
   code, which is what the keystore's read path needs. KeyCredentialManager
   stays an option for phase 3 (attestation), not for wrapping.
3. **A random AES-256 master key, wrapped by the TPM key.**
   `KeystoreWrap` (`app/java/com/gesher/app/KeystoreWrap.java`) generates
   the master key with `SecureRandom`. It is wrapped with RSA-OAEP-SHA256
   (256 bytes) and stored in `.gesher-keystore.wrap` next to the keystore
   file (format GKW1: magic, length, blob). Unwrapping happens once per
   process and the plaintext master key is cached in memory; every later
   read in the same process needs no new prompt.
4. **GKS2: the GKS1 payload encrypted with AES-256-GCM.**
   A GKS2 file is magic `"GKS2"`, a 12-byte random nonce, then the
   ciphertext with its 16-byte tag. The plaintext is exactly the bytes a
   GKS1 file holds after its magic, so the existing entry parser runs on
   the decrypted payload with no change. A flipped bit anywhere fails
   authentication: the cipher throws, it never returns wrong plaintext.
5. **Backward compatible, one-way migration.** A GKS1 file reads as before.
   The first write after a master key exists writes GKS2. A GKS2 file is
   not readable by an old build.
6. **No software fallback, no downgrade.** If the provider does not open
   (no TPM), the answer is `kNoProvider` and the keystore keeps writing
   GKS1 — today's behavior. If a GKS2 file exists and its master key
   cannot be unwrapped (prompt canceled, TPM gone), the keys stay in
   memory and the file is **not** written back unencrypted. The wrapping
   key's hardware backing is verified after open and after creation
   (`NCRYPT_IMPL_TYPE_PROPERTY` must be `NCRYPT_IMPL_HARDWARE_FLAG`).
7. **No strength claim changes.** This phase protects keys at rest. It
   does not make the fingerprint STRONG: `AuthService` still answers
   Class 2, `operationId` requests are still refused, and
   `setUserAuthenticationRequired` is still not enforced. Those are phase 2
   (auth tokens, below). Claiming STRONG now would be the same lie phase 0
   removed.

## The JNI bridge

`com.gesher.server.WindowsKeyWrap` (`app/java/com/gesher/server/WindowsKeyWrap.java`,
`compat/devices/keywrap_jni.cc`): `status()` (provider opens: a TPM is
present; creates nothing, never prompts), `wrap(packageName, plain)`,
`unwrap(packageName, wrapped)`. Public, because the provider runs in app
processes, in another package. Registered by `register_gesher_devices`
(`devices_jni.cc`), so every process has the natives. `ncrypt.dll` is
loaded at run time (the winbio pattern); llvm-mingw's `ncrypt.h` was
verified to carry everything used here (`NCryptOpenStorageProvider`,
`NCryptCreatePersistedKey`, `NCryptEncrypt/Decrypt`, `NCryptSetProperty`,
`NCRYPT_UI_POLICY`, `MS_PLATFORM_KEY_STORAGE_PROVIDER`), so a future
change to link-time use is safe, but this phase does not depend on the
toolchain's header version.

## What this does not do (phase 2 and 3)

- **No auth tokens.** The unwrap prompt is Windows' consent dialog, not a
  Gesher-recorded authentication token. Phase 2 ties the release of a key
  that requires authentication to `AuthService.getLastAuthenticationTime`
  (which phase 0 already answers truthfully) and honours `operationId`;
  only then can a CryptoObject prompt succeed, and only then can the
  strength question be reopened.
- **No KeyMint, no Gatekeeper, no keystore2.** Key attestation stays
  self-signed; an app that checks attestation will see that.
- **No per-key authentication policy.** Every key in the store shares the
  one master key and the one unwrap prompt per process. Per-key
  `setUserAuthenticationRequired` enforcement is phase 2.
- **No recovery.** If the TPM key is deleted (or the machine is replaced),
  the wrapped master key is unrecoverable and the stored keys are lost.
  That is the point of hardware binding, and it must be told to the user
  before the first GKS2 write on a real machine.

## Verification

- `tests/biometrics/keywrap_windows_test.cc` (MSVC `cl`, CI): key-name
  sanitizing; `ncrypt.dll` loads; without a TPM every operation answers
  `kNoProvider` and nothing is created; with a TPM a scratch key wraps
  and unwraps 32 bytes, refuses 191 bytes, garbage does not unwrap,
  `EnsureKey` is idempotent, delete works.
- `tools/test_key_wrap_contracts.py` (host JVM, CI): the GKS2 format,
  tamper behavior, the wrap-file codec, master-key generation.
- Must still be verified on a real machine with a TPM: the consent prompt
  appears on unwrap (and only there), the key is really hardware-backed
  (the impl-type check), a clean reinstall migrates GKS1 → GKS2, and a
  canceled prompt leaves the keys in memory without writing GKS1 back.

## Consequences

- On a machine with a TPM and Windows Hello set up, an app's keys at rest
  are encrypted under a TPM-held key, released only after the user
  confirms with Hello. On a machine without a TPM, nothing changes.
- The first unwrap in a process prompts the user once; a canceled prompt
  means the app's keys are unavailable until the process restarts.
- `docs/system-features.md`: the hardware-keystore row now says the keys
  at rest are TPM-wrapped when a TPM is present; a TPM-backed KeyMint
  would still be needed for attestation.
