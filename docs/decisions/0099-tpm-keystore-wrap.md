# ADR 0099: TPM-wrapped AndroidKeyStore master key (phase 1 of ADR 0091 phase 3)

- Status: accepted (phases 1 and 2 implemented; phase 3 open)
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
   (below). Claiming STRONG now would be the same lie phase 0 removed.

## Phase 2: auth tokens (implemented)

Phase 2 is what makes the fingerprint STRONG, and only when the hardware
is really there. It has three parts, all gated on a TPM being present and
active — without one, nothing below changes and the sensor stays Class 2.

1. **`AuthService` records every confirmation as a token.**
   `mLastFingerprintToken` / `mLastCredentialToken` hold the latest
   confirmation of each kind (who, when, what it satisfies: the
   fingerprint token carries the strength at auth time, the credential
   token `DEVICE_CREDENTIAL`). `getLastAuthenticationTime` answers from
   the tokens: a token satisfies a request iff it used only authenticators
   among the requested ones (`(token & ~requested) == 0`) — so a WEAK
   token never answers a STRONG request, a credential token answers
   `STRONG | DEVICE_CREDENTIAL`, and a STRONG token answers a WEAK
   request. The channel is the existing `IAuthService` method, no new
   binder call: AOSP's AIDL is generated, and the timestamp is all the
   provider needs. `AuthService.now()` moved from `System.nanoTime()` (a
   per-JVM origin, meaningless across processes) to
   `SystemClock.elapsedRealtime()`, the same clock AOSP's
   `getLastAuthenticationTime` returns, so the keystore in the app process
   compares against the same clock.
2. **The keystore checks the token before releasing an auth-bound key.**
   (Corrected 2026-12-06 — see the correction section below: the release-time
   check was removed because it breaks real apps; the token check now lives
   only in `AuthGate`, kept for phase 3, and in `AuthService.start` for
   `operationId`. The rest of this item describes the gate as it was built
   and as `AuthGate` still implements it.)
   `AuthGate` (`app/java/com/gesher/app/AuthGate.java`, in the app
   process) asks the `auth` service for the last authentication time and
   applies the gate: the store must be TPM-wrapped (`isHardwareBacked`)
   and the token fresh — inside the validity window (`validitySeconds >
   0`, default 300 s, the same window `BiometricPrompt` uses) or, for a
   per-use key (`validitySeconds <= 0`), a strictly newer token than the
   one that authorized the last release. A failed lookup answers -1 and
   fails closed. `AndroidKeyStore` records the requirement from the spec
   (`KeyGenParameterSpec` / `KeyProtection`) using only the old API-23
   getters (`isUserAuthenticationRequired`,
   `getUserAuthenticationValidityDurationSeconds`): the API-30
   `UserAuthenticationParameters` type and
   `getUserAuthenticationParameters()` are not on this framework's compile
   class path (run 11), so the authenticator type an app asked for with
   `setUserAuthenticationParameters(...)` cannot be seen here. Every
   auth-bound key therefore defaults to `STRONG | DEVICE_CREDENTIAL`.
   Documented weakening (run-11 fix): a spec that asked for
   BIOMETRIC_STRONG only is honored as STRONG-or-device-credential — a
   device-credential authentication can release a key the app meant for
   biometrics only. The validity window is preserved (AOSP keeps the old
   getter in sync with the parameters), only the authenticator-type
   distinction is lost. Restoring it needs the API-30 symbols on the
   framework's compile class path, or a phase-3 KeyMint. The requirement
   is persisted in a trailing auth table after the entries in the GKS body (nothing written when no key
   needs authentication, so old files stay byte-identical; a corrupt
   table — or a corrupt entry section — drops the whole read, so an
   auth-bound key is never released without its requirement). Certificates
   are public and never gated; `KeyPairGeneratorSpec` has no auth API, so
   a generated pair carries no requirement. A CryptoObject prompt is
   approved only when a token already exists: with a software provider
   `getKey` is the release point and there is no use-time hook, so the
   supported flow is authenticate first (plain BiometricPrompt), then
   `getKey` and use. The single-prompt CryptoObject flow of a phone cannot
   work securely here; true operation binding needs phase 3 (KeyMint /
   keystore2).
3. **Strength rises only when both gates hold.** `FINGERPRINT_STRENGTH`
   became the instance method `fingerprintStrength()`: `BIOMETRIC_STRONG`
   iff `Host.isTpmAvailable()` (the TPM key is present, checked by
   `WindowsKeyWrap.status()`), else `BIOMETRIC_WEAK`. `start()` approves
   an `operationId` request only with a fresh operation token (TPM
   available and a token for the request's authenticators within
   `OPERATION_TOKEN_FRESH_MS` = 60 s); otherwise it refuses with
   `HW_UNAVAILABLE` and the current prompt keeps running. The same rule
   applies to the credential path in `unavailable()`. Without a TPM or
   without Hello, the sensor reports Class 2 and `operationId` is refused
   — a clean failure, never a false STRONG claim.

## Phase 2 correction: no auth check at getKey/getEntry (2026-12-06)

Phase 2 as shipped in v0.2.0 checked the token at release time:
`AndroidKeyStore.Spi.engineGetKey`/`engineGetEntry` refused an auth-bound
key without a fresh token from a TPM-wrapped store. That deviates from real
Android: AOSP's `AndroidKeyStoreSpi` returns the key at `getKey` and
enforces user authentication at Cipher/Signature/Mac init (operation time),
throwing `UserNotAuthenticatedException` there. Real apps rely on it:
Discount (`com.ideomobile.discount`) reads its saved password with
`KeyStore.getKey` when its settings screen opens, without showing a
`BiometricPrompt` first — so no fresh token exists and the key was refused
every time, which is exactly the "Discount Touch turns itself off" fault
seen on 0.2.0 (the TPM wrap itself worked; the refusal was the gate).

The fix removes the release-time check: `engineGetKey` and `engineGetEntry`
return the key/entry directly, like AOSP. What stays:

- The requirement is still recorded from the spec/`KeyProtection` and
  persisted in the auth table (phase 3 needs it).
- Keys at rest are still encrypted: GKS2 under the TPM-wrapped master key
  is unchanged — the file on disk is still only readable after a Hello
  unwrap, once per process.
- The login CryptoObject flow is still gated: `AuthService.start` approves
  an `operationId` only with a fresh operation token (60 s). `AuthGate`
  itself is kept, logic unchanged, for phase 3 use-time enforcement, and
  its logic is covered by direct contract tests
  (`KeystoreAuthContracts.gateLogic`).

The honest trade-off: until phase 3, an auth-bound key handed to its own
app at `getKey` can be used by that app's process without a fresh
authentication — the software provider has no use-time hook. That is the
same exposure AOSP accepts for a software keystore, and it is bounded by
the process: only the app that owns the keystore file gets the key, and
the file itself stays TPM-encrypted at rest. Per-use/per-operation
enforcement still needs phase 3 (KeyMint/keystore2). The
`docs/decisions/0091-biometric-and-device-credential-via-windows-hello.md`
sentence "`AndroidKeyStore` enforces `setUserAuthenticationRequired`
through `AuthGate`" is now stale and should be corrected with the same
wording when that ADR is next touched.

## Orphaned-store reset (2026-12-06)

Seen on a real machine (Discount, 2026-12-06): the TPM wrapping key
`Gesher-KeyWrap-com.ideomobile.discount` was gone — the wrap had succeeded
at 03:59:53 and the key was missing at 13:08, with no Gesher call that
could have deleted it — while the GKS2 store file and the wrap file were
still on disk. The store then failed every load (`unwrap failed: status 2`,
`NTE_BAD_KEYSET`) and refused every write ("the TPM key is unavailable"),
so the app could never store a key again: stranded forever, with no
recovery path.

The store now self-heals, but only on the one failure that proves the keys
are already unrecoverable: the GKS2 payload cannot be unwrapped **and**
`WindowsKeyWrap.keyStatus()` answers `NO_KEY` (the provider opens, the key
by that name does not exist). Then, at load, the orphaned wrap file and the
GKS2 store file are deleted and the store loads empty; the next write
creates a fresh master key and a fresh GKS2 file. What is lost: the stored
keys — they were already unreadable, deleting the files loses nothing that
could be recovered. What survives: everything else (the app's data, its
other files); the next Touch enable stores a fresh key and works.

What does **not** reset: any other unwrap failure — a canceled Hello
prompt, a transient TPM error, a provider that does not open, a key that
exists but is not hardware-backed, a corrupt wrap file or a decrypt
failure. Those keep failing closed with the file intact, exactly as
before, because the keys may still be recoverable. And a write still
refuses to fall back to GKS1 when the last computation found the key
missing, so a reset that could not delete its files never silently drops
the hardware protection.

A second, different failure appeared the same day on a fresh Discount
install (2026-12-06, 13:23–13:24): the wrap **succeeded** (a new TPM key
was created), but the unwrap one minute later failed with
`NCryptDecrypt failed: 0x80280084` (`TPM_20_E_VALUE` — the TPM's OAEP
padding/size check), status 5. The key was found this time — no `kNoKey` —
so the orphaned-store reset deliberately does **not** trigger on it, and
no unwrap has ever succeeded on this machine. The keywrap layer now logs
what is needed to tell the causes apart: at wrap time the wrapped blob's
length and the SHA-256 of the exported public key; at unwrap time the
incoming blob's length and the same public-key hash, so the two keys can
be compared from the logs; and the decrypt size query is logged
separately from the real decrypt, with a direct-decrypt fallback into a
fixed 256-byte buffer when the size query fails, which also tests whether
the Platform Crypto Provider's size query is itself the problem.

`keyStatus()` is the new native: it opens the existing key and answers its
status, without creating anything and without prompting (it reuses
`OpenExistingKey`, so a missing key stays silent in the log). The
diagnostics added with it — `AuthService.canAuthenticate`,
`fingerprintStatus` and `start()` log the question and the answer, and
`AuthServiceHost.isTpmAvailable()` logs the TPM answer the one time it is
computed — are there because Bit hides its fingerprint option with no
trace at all: the next log read must show whether the app asked, what the
strength and the reader state were, and what the answer was.

## The JNI bridge

`com.gesher.server.WindowsKeyWrap` (`app/java/com/gesher/server/WindowsKeyWrap.java`,
`compat/devices/keywrap_jni.cc`): `status()` (provider opens: a TPM is
present; creates nothing, never prompts), `wrap(packageName, plain)`,
`unwrap(packageName, wrapped)`, `keyStatus(packageName)` (the wrapping key's
status, without creating it and without prompting — the orphaned-store
reset's trigger, 2026-12-06). Public, because the provider runs in app
processes, in another package. Registered by `register_gesher_devices`
(`devices_jni.cc`), so every process has the natives. `ncrypt.dll` is
loaded at run time (the winbio pattern); llvm-mingw's `ncrypt.h` was
verified to carry everything used here (`NCryptOpenStorageProvider`,
`NCryptCreatePersistedKey`, `NCryptEncrypt/Decrypt`, `NCryptSetProperty`,
`NCRYPT_UI_POLICY`, `MS_PLATFORM_KEY_STORAGE_PROVIDER`), so a future
change to link-time use is safe, but this phase does not depend on the
toolchain's header version.

## What this does not do (phase 3)

- **No KeyMint, no Gatekeeper, no keystore2.** Key attestation stays
  self-signed; an app that checks attestation will see that. The
  CryptoObject flow is authenticate-first (above): a single prompt that
  both authenticates and unlocks the key cannot work securely with a
  software provider, because `getKey` is the release point and there is
  no use-time hook. True operation binding, and externally verifiable
  attestation, need phase 3.
- **No recovery of the keys.** If the TPM key is deleted (or the machine is
  replaced), the wrapped master key is unrecoverable and the stored keys
  are lost. That is the point of hardware binding, and it must be told to
  the user before the first GKS2 write on a real machine. What the
  orphaned-store reset (2026-12-06) adds is recovery of the *store*: when
  the key is definitively gone, the unreadable files are deleted and the
  store restarts empty, so the app can store fresh keys again instead of
  staying stranded forever.

## Verification

- `tests/biometrics/keywrap_windows_test.cc` (MSVC `cl`, CI): key-name
  sanitizing; `ncrypt.dll` loads; without a TPM every operation answers
  `kNoProvider` and nothing is created; with a TPM a scratch key wraps
  and unwraps 32 bytes, refuses 191 bytes, garbage does not unwrap,
  `EnsureKey` is idempotent, delete works.
- `tools/test_key_wrap_contracts.py` (host JVM, CI): the GKS2 format,
  tamper behavior, the wrap-file codec, master-key generation.
- Phase 2: `tools/test_keystore_auth_tokens.py` (host JVM, CI, in
  `artifact-preflight` next to `test_auth_service_contracts.py`): the
  spec's requirement being recorded, getKey/getEntry releasing an
  auth-required key without a token (AOSP parity, release-time correction
  2026-12-06), `AuthGate`'s own logic tested directly (the two gates —
  TPM-wrapped store, fresh token — the validity window and per-use
  consumption), KeyProtection imports, key pairs, and the auth table's
  persistence, legacy files and corrupt tables. `tests/biometrics/AuthServiceContracts.java.in` gained
  the `tokens()` tests: Class 2 without a TPM, STRONG with one,
  `operationId` refused without a token and approved with one, the same
  rule for the credential path.
- Must still be verified on a real machine with a TPM: the consent prompt
  appears on unwrap (and only there), the key is really hardware-backed
  (the impl-type check), a clean reinstall migrates GKS1 → GKS2, and a
  canceled prompt leaves the keys in memory without writing GKS1 back.
  And for the orphaned-store reset (2026-12-06): with a GKS2 store on disk,
  delete the app's TPM wrapping key (the native `DeleteKey`, test-only) and
  relaunch the app — the store must reset to empty, the next stored key
  must write a fresh GKS2, and no GKS1 fallback may appear; a canceled
  prompt or a disabled TPM must still fail closed with the file intact.
  And for phase 2: a real fingerprint match approves a CryptoObject
  `operationId`, a canceled prompt does not, and Bit offers the fingerprint
  only when the TPM path is live. (Before the 2026-12-06 correction this
  paragraph also said a fingerprint match "releases an auth-bound key" —
  release is no longer gated, so that is no longer the check.)

## Consequences

- On a machine with a TPM and Windows Hello set up, an app's keys at rest
  are encrypted under a TPM-held key, released only after the user
  confirms with Hello. On a machine without a TPM, nothing changes.
- The first unwrap in a process prompts the user once; a canceled prompt
  means the app's keys are unavailable until the process restarts.
- Phase 2: on a machine with a TPM, the fingerprint is reported
  `BIOMETRIC_STRONG`. An auth-bound key is released at `getKey`/`getEntry`
  without a token, like AOSP (release-time correction 2026-12-06); the
  requirement is recorded and enforced at CryptoObject time
  (`AuthService.start`, fresh operation token) and, per use, in phase 3.
  Without a TPM the sensor stays Class 2. An auth-bound key made on a TPM
  machine is not usable on a machine without one, and a key made before
  phase 2 carries no requirement and keeps working as before.
- `docs/system-features.md`: the hardware-keystore row now says the keys
  at rest are TPM-wrapped when a TPM is present; a TPM-backed KeyMint
  would still be needed for attestation.

## Amendment 2026-12-07: CryptoObject prompts run, keystore operations exist

The fresh-operation-token rule above (decision 3, and "The login CryptoObject
flow is still gated") is withdrawn. It could never be met by a real app, for
two reasons found with Bank Discount's fingerprint login:

- `CryptoObject.getOpId()` calls
  `AndroidKeyStoreProvider.getKeyStoreOperationHandle`, which throws
  `IllegalArgumentException` unless the Cipher, Signature or Mac's current SPI
  is a `KeyStoreCryptoOperation`. Gesher's keys were plain keys used by
  Conscrypt's SPIs, so every `authenticate(crypto, ...)` threw inside the app
  before any service was called.
- An app that logs in with a CryptoObject does not show a plain prompt first,
  so no fresh token existed and the request was refused.

Now:

- `AndroidKeyStore` hands its keys to the app as `StoreKey`s (a
  `SecretKeySpec` subclass, and private-key wrappers that are `RSAKey` or
  `ECKey` like AOSP's), and keeps the plain keys in the store.
- `AndroidKeyStoreOps` is a second provider, first in the list and named
  "AndroidKeyStoreBCWorkaround" as AOSP's. It has a Cipher, Signature and Mac
  service for whatever another provider has, supporting `StoreKey`s only, so
  JCA's delayed provider selection picks it for the store's keys and skips it
  for every other key. Its SPIs run the other providers' implementation on the
  plain key and are `KeyStoreCryptoOperation`s with a random non-zero handle
  per init.
- `AuthService.start` prompts for an `operationId` request like any other; the
  match is recorded as a token as before.
- The `fingerprint` service (`FingerprintService`, `IFingerprintService`)
  serves `FingerprintManager`: hardware and enrollment queries, and
  `authenticate`/`cancelAuthentication` through the same WinBio prompt. The app
  shows its own dialog with this API, so the prompt waits 400 ms for it and
  goes over it, and the prompt returns over the app's windows if one of them
  takes the foreground.

Use-time enforcement (a key usable only with an auth token) is still phase 3.
