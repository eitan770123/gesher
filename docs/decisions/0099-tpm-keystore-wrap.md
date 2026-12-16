# ADR 0099: TPM-wrapped AndroidKeyStore master key (phase 1 of ADR 0091 phase 3)

- Status: partial implementation; per-operation authentication remains unavailable
- Date: 2026-12-04
- Context: ADR 0091 phase 3 ("Keystore: a real key-bound path"), ADR 0098
  (fingerprint is Class 2, "never a key"), the TPM keystore plan
  (`tpm-keystore-plan.md` in the known-bugs work).

## Current enforced boundary

Wrapping the store protects its bytes at rest; it does not authorize each use of
the individual software keys. Keys requiring authentication are refused at
generation and import, and both `BiometricPrompt` and `FingerprintManager`
refuse nonzero `operationId` requests without opening a verifier. TPM presence
does not promote the fingerprint reader to `BIOMETRIC_STRONG`, including in
legacy success callbacks or recorded authentication times.

The wrapping bridge requests a Windows key UI policy, but accepts a provider
that returns `NTE_NOT_SUPPORTED` for that policy. Such a provider can unwrap
without a consent window. Neither a Hello prompt nor authentication for each
Android key operation is guaranteed by wrapping; the earlier UI-policy claims
below do not establish either property.

The phase-2 descriptions and later CryptoObject amendment below are historical
design notes, not implemented security guarantees. They are superseded by this
boundary until a reviewed implementation can enforce each key operation. Host
contract tests validate refusal; they do not establish WinBio hardware quality,
Windows cancellation behavior or a hardware-backed authorization protocol.

The implemented envelope is `GKSE`, outside the serialized store's `GKS1` through
`GKS5` formats; its wrapped master key is stored separately as `GKW1`. The early
`GKS2` envelope name below is historical. An unavailable unwrap, including a
`NO_KEY` result under the current Windows identity, preserves the store, wrapped
master key and recovery files. It never automatically resets them or rewrites
the encrypted store as plaintext.

Loading or querying hardware metadata never creates a replacement master key.
Only a writer holding the shared store lock may initialize wrapping for an
ordinary plaintext or new store, after ruling out protected or ambiguous
existing data and a wrapping recovery temporary. Publishing a new `GKW1` uses
exclusive temporary creation, flushes the bytes, and refuses to replace any
active candidate. A missing active sidecar therefore cannot overwrite the
only surviving `.gesher-keystore.wrap.tmp` during a read.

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
   TPM. The bridge requests `NCRYPT_UI_POLICY_PROPERTY` with
   `NCRYPT_UI_PROTECT_KEY_FLAG` after finalizing and reads it back when
   supported. `NTE_NOT_SUPPORTED` is accepted, so wrapping provides no
   guarantee of a consent prompt or a Hello binding. Other policy-setting
   failures are returned to the caller.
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
   authentication-required keys are refused at generation and import. The
   phase-2 design below does not implement per-operation authorization.

## Phase 2: auth tokens (superseded design)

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

## Missing wrapping keys: preserve the store (2026-12-14)

Seen on a real machine (Discount, 2026-12-06): the TPM wrapping key
`Gesher-KeyWrap-com.ideomobile.discount` was reported missing — the wrap had succeeded
at 03:59:53 and the key was missing at 13:08, with no Gesher call that
could have deleted it — while the GKS2 store file and the wrap file were
still on disk. The store then failed every load (`unwrap failed: status 2`,
`NTE_BAD_KEYSET`) and refused every write ("the TPM key is unavailable"),
so the app could not store another key. The 2026-12-06 implementation
responded to `NO_KEY` by deleting the store and wrap file and starting empty.
That reset is removed: key lookup is scoped to the current Windows identity,
and a missing key under that identity does not prove that the original key is
unrecoverable.

An unavailable master key now fails the load as an I/O error, preserving both
files without quarantining them. Writes and alias deletion fail while the
master key is unavailable. The process-shared writer lock still protects the
read and publication, but recovery-file cleanup runs only after the current
store was read successfully. A later successful unwrap can recover the
original entries and resume ordinary updates. No automatic identity migration
or key-recovery protocol is introduced here.

The same preservation applies to canceled consent, transient provider errors,
an unavailable provider and unreadable wrap files. A store previously read as
`GKSE` is never silently rewritten without wrapping.

A second, different failure appeared the same day on a fresh Discount
install (2026-12-06, 13:23–13:24): the wrap **succeeded** (a new TPM key
was created), but the unwrap one minute later failed with
`NCryptDecrypt failed: 0x80280084` (`TPM_20_E_VALUE` — the TPM's OAEP
padding/size check), status 5. The key was found this time — no `kNoKey` —
and the historical reset did not trigger. No successful unwrap was reported
on that machine. The keywrap layer logs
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
status under the current Windows identity, without creating it or prompting;
its answer never authorizes deletion of the store). Public, because the provider runs in app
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
- **No automatic recovery of a lost wrapping key.** If the original TPM key
  is permanently deleted or its machine is unavailable, this implementation
  cannot reconstruct it. A failed lookup under a different identity does not
  establish permanent loss. The original files remain intact, writes fail,
  and a later successful unwrap can restore access. The protected-runtime
  `GKP1` migration on `main` needs separate, coordinated integration before
  this branch's `GKSE` data can cross that identity boundary.

## Verification

- `tools/test_key_wrap_contracts.py` runs the production GKSE codec on a host JVM
  with temporary test keys. It checks authenticated encryption, malformed input
  and the wrap-file format without using a hardware provider.
- `tools/test_confirm_device_credential.py` checks the credential confirmation
  lifecycle with a test backend. It cannot establish biometric strength.
- `tests/biometrics/keywrap_windows_test.cc` exercises the native Windows
  boundary: key names, loading `ncrypt.dll`, provider availability and refusal
  without a TPM. Its scratch-key round trip runs only when a TPM is actually
  available; a skipped round trip is not evidence of successful hardware use.
- `tools/test_android_keystore.py` runs the production store's contracts in
  `tests/keystore/com/gesher/app/AndroidKeyStoreContractTest.java`, including
  real serialization, AES-GCM envelopes, read/write failures, exact preservation
  of the store, wrap and recovery files, and recovery after a later successful
  unwrap. Native unwrap outcomes are supplied at the host-test boundary;
  these tests do not perform a Windows identity transition or use a TPM.
- `tools/test_auth_service_contracts.py` validates the production Java services
  with platform-boundary doubles. Nonzero CryptoObject operation IDs remain
  refused, and TPM availability does not promote the reader to STRONG.
- `tests/biometrics/winbio_timer_windows_test.cc` and
  `tests/biometrics/winbio_lifecycle_windows_test.cc` exercise the production
  native prompt and operation ownership on Windows with controlled WinBio
  results. They do not establish actual reader quality or a successful
  hardware fingerprint match.
- A real TPM and the original Windows identity are still required to validate
  hardware wrapping, consent behavior and subsequent unwrap. An unavailable
  provider or a different identity must preserve the stored bytes. Integration
  with `main`'s protected-runtime identity and `GKP1` store requires its own
  migration validation; the host fixtures do not establish that compatibility.

## Consequences

- A supported TPM provider can protect the serialized software keys at rest.
  The unwrapped master is cached in the app process; neither it nor the
  individual software key operations become hardware-bound authentication.
- Consent UI depends on the provider. A canceled or unavailable unwrap leaves
  the original store and recovery bytes intact, and fails the current load.
- The fingerprint remains Class 2 regardless of TPM presence. Auth-bound keys
  and nonzero operation IDs remain unsupported and are refused.
- The protected-runtime `GKP1` storage and Windows identity in current `main`
  still require a coordinated migration. This branch's storage format cannot
  be substituted for those protections by resolving merge markers alone.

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
