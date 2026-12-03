# 0098: The PC's fingerprint reader as a Class 2 sensor through the Windows Biometric Framework (auth track)

Status: proposed. Implemented on `feat/winbio-fingerprint`; the scope question at the end
(question 1 of #339) is for the maintainer.

Correction: the first implementation reported the sensor as `BIOMETRIC_STRONG` (AuthService's
`FINGERPRINT_STRENGTH`) and confirmed keystore-bound requests, against this record's
"One sensor, Class 2" and "Never a key". The fix lowers the strength to `BIOMETRIC_WEAK`
and refuses `operationId` requests with `HW_UNAVAILABLE`, so the code answers what this
record decided; `getLastAuthenticationTime` now records real confirmations (phase 3's
bookkeeping). `docs/system-features.md` already said Class 2, never Class 3 — it was the
code that disagreed, not the docs.

## Context

ADR 0091 keeps Windows Hello's `UserConsentVerifier` to `DEVICE_CREDENTIAL`: its result
says only that the signed-in user confirmed, by PIN or by a biometric it does not name,
so it cannot honestly be reported as `AUTHENTICATION_RESULT_TYPE_BIOMETRIC`. #339 asked
which signal would justify `BIOMETRIC_WEAK`, naming WinBio attribution. This record
answers with that signal.

The Windows Biometric Framework's `WinBioVerify` on the fingerprint system pool matches a
finger against the fingerprints enrolled for a given Windows identity. Its success is a
fingerprint match, never a PIN. That is exactly what Android's Class 2 (WEAK) fingerprint
authenticator reports. It binds no key, so it is not Class 3 (STRONG).

## Observed on Windows 11 (Synaptics FS7606, three enrolled fingers)

PowerShell probes (WinBio through P/Invoke, no Gesher code):

1. `WinBioEnumBiometricUnits(WINBIO_TYPE_FINGERPRINT)` lists the reader;
   `WinBioOpenSession(system pool)` succeeds unelevated; `WinBioEnumEnrollments` for the
   user's SID counts three fingers.
2. `WinBioVerify` for the user's SID: an enrolled finger returns a match (about 2 s), and
   a finger that is not enrolled returns `WINBIO_E_NO_MATCH` (0.7 s).
3. **Focus.** A process without a focused window blocks in `WinBioVerify` (10 s, no
   sample, a finger on the reader); `WinBioCancel` from another thread ends it with
   `WINBIO_E_CANCELED`. `WinBioAcquireFocus` is documented for Local System only.
4. **Cross-process owner.** A process (hidden console, as the system server) shows a
   dialog owned by another process's foreground window; the dialog takes focus and
   `WinBioVerify` matches. This is the design below.

## Decision

- **The system server shows the prompt**, as SystemUI does on a phone: a host dialog in
  the `host_dialog_theme.h` style, owned by the requesting app's foreground window
  (the same `ForegroundWindowOf` rule as ADR 0091), so this process has the framework's
  focus. The app never reaches the reader and cannot report a match itself.
- **One sensor, Class 2.** `AuthService` answers PreAuthInfo's statuses for it:
  `BIOMETRIC_WEAK` succeeds when a finger is enrolled; `BIOMETRIC_STRONG` finds it of
  insufficient strength (`NO_HARDWARE`, as AOSP); no finger is `NONE_ENROLLED`; the
  fingerprint `BiometricManager.Strings`.
- **The prompt**: the app's title, subtitle and description; its negative button
  (`onDialogDismissed(DISMISSED_REASON_NEGATIVE)`), or "Cancel" (`USER_CANCELED`) when the
  device credential is allowed, with "Use PIN", which continues the same session through
  ADR 0091's Windows Hello confirmation (`AUTHENTICATION_RESULT_TYPE_DEVICE_CREDENTIAL`).
  Each finger that does not match is `onAuthenticationFailed()`; after five, the prompt
  ends with `BIOMETRIC_ERROR_LOCKOUT` and the reader stays locked for 30 s (AOSP's timed
  lockout). A match is `AUTHENTICATION_RESULT_TYPE_BIOMETRIC`.
- **Never a key.** A request with an operation id (a `CryptoObject`) is not confirmed by
  the reader; `getAuthenticatorIds` stays empty, so no auth-bound key depends on it.
- `android.hardware.fingerprint` is declared when the framework lists a reader, enrolled
  or not (docs/system-features.md).
- `winbio.dll` is loaded at run time; without it, or without a reader, nothing changes.

## Validation

- `tools/test_auth_service_contracts.py`: 138 checks, 39 of them for the reader, with an
  isolated test double (production passes `WindowsFingerprint.create()`).
- `tools/i18n/generate.py` and `check.py --check` for the prompt's texts.
- Not yet: a build of `winbio_win.cc`/`winbio_jni.cc` with llvm-mingw, and an APK through
  BiometricPrompt on Windows/ART with a reader.

## Question for the maintainer

1. (#339, question 1) Is a `WinBioVerify` fingerprint match of the signed-in Windows
   user accepted as the signal for a Class 2 sensor?
