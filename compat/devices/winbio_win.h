// Copyright (C) 2026 The Gesher Authors
// SPDX-License-Identifier: Apache-2.0
// Gesher (devices track, ADR 0098): the PC's fingerprint reader through the
// Windows Biometric Framework, for com.gesher.server.WindowsFingerprint.
//
// The framework gives samples of the system pool only to the process whose
// window has focus. The verification therefore runs behind a prompt that this
// process (the system server) shows, owned by the requesting app's foreground
// window, as SystemUI shows BiometricPrompt on a phone. The app never reaches
// the reader. WinBioVerify matches the finger against the fingerprints enrolled
// for the signed-in Windows account; no PIN can satisfy it.
#pragma once

#include <windows.h>

namespace gesher::devices::fingerprint {

// The sealed Binder route owns this immutable SID for the process lifetime.
bool BindDesktop(PSID account);

// Availability, as WindowsFingerprintBackend.java.
constexpr int kAvailable = 0;
constexpr int kNoHardware = 1;
constexpr int kNotEnrolled = 2;

// Results, as WindowsFingerprintBackend.java; kFailed is not a user outcome.
constexpr int kVerified = 0;
constexpr int kUserCanceled = 1;
constexpr int kNegative = 2;
constexpr int kUseCredential = 3;
constexpr int kLockout = 4;
constexpr int kCanceled = 5;
constexpr int kNotForeground = 6;
constexpr int kFailed = -1;
// Next()'s event for a finger that did not match (the prompt keeps waiting).
constexpr int kEventFailedAttempt = 100;
// Fingers that may fail to match in one prompt before kLockout (AOSP's 5).
constexpr int kMaxFailedAttempts = 5;

// kAvailable, kNoHardware, kNotEnrolled, or -1 with *hr on failure.
int Availability(HRESULT* hr);

struct Prompt {
  bool (*live_child)(DWORD) = nullptr;  // protected system server only
  const wchar_t* title;        // the app's, never null ("" if none)
  const wchar_t* subtitle;     // may be null
  const wchar_t* description;  // may be null
  const wchar_t* negative;     // the app's negative button text, or null
  bool credential_allowed;     // offer "Use PIN" (Windows Hello) instead
};

enum class StartFailure { kNone, kNotForeground, kWindows };

struct Verification;

// Shows the prompt over `pid`'s foreground window and starts verifying. Null
// with *failure set when `pid` does not own the foreground window or Windows
// refused (*hr). The strings are copied.
Verification* Start(DWORD pid, const Prompt& prompt, StartFailure* failure, HRESULT* hr);

// Blocks for the next event: kEventFailedAttempt for each finger that did not
// match, then exactly one result. Not to be called again after a result.
int Next(Verification* v);

// Ends the prompt with kCanceled unless it already has a result. Any thread,
// idempotent, never after Release.
void Cancel(Verification* v);

// After Next returned a result: releases the caller and queues session closure.
// Any outstanding WinBio completions retain the context until they return.
// A failed close retains its uncertain context and disables new sessions until restart.
void Release(Verification* v);

}  // namespace gesher::devices::fingerprint
