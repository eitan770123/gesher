// Copyright (C) 2026 The Gesher Authors
// SPDX-License-Identifier: Apache-2.0
// Windows prompt contracts: production PromptProc, Close and control/resource
// ownership, with SetTimer success/failure supplied at compile time. The fixture
// creates hidden real dialogs and delivers WM_TIMER itself; it does not exercise
// Windows timer scheduling, WinBio, verification threads, Next or Release.

#include <windows.h>
#include <stdio.h>

#include <vector>

namespace timer_fixture {

struct TimerCall {
  UINT_PTR id;
  UINT delay;
};

std::vector<TimerCall> calls;
UINT_PTR failed_timer = 0;
bool animations = true;

UINT_PTR WINAPI SetTimer(HWND, UINT_PTR id, UINT delay, TIMERPROC) {
  calls.push_back({id, delay});
  if (id == failed_timer) {
    SetLastError(ERROR_NOT_ENOUGH_MEMORY);
    return 0;
  }
  return id;
}

// Keep the animation cases independent of the Windows runner's preferences.
// Other settings use the real read-only Windows query.
BOOL WINAPI SystemParametersInfoW(UINT action, UINT parameter, PVOID value, UINT flags) {
  if (action == SPI_GETCLIENTAREAANIMATION) {
    *static_cast<BOOL*>(value) = animations ? TRUE : FALSE;
    return TRUE;
  }
  if (action == SPI_GETHIGHCONTRAST) {
    static_cast<HIGHCONTRASTW*>(value)->dwFlags = 0;
    return TRUE;
  }
  return ::SystemParametersInfoW(action, parameter, value, flags);
}

}  // namespace timer_fixture

// No alternate prompt implementation: compile the production translation unit
// with only these declared presentation boundaries replaced in this executable.
#define SetTimer timer_fixture::SetTimer
#define SystemParametersInfoW timer_fixture::SystemParametersInfoW
#include "../../compat/devices/winbio_win.cc"
#undef SystemParametersInfoW
#undef SetTimer

namespace {

using namespace gesher::devices::fingerprint;

int checks = 0;
int failures = 0;

void Check(bool ok, const char* message) {
  ++checks;
  if (!ok) ++failures;
  printf("%s %s\n", ok ? "PASS" : "FAIL", message);
}

void Reset(UINT_PTR failed_timer = 0, bool animations = true) {
  timer_fixture::calls.clear();
  timer_fixture::failed_timer = failed_timer;
  timer_fixture::animations = animations;
}

bool RequestedTimer(UINT_PTR id, UINT delay) {
  for (const auto& call : timer_fixture::calls) {
    if (call.id == id && call.delay == delay) return true;
  }
  return false;
}

HWND CreatePrompt(Verification* v, bool expected_ready = true) {
  alignas(DWORD) WORD buffer[64] = {};
  auto* tmpl = reinterpret_cast<DLGTEMPLATE*>(buffer);
  tmpl->style = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME | DS_SETFONT;
  tmpl->cx = 200;
  tmpl->cy = 168;
  WORD* at = reinterpret_cast<WORD*>(tmpl + 1);
  *at++ = 0;  // no menu
  *at++ = 0;  // default dialog class
  *at++ = 0;  // empty caption
  *at++ = 9;  // font point size
  for (wchar_t ch : L"Segoe UI") *at++ = static_cast<WORD>(ch);
  v->title = L"Timer lifecycle fixture";
  v->credential_allowed = true;
  HWND dialog = CreateDialogIndirectParamW(GetModuleHandleW(nullptr), tmpl, nullptr, PromptProc,
                                          reinterpret_cast<LPARAM>(v));
  Check(dialog != nullptr, "production prompt creates its native dialog");
  if (dialog == nullptr) return nullptr;
  Check(v->controls_ok == expected_ready,
        expected_ready ? "production initialization creates its controls and owner watcher"
                       : "failed owner watcher marks production initialization incomplete");
  if (!v->controls_ok && expected_ready) {
    DestroyWindow(dialog);
    return nullptr;
  }
  return dialog;
}

void DisposePrompt(HWND dialog) {
  if (IsWindow(dialog)) DestroyWindow(dialog);
  // Production WM_DESTROY posts WM_QUIT. Each test owns its own hidden dialog.
  MSG message;
  while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {
  }
}

void CheckClosed(HWND dialog, const Verification& v, const char* message) {
  Check(!IsWindow(dialog), message);
  Check(v.title_font == nullptr && v.glyph_font == nullptr && v.theme.surface == nullptr &&
            v.theme.input == nullptr,
        "production WM_DESTROY releases its fonts and theme brushes");
}

void FadeIn(HWND dialog, Verification* v) {
  for (int i = 0; i < 10 && v->alpha < 255; ++i) {
    SendMessageW(dialog, WM_TIMER, kTimerFadeIn, 0);
  }
  Check(v->alpha == 255, "successful fade-in reaches full opacity");
}

void FailedFadeIn() {
  Reset(kTimerFadeIn);
  Verification v;
  HWND dialog = CreatePrompt(&v);
  if (dialog == nullptr) return;
  Check(v.animate && RequestedTimer(kTimerFadeIn, kFrameMs),
        "the failed fade-in exercises the animated production path");
  BYTE alpha = 0;
  DWORD flags = 0;
  Check(GetLayeredWindowAttributes(dialog, nullptr, &alpha, &flags) != FALSE &&
            (flags & LWA_ALPHA) != 0 && alpha == 255 && v.alpha == 255,
        "a failed fade-in timer leaves the prompt fully opaque");
  Check(IsWindow(dialog), "a failed fade-in keeps the waiting prompt available");
  SendMessageW(dialog, kMsgDone, kCanceled, 0);
  CheckClosed(dialog, v, "a canceled result still closes without a hold timer");
  Check(!RequestedTimer(kTimerHold, kHoldVerifiedMs) &&
            !RequestedTimer(kTimerHold, kHoldLockoutMs),
        "a canceled result does not wait for an animation timer");
  DisposePrompt(dialog);
}

void FailedOwnerTimer() {
  Reset(kTimerOwner);
  Verification v;
  HWND dialog = CreatePrompt(&v, false);
  if (dialog == nullptr) return;
  Check(RequestedTimer(kTimerOwner, 500) && !v.controls_ok,
        "a failed required owner timer reports initialization failure to PromptThread");
  Check(v.presentation_error == HRESULT_FROM_WIN32(ERROR_NOT_ENOUGH_MEMORY),
        "the owner timer's original error survives presentation failure");
  // PromptThread destroys a dialog whose initialization failed, before it starts
  // VerifyThread. This fixture exercises the returned signal and WM_DESTROY only.
  DisposePrompt(dialog);
  CheckClosed(dialog, v, "destroying a rejected initialization releases the partial prompt");
}

void DetachedPromptChecksOwner() {
  Reset();
  Verification v;
  v.separate_window = true;
  v.owner_pid = GetCurrentProcessId();
  HWND dialog = CreatePrompt(&v);
  if (dialog == nullptr) return;
  HWND hidden = CreateWindowExW(0, L"STATIC", L"Hidden fixture", WS_POPUP,
                                0, 0, 20, 20, nullptr, nullptr, GetModuleHandleW(nullptr), nullptr);
  Check(hidden != nullptr, "the owner fixture exists");
  v.owner = hidden;
  SendMessageW(dialog, WM_TIMER, kTimerOwner, 0);
  Check(v.requested.load() == kCanceled, "a separate prompt cancels when the owner is hidden");
  if (hidden) DestroyWindow(hidden);
  DisposePrompt(dialog);
}

void FailedHold(int result, UINT delay, Look look) {
  Reset(kTimerHold);
  Verification v;
  HWND dialog = CreatePrompt(&v);
  if (dialog == nullptr) return;
  SendMessageW(dialog, kMsgDone, static_cast<WPARAM>(result), 0);
  Check(RequestedTimer(kTimerHold, delay) && v.look == look,
        "the terminal result reaches its production hold path");
  CheckClosed(dialog, v, "a failed terminal hold timer closes immediately");
  DisposePrompt(dialog);
}

void FailedFadeOut() {
  Reset(kTimerFadeOut);
  Verification v;
  HWND dialog = CreatePrompt(&v);
  if (dialog == nullptr) return;
  FadeIn(dialog, &v);
  SendMessageW(dialog, kMsgDone, kVerified, 0);
  Check(IsWindow(dialog), "a successful hold timer retains the terminal prompt");
  SendMessageW(dialog, WM_TIMER, kTimerHold, 0);
  Check(RequestedTimer(kTimerFadeOut, kFrameMs), "hold completion starts the production fade-out");
  CheckClosed(dialog, v, "a failed fade-out timer closes immediately");
  DisposePrompt(dialog);
}

void SuccessfulTimers() {
  Reset();
  Verification v;
  HWND dialog = CreatePrompt(&v);
  if (dialog == nullptr) return;
  FadeIn(dialog, &v);
  SendMessageW(dialog, kMsgDone, kVerified, 0);
  Check(IsWindow(dialog) && RequestedTimer(kTimerHold, kHoldVerifiedMs),
        "a verified result retains its configured hold when scheduling succeeds");
  SendMessageW(dialog, kMsgMismatch, 0, 0);
  SendMessageW(dialog, kMsgBadCapture, 0, 0);
  Check(v.look == Look::kVerified,
        "late cosmetic messages cannot replace the terminal presentation");
  Check(!IsWindowEnabled(GetDlgItem(dialog, kIdNegative)) &&
            !IsWindowEnabled(GetDlgItem(dialog, kIdCredential)),
        "terminal controls are disabled during the hold");
  SendMessageW(dialog, WM_TIMER, kTimerHold, 0);
  Check(IsWindow(dialog) && RequestedTimer(kTimerFadeOut, kFrameMs),
        "a successful fade-out timer preserves the animation");
  for (int i = 0; i < 10 && IsWindow(dialog); ++i) {
    SendMessageW(dialog, WM_TIMER, kTimerFadeOut, 0);
  }
  CheckClosed(dialog, v, "successful fade-out frames close the prompt");
  DisposePrompt(dialog);
}

void WithoutAnimation() {
  Reset(0, false);
  Verification v;
  HWND dialog = CreatePrompt(&v);
  if (dialog == nullptr) return;
  Check(!v.animate && v.alpha == 255, "disabled animation starts fully opaque");
  SendMessageW(dialog, kMsgDone, kLockout, 0);
  Check(IsWindow(dialog) && RequestedTimer(kTimerHold, kHoldLockoutMs),
        "disabled animation still preserves the lockout status hold");
  SendMessageW(dialog, WM_TIMER, kTimerHold, 0);
  Check(!RequestedTimer(kTimerFadeOut, kFrameMs), "disabled animation needs no fade-out timer");
  CheckClosed(dialog, v, "the held prompt closes directly when animation is disabled");
  DisposePrompt(dialog);
}

}  // namespace

int main() {
  FailedFadeIn();
  FailedOwnerTimer();
  DetachedPromptChecksOwner();
  FailedHold(kVerified, kHoldVerifiedMs, Look::kVerified);
  FailedHold(kLockout, kHoldLockoutMs, Look::kLockout);
  FailedFadeOut();
  SuccessfulTimers();
  WithoutAnimation();
  printf("WinBio prompt timer contracts: %d checks, %d failures\n", checks, failures);
  return failures == 0 ? 0 : 1;
}
