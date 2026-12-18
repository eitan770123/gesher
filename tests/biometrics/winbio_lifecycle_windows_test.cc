// Copyright (C) 2026 The Gesher Authors
// SPDX-License-Identifier: Apache-2.0
// Production worker, cancellation, callback ownership, Release and prompt loop.
// Only WinBio and a failing PostMessage boundary are supplied by this fixture.
// Windows threads, synchronization and hidden GDI dialogs are real. No biometric
// hardware or Windows authentication is exercised.
#include <windows.h>
#include <stddef.h>
#include <stdio.h>
#if __has_include(<winbio.h>)
#include <winbio.h>
#define HAVE_WINBIO_SDK 1
#endif
#include <atomic>
#include <deque>
#include <utility>

namespace lifecycle_fixture {
std::atomic<int> failed_posts{0};
BOOL WINAPI PostMessageW(HWND, UINT, WPARAM, LPARAM) {
  ++failed_posts;
  SetLastError(ERROR_NOT_ENOUGH_QUOTA);
  return FALSE;
}
}  // namespace lifecycle_fixture

#define PostMessageW lifecycle_fixture::PostMessageW
#include "../../compat/devices/winbio_win.cc"
#undef PostMessageW

namespace {
using namespace gesher::devices::fingerprint;

#ifdef HAVE_WINBIO_SDK
static_assert(offsetof(WinbioAsyncResult, session) == offsetof(WINBIO_ASYNC_RESULT, SessionHandle));
static_assert(offsetof(WinbioAsyncResult, operation) == offsetof(WINBIO_ASYNC_RESULT, Operation));
static_assert(offsetof(WinbioAsyncResult, status) == offsetof(WINBIO_ASYNC_RESULT, ApiStatus));
static_assert(offsetof(WinbioAsyncResult, user_data) == offsetof(WINBIO_ASYNC_RESULT, UserData));
static_assert(offsetof(WinbioAsyncResult, parameters.verify.match) ==
              offsetof(WINBIO_ASYNC_RESULT, Parameters.Verify.Match));
static_assert(offsetof(WinbioAsyncResult, parameters.verify.reject) ==
              offsetof(WINBIO_ASYNC_RESULT, Parameters.Verify.RejectDetail));
static_assert(kNotifyCallback == WINBIO_ASYNC_NOTIFY_CALLBACK);
static_assert(kOperationClose == WINBIO_OPERATION_CLOSE);
static_assert(kOperationVerify == WINBIO_OPERATION_VERIFY);
#endif

std::atomic<int> checks{0}, failures{0};
void Check(bool ok, const char* message) {
  ++checks;
  if (!ok) ++failures;
  printf("%s %s\n", ok ? "PASS" : "FAIL", message);
}
void Await(HANDLE event, const char* message) {
  if (event == nullptr || WaitForSingleObject(event, 5000) != WAIT_OBJECT_0) {
    Check(false, message);
    // Exit the isolated fixture; never free a context its worker could still use.
    ExitProcess(2);
  }
}

struct Boundary {
  Verification* context = nullptr;
  HANDLE submitting = nullptr, allow_submission = nullptr;
  bool pause_submission = false, hold_callbacks = false;
  bool fail_verify = false, fail_cancel = false, fail_close = false;
  std::atomic<bool> accepted{false};
  std::atomic<int> verifies{0}, cancels{0}, closes{0}, frees{0};
  std::deque<std::pair<HRESULT, BOOLEAN>> replies;
} boundary;

void Complete(ULONG operation, HRESULT status, BOOLEAN match = FALSE) {
  auto* result = new WinbioAsyncResult{};
  result->operation = operation;
  result->status = status;
  result->parameters.verify.match = match;
  result->user_data = boundary.context;
  ReaderCompleted(result);
}

HRESULT WINAPI Verify(ULONG, WinbioIdentity*, UCHAR, ULONG* unit, BOOLEAN* match, ULONG* reject) {
  ++boundary.verifies;
  Check(unit == nullptr && match == nullptr && reject == nullptr,
        "asynchronous verification obtains results only from its callback");
  SetEvent(boundary.submitting);
  if (boundary.pause_submission) Await(boundary.allow_submission, "submission gate released");
  if (boundary.fail_verify) return E_FAIL;
  boundary.accepted.store(true);
  if (!boundary.replies.empty()) {
    auto result = boundary.replies.front();
    boundary.replies.pop_front();
    // Completion may be delivered before the submitter returns from the API.
    Complete(kOperationVerify, result.first, result.second);
  }
  return S_OK;
}

HRESULT WINAPI CancelReader(ULONG) {
  ++boundary.cancels;
  Check(boundary.accepted.load(), "cancellation follows an accepted submission");
  if (boundary.fail_cancel) return E_FAIL;
  if (!boundary.hold_callbacks) Complete(0, S_OK);
  return S_OK;
}

HRESULT WINAPI CloseSession(ULONG) {
  ++boundary.closes;
  if (boundary.fail_close) return E_FAIL;
  if (!boundary.hold_callbacks) Complete(2, S_OK);
  return S_OK;
}

HRESULT WINAPI FreeResult(PVOID result) {
  ++boundary.frees;
  delete static_cast<WinbioAsyncResult*>(result);
  return S_OK;
}

const WinbioApi kApi = {nullptr, nullptr, nullptr, CloseSession, nullptr, Verify,
                       CancelReader, FreeResult};

int probe_opens = 0, probe_closes = 0, probe_frees = 0;
HRESULT probe_close_result = S_OK;
HRESULT WINAPI ProbeUnits(ULONG, WinbioUnitSchema** units, SIZE_T* count) {
  *units = new WinbioUnitSchema{};
  (*units)->unit_id = 7;
  *count = 1;
  return S_OK;
}
HRESULT WINAPI ProbeOpen(ULONG, ULONG, ULONG, ULONG*, SIZE_T, GUID*, ULONG* session) {
  ++probe_opens;
  *session = 43;
  return S_OK;
}
HRESULT WINAPI ProbeEnrollments(ULONG, ULONG, WinbioIdentity*, UCHAR** factors, SIZE_T* count) {
  *factors = nullptr;
  *count = 1;
  return S_OK;
}
HRESULT WINAPI ProbeClose(ULONG) {
  ++probe_closes;
  return probe_close_result;
}
HRESULT WINAPI ProbeFree(PVOID units) {
  ++probe_frees;
  delete static_cast<WinbioUnitSchema*>(units);
  return S_OK;
}

void AvailabilityCloseFailure() {
  const WinbioApi api = {ProbeUnits, ProbeOpen, nullptr, ProbeClose, ProbeEnrollments,
                        nullptr, nullptr, ProbeFree};
  HRESULT hr = E_FAIL;
  Check(ReaderAvailability(&api, &hr) == kAvailable && hr == S_OK,
        "an enrolled reader is available after its probe session closes");
  Check(probe_opens == 1 && probe_closes == 1 && probe_frees == 1,
        "the availability probe closes its session and frees the unit list");
  probe_close_result = E_FAIL;
  Check(ReaderAvailability(&api, &hr) == -1 && hr == E_FAIL,
        "a failed availability close reports the native error instead of readiness");
  Check(reader_teardown_failed.load() && probe_frees == 2,
        "a failed probe close latches unavailable while freeing the unit list");
  Check(ReaderAvailability(&api, &hr) == -1 && hr == HRESULT_FROM_WIN32(ERROR_NOT_READY)
            && probe_opens == 2 && probe_closes == 2,
        "later availability queries do not open more sessions after failed probe cleanup");
  StartFailure failure = StartFailure::kNone;
  Prompt prompt{};
  Check(Start(0, prompt, &failure, &hr) == nullptr && failure == StartFailure::kWindows
            && hr == HRESULT_FROM_WIN32(ERROR_NOT_READY),
        "failed availability cleanup also prevents subsequent verification sessions");
  // The fixture API owns no actual Windows reader session.
  reader_teardown_failed.store(false);
}

Verification* NewVerification() {
  boundary.submitting = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  boundary.allow_submission = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (boundary.submitting == nullptr || boundary.allow_submission == nullptr) ExitProcess(2);
  boundary.pause_submission = boundary.hold_callbacks = false;
  boundary.fail_verify = boundary.fail_cancel = boundary.fail_close = false;
  boundary.accepted.store(false);
  boundary.verifies = boundary.cancels = boundary.closes = boundary.frees = 0;
  boundary.replies.clear();
  lifecycle_fixture::failed_posts = 0;
  auto* v = new Verification;
  v->api = &kApi;
  v->session = 42;
  v->ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  if (v->ready == nullptr) ExitProcess(2);
  boundary.context = v;
  return v;
}

void StartWorker(Verification* v) {
  v->worker = CreateThread(nullptr, 0, VerifyThread, v, 0, nullptr);
  if (v->worker == nullptr) ExitProcess(2);
}

void ReleaseWorker(Verification* v) {
  // The worker has already terminated. Give Release its real thread handle to
  // exercise joining, handle cleanup and owner release. The real prompt loop is
  // exercised separately below, with a hidden native dialog.
  v->ui_thread = v->worker;
  v->worker = nullptr;
  Release(v);
}

void Finish(Verification* v) {
  Retain(v);  // observer owner, for reference-count assertions
  ReleaseWorker(v);
  Check(v->references.load() == 1, "completed operations leave only the observer owner");
  Check(boundary.closes == 1, "Release submits exactly one session close");
  Drop(v);
  boundary.context = nullptr;
  CloseHandle(boundary.submitting);
  CloseHandle(boundary.allow_submission);
}

void CancelBeforeSubmission() {
  Verification* v = NewVerification();
  Cancel(v);
  StartWorker(v);
  Await(v->worker, "cancel-before-start worker terminated");
  Check(v->outcome == kCanceled, "an early cancel retains its result");
  Check(boundary.verifies == 0 && boundary.cancels == 0,
        "an early cancel prevents reader submission");
  Finish(v);
}

struct CancelCall { Verification* v; HANDLE entered, returned; };
DWORD WINAPI CancelThread(void* argument) {
  auto* call = static_cast<CancelCall*>(argument);
  SetEvent(call->entered);
  Cancel(call->v);
  SetEvent(call->returned);
  return 0;
}

void CancelDuringSubmission() {
  Verification* v = NewVerification();
  boundary.pause_submission = boundary.hold_callbacks = true;
  StartWorker(v);
  Await(boundary.submitting, "verification entered the submission boundary");
  CancelCall call{v, CreateEventW(nullptr, TRUE, FALSE, nullptr),
                CreateEventW(nullptr, TRUE, FALSE, nullptr)};
  HANDLE cancel_thread = CreateThread(nullptr, 0, CancelThread, &call, 0, nullptr);
  Await(call.entered, "canceler started");
  Check(WaitForSingleObject(call.returned, 50) == WAIT_TIMEOUT && boundary.cancels == 0,
        "cancel waits for submission acceptance without canceling an empty reader");
  SetEvent(boundary.allow_submission);
  Await(call.returned, "canceler returned after accepted submission");
  Await(cancel_thread, "canceler ended");
  CloseHandle(cancel_thread);
  CloseHandle(call.entered);
  CloseHandle(call.returned);
  Await(v->worker, "canceled worker ends without waiting for late callbacks");
  Check(v->outcome == kCanceled && boundary.verifies == 1 && boundary.cancels == 1,
        "canceling an accepted operation ends the worker exactly once");
  Cancel(v);
  Check(boundary.cancels == 1, "repeated cancel does not submit another native cancel");

  Retain(v);  // observer remains after public Release
  ReleaseWorker(v);
  Check(v->references.load() == 4,
        "verify, cancel and close each retain the context after caller release");
  Complete(2, S_OK);  // deliberately deliver close before other callbacks
  Check(v->references.load() == 3, "close completion does not free earlier callbacks");
  Complete(0, S_OK);
  Complete(kOperationVerify, S_OK, TRUE);
  Check(v->references.load() == 1 && boundary.frees == 3,
        "each late completion is freed once and releases only its own reference");
  Check(v->outcome == kCanceled && v->events.empty(),
        "a late successful verification cannot replace a canceled result");
  Drop(v);
  boundary.context = nullptr;
  CloseHandle(boundary.submitting);
  CloseHandle(boundary.allow_submission);
}

void CancelFailure() {
  Verification* v = NewVerification();
  boundary.hold_callbacks = boundary.fail_cancel = true;
  StartWorker(v);
  Await(boundary.submitting, "verification submitted before cancel failure");
  Cancel(v);
  Await(v->worker, "cancel failure still ends the caller's worker");
  Retain(v);
  ReleaseWorker(v);
  Check(v->references.load() == 3,
        "failed cancel owns no callback; accepted verify and close remain owned");
  Complete(2, S_OK);
  Complete(kOperationVerify, kCanceledHr);
  Check(v->outcome == kCanceled && v->references.load() == 1,
        "cancel failure preserves the context through the eventual reader completion");
  Drop(v);
  boundary.context = nullptr;
  CloseHandle(boundary.submitting);
  CloseHandle(boundary.allow_submission);
}

void FailedSubmission() {
  Verification* v = NewVerification();
  boundary.fail_verify = true;
  StartWorker(v);
  Await(v->worker, "failed verify submission terminates");
  Check(v->outcome == kFailed && v->references.load() == 1,
        "rejected submission reports failure without retaining a nonexistent callback");
  Finish(v);
}

void FailedClose(bool deferred) {
  Verification* v = NewVerification();
  boundary.replies = {{kCanceledHr, BOOLEAN{FALSE}}};
  boundary.hold_callbacks = deferred;
  boundary.fail_close = !deferred;
  StartWorker(v);
  Await(v->worker, "worker ends before the close-failure case");
  Retain(v);
  ReleaseWorker(v);
  if (deferred) {
    Check(!reader_teardown_failed.load(), "accepted close awaits its completion status");
    Complete(kOperationClose, E_FAIL);
  }
  Check(reader_teardown_failed.load() && v->references.load() == 2,
        "failed close retains the uncertain session context and disables the reader");
  HRESULT hr = S_OK;
  Check(Availability(&hr) == -1 && hr == HRESULT_FROM_WIN32(ERROR_NOT_READY),
        "reader availability reports failed teardown without reopening Windows sessions");
  StartFailure failure = StartFailure::kNone;
  Prompt prompt{};
  Check(Start(0, prompt, &failure, &hr) == nullptr && failure == StartFailure::kWindows &&
            hr == HRESULT_FROM_WIN32(ERROR_NOT_READY),
        "a failed teardown prevents subsequent verification sessions");
  // This fixture's provider has no Windows session and no pending callbacks.
  // Release its two fixture-owned references explicitly. Production retains the
  // uncertain context and the unavailable latch until the process exits.
  Drop(v);
  Drop(v);
  reader_teardown_failed.store(false);
  boundary.context = nullptr;
  CloseHandle(boundary.submitting);
  CloseHandle(boundary.allow_submission);
}

void ImmediateCompletions() {
  Verification* v = NewVerification();
  boundary.replies = {{kBadCapture, BOOLEAN{FALSE}}, {kNoMatch, BOOLEAN{FALSE}},
                      {S_OK, BOOLEAN{TRUE}}};
  StartWorker(v);
  Await(v->worker, "immediate callbacks complete without submission-lock deadlock");
  Check(v->outcome == kVerified && boundary.verifies == 3,
        "bad capture and mismatch retry before a verified terminal result");
  Check(v->events.size() == 1 && v->events.front() == kEventFailedAttempt,
        "only the mismatch publishes a failed attempt");
  Cancel(v);
  Check(boundary.cancels == 0 && v->outcome == kVerified,
        "cancel after terminal publication does not replace its result");
  Finish(v);

  v = NewVerification();
  for (int i = 0; i < kMaxFailedAttempts; ++i) {
    boundary.replies.push_back({kNoMatch, BOOLEAN{FALSE}});
  }
  StartWorker(v);
  Await(v->worker, "failed-attempt limit ends verification");
  Check(v->outcome == kLockout && boundary.verifies == kMaxFailedAttempts &&
            v->events.size() == static_cast<size_t>(kMaxFailedAttempts),
        "the production retry limit emits every failed attempt and then lockout");
  Finish(v);
}

HWND HiddenPrompt(Verification* v) {
  alignas(DWORD) WORD buffer[64] = {};
  auto* tmpl = reinterpret_cast<DLGTEMPLATE*>(buffer);
  tmpl->style = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME | DS_SETFONT;
  tmpl->cx = 200;
  tmpl->cy = 168;
  WORD* at = reinterpret_cast<WORD*>(tmpl + 1);
  *at++ = 0; *at++ = 0; *at++ = 0; *at++ = 9;
  for (wchar_t ch : L"Segoe UI") *at++ = static_cast<WORD>(ch);
  v->title = L"WinBio lifecycle fixture";
  HWND dialog = CreateDialogIndirectParamW(GetModuleHandleW(nullptr), tmpl, nullptr, PromptProc,
                                          reinterpret_cast<LPARAM>(v));
  if (dialog == nullptr || !v->controls_ok) ExitProcess(2);
  v->dialog_handle.store(dialog);
  return dialog;
}

struct LoopWatchdog { HANDLE finished; DWORD thread; };
DWORD WINAPI WatchLoop(void* argument) {
  auto* watchdog = static_cast<LoopWatchdog*>(argument);
  if (WaitForSingleObject(watchdog->finished, 5000) != WAIT_OBJECT_0) {
    Check(false, "prompt loop completed before fixture watchdog");
    PostThreadMessageW(watchdog->thread, WM_QUIT, 0, 0);
  }
  return 0;
}

void CompletionWithoutPostMessage() {
  Verification* v = NewVerification();
  boundary.replies = {{kBadCapture, BOOLEAN{FALSE}}, {kCanceledHr, BOOLEAN{FALSE}}};
  HWND dialog = HiddenPrompt(v);
  StartWorker(v);
  LoopWatchdog watchdog{CreateEventW(nullptr, TRUE, FALSE, nullptr), GetCurrentThreadId()};
  HANDLE watch = CreateThread(nullptr, 0, WatchLoop, &watchdog, 0, nullptr);
  RunPromptLoop(v, dialog);
  SetEvent(watchdog.finished);
  Await(watch, "prompt-loop watchdog ends");
  CloseHandle(watch);
  CloseHandle(watchdog.finished);
  Await(v->worker, "prompt worker ended");
  Check(lifecycle_fixture::failed_posts > 0,
        "the production worker encounters the failed PostMessage boundary");
  Check(v->terminal_displayed && !IsWindow(dialog) && v->outcome == kCanceled,
        "worker-handle readiness closes the prompt independently of message posting");
  if (IsWindow(dialog)) DestroyWindow(dialog);
  MSG message;
  while (PeekMessageW(&message, nullptr, 0, 0, PM_REMOVE)) {}
  Finish(v);
}
}  // namespace

int main() {
  AvailabilityCloseFailure();
  CancelBeforeSubmission();
  CancelDuringSubmission();
  CancelFailure();
  FailedSubmission();
  FailedClose(false);
  FailedClose(true);
  ImmediateCompletions();
  CompletionWithoutPostMessage();
  printf("WinBio lifecycle: %d checks, %d failures\n", checks.load(), failures.load());
  return failures.load() == 0 ? 0 : 1;
}
