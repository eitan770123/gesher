// Copyright (C) 2026 The Gesher Authors
// SPDX-License-Identifier: Apache-2.0
// Gesher (devices track, ADR 0100): com.gesher.server.WindowsFingerprint's
// natives over winbio_win.h. Registered by register_gesher_devices
// (devices_jni.cc). No callbacks into Java and no attached native threads:
// WindowsFingerprint's own daemon thread blocks in nativeNext.

#include <jni.h>
#include <log/log.h>
#include <nativehelper/JNIHelp.h>

#include <string>

#include "core_jni_helpers.h"
#include "gesher_jni.h"
#include "winbio_win.h"
#include "../posix/src/binder_transport.h"
#include "../usb_storage/protected_runtime_client.h"

namespace android {

namespace {

namespace fingerprint = gesher::devices::fingerprint;

// nativeStart's failure reasons, as WindowsFingerprint.java reads out[1].
constexpr jint kReasonNotForeground = 1;
constexpr jint kReasonWindows = 2;

using gesher::jni::SetIntElement;

fingerprint::Verification* FromHandle(jlong handle) {
  return reinterpret_cast<fingerprint::Verification*>(static_cast<intptr_t>(handle));
}

// A Java string as UTF-16; `present` is false for null.
std::wstring Text(JNIEnv* env, jstring value, bool* present) {
  *present = value != nullptr;
  if (value == nullptr) return std::wstring();
  const jchar* chars = env->GetStringChars(value, nullptr);
  if (chars == nullptr) {
    *present = false;
    return std::wstring();
  }
  std::wstring text(reinterpret_cast<const wchar_t*>(chars),
                    static_cast<size_t>(env->GetStringLength(value)));
  env->ReleaseStringChars(value, chars);
  return text;
}

jboolean WindowsFingerprint_bindDesktop(JNIEnv*, jclass) {
  if (!gesher::usb_storage::ProtectedRuntimeIsSystemServer()) return JNI_FALSE;
  const auto* route = gesher::ProtectedBinderEndpoint();
  DWORD session = 0;
  if (!route || !route->authority_pid || !route->desktop_session ||
      !ProcessIdToSessionId(GetCurrentProcessId(), &session) ||
      session != route->desktop_session) return JNI_FALSE;
  return fingerprint::BindDesktop(route->desktop_user) ? JNI_TRUE : JNI_FALSE;
}

jint WindowsFingerprint_availability(JNIEnv* env, jclass, jintArray hrOut) {
  HRESULT hr = S_OK;
  int availability = fingerprint::Availability(&hr);
  SetIntElement(env, hrOut, 0, static_cast<jint>(hr));
  if (availability < 0) {
    ALOGW("fingerprint: availability query failed: HRESULT 0x%08lX",
          static_cast<unsigned long>(hr));
  }
  return availability;
}

jlong WindowsFingerprint_start(JNIEnv* env, jclass, jint pid, jstring title, jstring subtitle,
                               jstring description, jstring negative,
                               jboolean credentialAllowed, jintArray out) {
  bool has_title, has_subtitle, has_description, has_negative;
  std::wstring title_text = Text(env, title, &has_title);
  std::wstring subtitle_text = Text(env, subtitle, &has_subtitle);
  std::wstring description_text = Text(env, description, &has_description);
  std::wstring negative_text = Text(env, negative, &has_negative);
  fingerprint::Prompt prompt;
  prompt.title = title_text.c_str();
  if (gesher::usb_storage::ProtectedRuntimeIsSystemServer()) {
    prompt.live_child = [](DWORD owner) {
      return gesher::usb_storage::ProtectedLiveChildBirth(owner) != 0;
    };
  }
  prompt.subtitle = has_subtitle ? subtitle_text.c_str() : nullptr;
  prompt.description = has_description ? description_text.c_str() : nullptr;
  prompt.negative = has_negative ? negative_text.c_str() : nullptr;
  prompt.credential_allowed = credentialAllowed == JNI_TRUE;
  fingerprint::StartFailure failure = fingerprint::StartFailure::kNone;
  HRESULT hr = S_OK;
  fingerprint::Verification* v =
      fingerprint::Start(static_cast<DWORD>(pid), prompt, &failure, &hr);
  SetIntElement(env, out, 0, static_cast<jint>(hr));
  if (v == nullptr) {
    jint reason = failure == fingerprint::StartFailure::kNotForeground ? kReasonNotForeground
                                                                       : kReasonWindows;
    SetIntElement(env, out, 1, reason);
    ALOGW("fingerprint: prompt for pid %d not shown: %s, HRESULT 0x%08lX",
          static_cast<int>(pid),
          reason == kReasonNotForeground ? "not in the foreground" : "Windows refused",
          static_cast<unsigned long>(hr));
    return 0;
  }
  return static_cast<jlong>(reinterpret_cast<intptr_t>(v));
}

jint WindowsFingerprint_next(JNIEnv*, jclass, jlong handle) {
  return handle != 0 ? fingerprint::Next(FromHandle(handle)) : fingerprint::kFailed;
}

void WindowsFingerprint_cancel(JNIEnv*, jclass, jlong handle) {
  if (handle != 0) fingerprint::Cancel(FromHandle(handle));
}

void WindowsFingerprint_release(JNIEnv*, jclass, jlong handle) {
  if (handle != 0) fingerprint::Release(FromHandle(handle));
}

const JNINativeMethod gMethods[] = {
    {"nativeBindDesktop", "()Z", GESHER_JNI(WindowsFingerprint_bindDesktop)},
    {"nativeAvailability", "([I)I", GESHER_JNI(WindowsFingerprint_availability)},
    {"nativeStart",
     "(ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Z[I)J",
     GESHER_JNI(WindowsFingerprint_start)},
    {"nativeNext", "(J)I", GESHER_JNI(WindowsFingerprint_next)},
    {"nativeCancel", "(J)V", GESHER_JNI(WindowsFingerprint_cancel)},
    {"nativeRelease", "(J)V", GESHER_JNI(WindowsFingerprint_release)},
};

}  // namespace

int register_gesher_fingerprint(JNIEnv* env) {
  return RegisterGesherNatives(env, "com/gesher/server/WindowsFingerprint", gMethods,
                               NELEM(gMethods));
}

}  // namespace android
