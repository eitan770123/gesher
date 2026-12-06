// Copyright (C) 2026 The Gesher Authors
// SPDX-License-Identifier: Apache-2.0
// Gesher (devices track, ADR 0099): com.gesher.server.WindowsKeyWrap's natives
// over keywrap_win.h. Registered by register_gesher_devices (devices_jni.cc),
// so every process of the device has them — including app processes, where the
// AndroidKeyStore provider runs. No callbacks into Java and no attached native
// threads: NCrypt shows its own consent prompt on unwrap.

#include <jni.h>
#include <log/log.h>
#include <nativehelper/JNIHelp.h>

#include "core_jni_helpers.h"
#include "keywrap_win.h"

namespace android {

int RegisterGesherNatives(JNIEnv* env, const char* className, const JNINativeMethod* methods,
                          int count);  // services_natives.cc

namespace {

namespace keywrap = gesher::devices::keywrap;

// Status codes, as WindowsKeyWrap.java reads them.
constexpr jint kReady = 0;
constexpr jint kNoProvider = 1;
constexpr jint kError = 5;

void SetInt(JNIEnv* env, jintArray array, int index, jint value) {
  if (array != nullptr && env->GetArrayLength(array) > index) {
    env->SetIntArrayRegion(array, index, 1, &value);
  }
}

// The wrapping key's name for a package, or false when the package is empty.
bool KeyName(JNIEnv* env, jstring packageName, wchar_t* out, size_t outChars) {
  const jchar* chars = packageName != nullptr ? env->GetStringChars(packageName, nullptr) : nullptr;
  bool ok = chars != nullptr &&
            keywrap::KeyName(reinterpret_cast<const wchar_t*>(chars), out, outChars);
  if (chars != nullptr) env->ReleaseStringChars(packageName, chars);
  return ok;
}

jint WindowsKeyWrap_status(JNIEnv* env, jclass, jintArray hrOut) {
  HRESULT hr = S_OK;
  if (!keywrap::Available()) {
    SetInt(env, hrOut, 0, static_cast<jint>(E_NOINTERFACE));
    return kError;
  }
  // Opening the provider is the whole question: it is the TPM. The key
  // itself is created on the first wrap, never by a status query.
  if (!keywrap::ProviderAvailable(&hr)) {
    SetInt(env, hrOut, 0, static_cast<jint>(hr));
    return kNoProvider;
  }
  SetInt(env, hrOut, 0, static_cast<jint>(hr));
  return kReady;
}

jbyteArray CopyOut(JNIEnv* env, const std::vector<uint8_t>& bytes) {
  jbyteArray out = env->NewByteArray(static_cast<jsize>(bytes.size()));
  if (out != nullptr && !bytes.empty()) {
    env->SetByteArrayRegion(out, 0, static_cast<jsize>(bytes.size()),
                            reinterpret_cast<const jbyte*>(bytes.data()));
  }
  return out;
}

jbyteArray WindowsKeyWrap_wrap(JNIEnv* env, jclass, jstring packageName, jbyteArray plain,
                               jintArray hrOut) {
  wchar_t name[128];
  if (!KeyName(env, packageName, name, 128)) {
    SetInt(env, hrOut, 0, static_cast<jint>(E_INVALIDARG));
    return nullptr;
  }
  if (plain == nullptr) {
    SetInt(env, hrOut, 0, static_cast<jint>(E_INVALIDARG));
    return nullptr;
  }
  jsize len = env->GetArrayLength(plain);
  jbyte* bytes = env->GetByteArrayElements(plain, nullptr);
  if (bytes == nullptr) {
    SetInt(env, hrOut, 0, static_cast<jint>(E_OUTOFMEMORY));
    return nullptr;
  }
  HRESULT hr = S_OK;
  std::vector<uint8_t> wrapped;
  keywrap::Status status = keywrap::Wrap(
      name, reinterpret_cast<const uint8_t*>(bytes), static_cast<size_t>(len), &wrapped, &hr);
  env->ReleaseByteArrayElements(plain, bytes, JNI_ABORT);
  SetInt(env, hrOut, 0, static_cast<jint>(hr));
  if (status != keywrap::Status::kReady) {
    ALOGW("keywrap: wrap failed: status %d, HRESULT 0x%08lX", static_cast<int>(status),
          static_cast<unsigned long>(hr));
    return nullptr;
  }
  return CopyOut(env, wrapped);
}

jbyteArray WindowsKeyWrap_unwrap(JNIEnv* env, jclass, jstring packageName, jbyteArray wrapped,
                                 jintArray hrOut) {
  wchar_t name[128];
  if (!KeyName(env, packageName, name, 128)) {
    SetInt(env, hrOut, 0, static_cast<jint>(E_INVALIDARG));
    return nullptr;
  }
  if (wrapped == nullptr) {
    SetInt(env, hrOut, 0, static_cast<jint>(E_INVALIDARG));
    return nullptr;
  }
  jsize len = env->GetArrayLength(wrapped);
  jbyte* bytes = env->GetByteArrayElements(wrapped, nullptr);
  if (bytes == nullptr) {
    SetInt(env, hrOut, 0, static_cast<jint>(E_OUTOFMEMORY));
    return nullptr;
  }
  HRESULT hr = S_OK;
  std::vector<uint8_t> plain;
  keywrap::Status status = keywrap::Unwrap(
      name, reinterpret_cast<const uint8_t*>(bytes), static_cast<size_t>(len), &plain, &hr);
  env->ReleaseByteArrayElements(wrapped, bytes, JNI_ABORT);
  SetInt(env, hrOut, 0, static_cast<jint>(hr));
  if (status != keywrap::Status::kReady) {
    ALOGW("keywrap: unwrap failed: status %d, HRESULT 0x%08lX", static_cast<int>(status),
          static_cast<unsigned long>(hr));
    return nullptr;
  }
  return CopyOut(env, plain);
}

jint WindowsKeyWrap_keyStatus(JNIEnv* env, jclass, jstring packageName, jintArray hrOut) {
  wchar_t name[128];
  if (!KeyName(env, packageName, name, 128)) {
    SetInt(env, hrOut, 0, static_cast<jint>(E_INVALIDARG));
    return kError;
  }
  HRESULT hr = S_OK;
  // The native Status values match WindowsKeyWrap.java's constants (READY 0,
  // NO_PROVIDER 1, NO_KEY 2, NOT_HARDWARE 3, CANCELED 4, ERROR 5), so the
  // status is returned as-is. No key is created and nothing prompts.
  keywrap::Status status = keywrap::KeyStatus(name, &hr);
  SetInt(env, hrOut, 0, static_cast<jint>(hr));
  return static_cast<jint>(status);
}

const JNINativeMethod gMethods[] = {
    {"nativeStatus", "([I)I", GESHER_JNI(WindowsKeyWrap_status)},
    {"nativeWrap", "(Ljava/lang/String;[B[I)[B", GESHER_JNI(WindowsKeyWrap_wrap)},
    {"nativeUnwrap", "(Ljava/lang/String;[B[I)[B", GESHER_JNI(WindowsKeyWrap_unwrap)},
    {"nativeKeyStatus", "(Ljava/lang/String;[I)I", GESHER_JNI(WindowsKeyWrap_keyStatus)},
};

}  // namespace

int register_gesher_keywrap(JNIEnv* env) {
  return RegisterGesherNatives(env, "com/gesher/server/WindowsKeyWrap", gMethods,
                               NELEM(gMethods));
}

}  // namespace android
