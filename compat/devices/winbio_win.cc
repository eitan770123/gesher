// Copyright (C) 2026 The Gesher Authors
// SPDX-License-Identifier: Apache-2.0
// Gesher (devices track, ADR 0098): fingerprint verification through the
// Windows Biometric Framework, behind the system server's own prompt.
//
// Built with -UNOGDI (devices.cmake): the prompt is a GDI dialog in Gesher's
// host-dialog style (host_dialog_theme.h). winbio.dll is loaded at run time,
// as the devices track reaches Windows' optional APIs, so dalvikvm starts on
// editions without the biometric framework.

#include "winbio_win.h"

#include <math.h>
#include <stdio.h>

#include <atomic>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <string>

#include "../locale/ui_locale.h"
#include "../windows/host_dialog_theme.h"

namespace gesher::devices::fingerprint {

namespace {

// --- the Windows Biometric Framework, declared here and loaded at run time ---

constexpr ULONG kTypeFingerprint = 0x00000008;  // WINBIO_TYPE_FINGERPRINT
constexpr ULONG kPoolSystem = 1;                 // WINBIO_POOL_SYSTEM
constexpr ULONG kFlagDefault = 0;                // WINBIO_FLAG_DEFAULT
constexpr ULONG kIdTypeSid = 3;                  // WINBIO_ID_TYPE_SID
constexpr UCHAR kSubtypeAny = 0xFF;              // WINBIO_SUBTYPE_ANY
GUID* const kDatabaseDefault = reinterpret_cast<GUID*>(1);  // WINBIO_DB_DEFAULT

// winerror.h's WINBIO_E_* values.
constexpr HRESULT kUnknownId = static_cast<HRESULT>(0x80098003);
constexpr HRESULT kCanceledHr = static_cast<HRESULT>(0x80098004);
constexpr HRESULT kNoMatch = static_cast<HRESULT>(0x80098005);
constexpr HRESULT kBadCapture = static_cast<HRESULT>(0x80098008);

struct WinbioIdentity {  // WINBIO_IDENTITY
  ULONG type;
  union {
    ULONG null_value;
    ULONG wildcard;
    GUID template_guid;
    struct {
      ULONG size;
      UCHAR data[68];  // SECURITY_MAX_SID_SIZE
    } sid;
    UCHAR secure_id[32];
  } value;
};

struct WinbioUnitSchema {  // WINBIO_UNIT_SCHEMA
  ULONG unit_id;
  ULONG pool_type;
  ULONG biometric_factor;
  ULONG sensor_sub_type;
  ULONG capabilities;
  WCHAR device_instance_id[256];
  WCHAR description[256];
  WCHAR manufacturer[256];
  WCHAR model[256];
  WCHAR serial_number[256];
  DWORD firmware_major;
  DWORD firmware_minor;
};

struct WinbioApi {
  HRESULT(WINAPI* enum_units)(ULONG, WinbioUnitSchema**, SIZE_T*);
  HRESULT(WINAPI* open_session)(ULONG, ULONG, ULONG, ULONG*, SIZE_T, GUID*, ULONG*);
  HRESULT(WINAPI* close_session)(ULONG);
  HRESULT(WINAPI* enum_enrollments)(ULONG, ULONG, WinbioIdentity*, UCHAR**, SIZE_T*);
  HRESULT(WINAPI* verify)(ULONG, WinbioIdentity*, UCHAR, ULONG*, BOOLEAN*, ULONG*);
  HRESULT(WINAPI* cancel)(ULONG);
  HRESULT(WINAPI* free)(PVOID);
};

template <typename T>
bool Resolve(HMODULE module, const char* name, T* out) {
  *out = reinterpret_cast<T>(reinterpret_cast<void*>(GetProcAddress(module, name)));
  return *out != nullptr;
}

// The API, or null when winbio.dll (or one of its functions) is missing.
const WinbioApi* Api() {
  static WinbioApi api;
  static const bool loaded = [] {
    HMODULE module = LoadLibraryExW(L"winbio.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    if (module == nullptr) return false;
    return Resolve(module, "WinBioEnumBiometricUnits", &api.enum_units) &&
           Resolve(module, "WinBioOpenSession", &api.open_session) &&
           Resolve(module, "WinBioCloseSession", &api.close_session) &&
           Resolve(module, "WinBioEnumEnrollments", &api.enum_enrollments) &&
           Resolve(module, "WinBioVerify", &api.verify) &&
           Resolve(module, "WinBioCancel", &api.cancel) &&
           Resolve(module, "WinBioFree", &api.free);
  }();
  return loaded ? &api : nullptr;
}

void Log(const char* call, HRESULT hr) {
  fprintf(stderr, "gesher fingerprint: %s failed: 0x%08lx\n", call,
          static_cast<unsigned long>(hr));
}

// The signed-in user (the system server's token) as a WinBio identity.
bool CurrentUser(WinbioIdentity* identity) {
  ZeroMemory(identity, sizeof(*identity));
  HANDLE token = nullptr;
  if (!OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &token)) return false;
  union {
    TOKEN_USER user;
    BYTE bytes[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
  } buffer;
  DWORD size = 0;
  bool ok = GetTokenInformation(token, TokenUser, &buffer, sizeof(buffer), &size) != FALSE;
  CloseHandle(token);
  if (!ok) return false;
  DWORD length = GetLengthSid(buffer.user.User.Sid);
  if (length > sizeof(identity->value.sid.data)) return false;
  if (!CopySid(length, identity->value.sid.data, buffer.user.User.Sid)) return false;
  identity->type = kIdTypeSid;
  identity->value.sid.size = length;
  return true;
}

// The foreground top-level window of `pid`, checked as hello_win.cc's
// ForegroundWindowOf (and clipboard_access.cc's ForegroundProcess) does.
HWND ForegroundWindowOf(DWORD pid) {
  HWND window = GetForegroundWindow();
  if (window == nullptr) return nullptr;
  DWORD owner = 0;
  DWORD thread = GetWindowThreadProcessId(window, &owner);
  if (thread == 0 || owner != pid) return nullptr;
  HANDLE process = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION | SYNCHRONIZE, FALSE, owner);
  if (process == nullptr) return nullptr;
  DWORD current_owner = 0;
  bool valid = WaitForSingleObject(process, 0) == WAIT_TIMEOUT &&
               GetWindowThreadProcessId(window, &current_owner) == thread &&
               current_owner == owner && GetForegroundWindow() == window;
  CloseHandle(process);
  if (!valid) return nullptr;
  HWND root = GetAncestor(window, GA_ROOTOWNER);
  return root != nullptr ? root : window;
}

// --- the prompt ----------------------------------------------------------------

enum : int {
  kIdTitle = 1921,
  kIdSubtitle = 1922,
  kIdDescription = 1923,
  kIdIcon = 1924,
  kIdStatus = 1925,
  kIdNegative = 1911,
  kIdCredential = 1912,
};

constexpr UINT kMsgMismatch = WM_APP + 0x1f1;    // a finger did not match
constexpr UINT kMsgBadCapture = WM_APP + 0x1f2;  // the reader could not read it
constexpr UINT kMsgDone = WM_APP + 0x1f3;        // wparam: the result

constexpr UINT_PTR kTimerFadeIn = 1, kTimerFadeOut = 2, kTimerShake = 3, kTimerHold = 4,
                   kTimerOwner = 5;
constexpr int kFrameMs = 15;
constexpr int kFadeStep = 40;      // alpha per frame: ~100 ms in, ~100 ms out
constexpr int kShakeFrames = 20;   // ~300 ms
constexpr int kHoldVerifiedMs = 500;
constexpr int kHoldLockoutMs = 1500;

enum class Look { kWaiting, kMismatch, kVerified, kLockout };

}  // namespace

struct Verification {
  // Fixed at Start.
  std::wstring title, subtitle, description, negative;
  bool credential_allowed = false;
  HWND owner = nullptr;
  ULONG session = 0;
  WinbioIdentity identity{};
  enum GesherUiLanguage language = GESHER_UI_EN;

  // The prompt's thread and window.
  HANDLE ui_thread = nullptr;
  HANDLE worker = nullptr;
  HANDLE ready = nullptr;     // set once the prompt is shown (or failed to be)
  bool shown = false;         // written before `ready`, read after it
  bool controls_ok = false;   // WM_INITDIALOG built every control
  HWND dialog = nullptr;      // owned by the prompt's thread
  std::atomic<HWND> dialog_handle{nullptr};

  // The first close request wins (-1 while none): a result constant.
  std::atomic<int> requested{-1};
  // The worker's final result, handed to the prompt; Next reports it once the
  // prompt is gone.
  std::atomic<int> outcome{kFailed};
  // True while the worker is in, or has committed to entering, WinBioVerify. The
  // handshake with `requested` lets a cancel either be seen by the worker before it
  // starts or reach an in-flight verify, so a cancel-before-start is never lost.
  std::atomic<bool> active{false};

  // Events for Next.
  std::mutex lock;
  std::condition_variable changed;
  std::deque<int> events;

  // The prompt's look (prompt thread only).
  GesherHostTheme theme{};
  GesherHostIcons icons{};
  HFONT title_font = nullptr;
  HFONT glyph_font = nullptr;
  int glyph_font_size = 0;
  Look look = Look::kWaiting;
  const wchar_t* status_text = nullptr;
  int alpha = 0;
  int shake_frame = 0;
  RECT icon_home{};
  bool animate = true;
};

namespace {

void Push(Verification* v, int event) {
  {
    std::lock_guard<std::mutex> guard(v->lock);
    v->events.push_back(event);
  }
  v->changed.notify_all();
}

// Asks the reader to stop: the worker's WinBioVerify returns WINBIO_E_CANCELED
// and the first requested reason becomes the result.
void RequestClose(Verification* v, int reason) {
  int none = -1;
  if (!v->requested.compare_exchange_strong(none, reason)) return;
  // Cancel only when the worker is in or entering WinBioVerify. If it has not yet
  // committed (active == false), its re-check of `requested` after setting `active`
  // makes it see this request and stop before verifying; issuing a cancel now would
  // be consumed by no operation and lost, stranding the worker when it then blocks.
  // Sequentially-consistent ordering between this CAS/load and the worker's
  // store(active)/load(requested) guarantees one side observes the other.
  if (v->active.load()) {
    HRESULT hr = Api()->cancel(v->session);
    if (FAILED(hr)) Log("WinBioCancel", hr);
  }
}

DWORD WINAPI VerifyThread(void* parameter) {
  Verification* v = static_cast<Verification*>(parameter);
  const WinbioApi* api = Api();
  int failures = 0;
  int result = kFailed;
  for (;;) {
    int requested = v->requested.load();
    if (requested != -1) {
      result = requested;
      break;
    }
    ULONG unit = 0;
    BOOLEAN match = FALSE;
    ULONG reject = 0;
    // Commit to verifying, then re-check: if a cancel set `requested` in the window
    // since the check above, stop here instead of entering a verify that only a
    // (now-lost) cancel could unblock.
    v->active.store(true);
    if (v->requested.load() != -1) {
      v->active.store(false);
      result = v->requested.load();
      break;
    }
    // Blocks until the prompt has focus and a finger is on the reader.
    HRESULT hr = api->verify(v->session, &v->identity, kSubtypeAny, &unit, &match, &reject);
    v->active.store(false);
    if (SUCCEEDED(hr) && match) {
      result = kVerified;
      break;
    }
    if (hr == kNoMatch || (SUCCEEDED(hr) && !match)) {
      Push(v, kEventFailedAttempt);
      if (++failures >= kMaxFailedAttempts) {
        result = kLockout;
        break;
      }
      PostMessageW(v->dialog_handle.load(), kMsgMismatch, 0, 0);
      continue;
    }
    if (hr == kBadCapture) {
      PostMessageW(v->dialog_handle.load(), kMsgBadCapture, 0, 0);
      continue;
    }
    if (hr == kCanceledHr) {
      requested = v->requested.load();
      result = requested != -1 ? requested : kCanceled;
      break;
    }
    Log("WinBioVerify", hr);
    result = kFailed;
    break;
  }
  v->outcome.store(result);
  PostMessageW(v->dialog_handle.load(), kMsgDone, static_cast<WPARAM>(result), 0);
  return 0;
}

// --- drawing ---------------------------------------------------------------

struct Palette {
  COLORREF tint, ink;
};

Palette LookColors(const Verification* v) {
  if (v->theme.high_contrast) {
    return {GetSysColor(COLOR_WINDOW), GetSysColor(COLOR_WINDOWTEXT)};
  }
  switch (v->look) {
    case Look::kVerified:
      return {RGB(220, 250, 230), RGB(7, 148, 85)};
    case Look::kMismatch:
    case Look::kLockout:
      return {RGB(254, 228, 226), RGB(217, 45, 32)};
    default:
      return {RGB(232, 240, 254), GesherHostAccentColor(&v->theme)};
  }
}

COLORREF StatusColor(const Verification* v) {
  if (v->theme.high_contrast) return GetSysColor(COLOR_WINDOWTEXT);
  switch (v->look) {
    case Look::kVerified:
      return RGB(7, 148, 85);
    case Look::kMismatch:
    case Look::kLockout:
      return RGB(217, 45, 32);
    default:
      return GesherHostTextColor(&v->theme);
  }
}

// Segoe Fluent Icons (Windows 11), else Segoe MDL2 Assets (Windows 10).
HFONT GlyphFont(int pixels) {
  for (const wchar_t* face : {L"Segoe Fluent Icons", L"Segoe MDL2 Assets"}) {
    HFONT font = CreateFontW(-pixels, 0, 0, 0, FW_NORMAL, FALSE, FALSE, FALSE, DEFAULT_CHARSET,
                             OUT_TT_PRECIS, CLIP_DEFAULT_PRECIS, ANTIALIASED_QUALITY,
                             DEFAULT_PITCH, face);
    if (font == nullptr) continue;
    HDC dc = GetDC(nullptr);
    HGDIOBJ old = SelectObject(dc, font);
    wchar_t name[LF_FACESIZE] = {};
    GetTextFaceW(dc, LF_FACESIZE, name);
    SelectObject(dc, old);
    ReleaseDC(nullptr, dc);
    if (lstrcmpiW(name, face) == 0) return font;
    DeleteObject(font);
  }
  return nullptr;
}

// The round icon, drawn at 4x and reduced with HALFTONE for smooth edges.
void DrawIcon(Verification* v, const DRAWITEMSTRUCT* item) {
  const int width = item->rcItem.right - item->rcItem.left;
  const int height = item->rcItem.bottom - item->rcItem.top;
  const int scale = 4;
  const int big_w = width * scale, big_h = height * scale;
  HDC memory = CreateCompatibleDC(item->hDC);
  HBITMAP bitmap = CreateCompatibleBitmap(item->hDC, big_w, big_h);
  if (memory == nullptr || bitmap == nullptr) {
    if (bitmap != nullptr) DeleteObject(bitmap);
    if (memory != nullptr) DeleteDC(memory);
    FillRect(item->hDC, &item->rcItem, GesherHostSurface(&v->theme));
    return;
  }
  HGDIOBJ old_bitmap = SelectObject(memory, bitmap);
  RECT all = {0, 0, big_w, big_h};
  FillRect(memory, &all, GesherHostSurface(&v->theme));

  Palette colors = LookColors(v);
  const int diameter = (width < height ? width : height) * scale;
  const int left = (big_w - diameter) / 2, top = (big_h - diameter) / 2;
  HBRUSH tint = CreateSolidBrush(colors.tint);
  HPEN ring = CreatePen(PS_SOLID, v->theme.high_contrast ? 2 * scale : 0, colors.ink);
  HGDIOBJ old_brush = SelectObject(memory, tint);
  HGDIOBJ old_pen = SelectObject(memory, v->theme.high_contrast ? static_cast<HGDIOBJ>(ring)
                                                                : GetStockObject(NULL_PEN));
  Ellipse(memory, left, top, left + diameter, top + diameter);
  SelectObject(memory, old_pen);
  SelectObject(memory, old_brush);
  DeleteObject(ring);
  DeleteObject(tint);

  const int glyph_pixels = diameter * 52 / 100;
  if (v->glyph_font == nullptr || v->glyph_font_size != glyph_pixels) {
    if (v->glyph_font != nullptr) DeleteObject(v->glyph_font);
    v->glyph_font = GlyphFont(glyph_pixels);
    v->glyph_font_size = glyph_pixels;
  }
  // Fingerprint (E928) while waiting or after a miss; CheckMark (E73E) once verified.
  const wchar_t glyph[2] = {v->look == Look::kVerified ? L'\xE73E' : L'\xE928', 0};
  RECT circle = {left, top, left + diameter, top + diameter};
  SetBkMode(memory, TRANSPARENT);
  SetTextColor(memory, colors.ink);
  if (v->glyph_font != nullptr) {
    HGDIOBJ old_font = SelectObject(memory, v->glyph_font);
    DrawTextW(memory, glyph, 1, &circle, DT_CENTER | DT_VCENTER | DT_SINGLELINE | DT_NOPREFIX);
    SelectObject(memory, old_font);
  }

  SetStretchBltMode(item->hDC, HALFTONE);
  SetBrushOrgEx(item->hDC, 0, 0, nullptr);
  StretchBlt(item->hDC, item->rcItem.left, item->rcItem.top, width, height, memory, 0, 0,
             big_w, big_h, SRCCOPY);
  SelectObject(memory, old_bitmap);
  DeleteObject(bitmap);
  DeleteDC(memory);
}

void SetLook(Verification* v, Look look, const wchar_t* status) {
  v->look = look;
  v->status_text = status;
  SetDlgItemTextW(v->dialog, kIdStatus, status);
  InvalidateRect(GetDlgItem(v->dialog, kIdIcon), nullptr, FALSE);
  InvalidateRect(GetDlgItem(v->dialog, kIdStatus), nullptr, TRUE);
}

void Close(Verification* v) {
  if (v->animate && v->alpha > 0) {
    KillTimer(v->dialog, kTimerFadeIn);
    SetTimer(v->dialog, kTimerFadeOut, kFrameMs, nullptr);
  } else {
    DestroyWindow(v->dialog);
  }
}

// Centers the prompt over the app's window, inside that monitor's work area.
void PlaceOverOwner(Verification* v) {
  RECT owner_rect, own;
  if (!GetWindowRect(v->owner, &owner_rect) || !GetWindowRect(v->dialog, &own)) return;
  const int w = own.right - own.left, h = own.bottom - own.top;
  int x = owner_rect.left + (owner_rect.right - owner_rect.left - w) / 2;
  int y = owner_rect.top + (owner_rect.bottom - owner_rect.top - h) / 2;
  MONITORINFO monitor{};
  monitor.cbSize = sizeof(monitor);
  if (GetMonitorInfoW(MonitorFromWindow(v->owner, MONITOR_DEFAULTTONEAREST), &monitor)) {
    const RECT& work = monitor.rcWork;
    if (x + w > work.right) x = work.right - w;
    if (y + h > work.bottom) y = work.bottom - h;
    if (x < work.left) x = work.left;
    if (y < work.top) y = work.top;
  }
  SetWindowPos(v->dialog, nullptr, x, y, 0, 0, SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
}

bool CreateControls(HWND dialog, Verification* v) {
  GesherHostThemeInit(&v->theme, dialog);
  const bool rtl = GesherUiRtl(v->language) != 0;
  const DWORD reading = rtl ? WS_EX_RTLREADING : 0;
  const DWORD centered = SS_CENTER | SS_NOPREFIX;
  // Layout in dialog units; the dialog is 200 x 168.
  int y = 10;
  HWND title = GesherHostControl(dialog, reading, L"STATIC", v->title.c_str(),
                                 centered | SS_ENDELLIPSIS, kIdTitle, 12, y, 176, 14);
  y += 16;
  if (!v->subtitle.empty()) {
    GesherHostControl(dialog, reading, L"STATIC", v->subtitle.c_str(),
                      centered | SS_ENDELLIPSIS, kIdSubtitle, 12, y, 176, 10);
    y += 11;
  }
  if (!v->description.empty()) {
    GesherHostControl(dialog, reading, L"STATIC", v->description.c_str(), centered,
                      kIdDescription, 12, y, 176, 20);
    y += 21;
  }
  y += 4;
  HWND icon = GesherHostControl(dialog, 0, L"STATIC", L"", SS_OWNERDRAW, kIdIcon,
                                78, y, 44, 40);
  y += 44;
  v->status_text = GesherUiText(v->language, "fingerprint_touch");
  HWND status = GesherHostControl(dialog, reading, L"STATIC", v->status_text, centered,
                                  kIdStatus, 12, y, 176, 20);
  y += 26;
  // The app's negative button, or the prompt's own Cancel; "Use PIN" when allowed.
  const wchar_t* negative = !v->negative.empty() ? v->negative.c_str()
                                                 : GesherUiText(v->language, "fingerprint_cancel");
  HWND negative_button = nullptr, credential_button = nullptr;
  if (v->credential_allowed) {
    // Reading order: the credential first (left in LTR, right in RTL).
    const int credential_x = rtl ? 102 : 18, negative_x = rtl ? 18 : 102;
    credential_button = GesherHostControl(
        dialog, 0, L"BUTTON", GesherUiText(v->language, "fingerprint_use_credential"),
        BS_OWNERDRAW | WS_TABSTOP, kIdCredential, credential_x, y, 80, 22);
    negative_button = GesherHostControl(dialog, 0, L"BUTTON", negative,
                                        BS_OWNERDRAW | WS_TABSTOP, kIdNegative, negative_x, y,
                                        80, 22);
  } else {
    negative_button = GesherHostControl(dialog, 0, L"BUTTON", negative,
                                        BS_OWNERDRAW | WS_TABSTOP, kIdNegative, 60, y, 80, 22);
  }
  y += 30;
  if (title == nullptr || icon == nullptr || status == nullptr || negative_button == nullptr ||
      (v->credential_allowed && credential_button == nullptr)) {
    return false;
  }
  GesherHostSetFont(title, &v->title_font, 125, FW_SEMIBOLD);
  // Fit the dialog to its content.
  RECT client = {0, 0, 200, y};
  MapDialogRect(dialog, &client);
  RECT frame = client;
  AdjustWindowRectEx(&frame, static_cast<DWORD>(GetWindowLongPtrW(dialog, GWL_STYLE)), FALSE,
                     static_cast<DWORD>(GetWindowLongPtrW(dialog, GWL_EXSTYLE)));
  SetWindowPos(dialog, nullptr, 0, 0, frame.right - frame.left, frame.bottom - frame.top,
               SWP_NOMOVE | SWP_NOZORDER | SWP_NOACTIVATE);
  GetWindowRect(icon, &v->icon_home);
  MapWindowPoints(nullptr, dialog, reinterpret_cast<POINT*>(&v->icon_home), 2);
  SetFocus(negative_button);
  return true;
}

INT_PTR CALLBACK PromptProc(HWND dialog, UINT message, WPARAM wparam, LPARAM lparam) {
  Verification* v = reinterpret_cast<Verification*>(GetWindowLongPtrW(dialog, DWLP_USER));
  if (message == WM_INITDIALOG) {
    v = reinterpret_cast<Verification*>(lparam);
    SetWindowLongPtrW(dialog, DWLP_USER, reinterpret_cast<LONG_PTR>(v));
    v->dialog = dialog;
    v->controls_ok = CreateControls(dialog, v);
    if (!v->controls_ok) return FALSE;  // the prompt's thread destroys it
    GesherHostSetIcons(dialog, &v->icons);
    BOOL animations = TRUE;
    SystemParametersInfoW(SPI_GETCLIENTAREAANIMATION, 0, &animations, 0);
    v->animate = animations != FALSE && !v->theme.high_contrast;
    if (v->animate) {
      SetWindowLongPtrW(dialog, GWL_EXSTYLE, GetWindowLongPtrW(dialog, GWL_EXSTYLE) | WS_EX_LAYERED);
      SetLayeredWindowAttributes(dialog, 0, 0, LWA_ALPHA);
      SetTimer(dialog, kTimerFadeIn, kFrameMs, nullptr);
    } else {
      v->alpha = 255;
    }
    SetTimer(dialog, kTimerOwner, 500, nullptr);
    return FALSE;  // focus was set
  }
  if (v == nullptr) return FALSE;
  switch (message) {
    case kMsgMismatch:
      SetLook(v, Look::kMismatch, GesherUiText(v->language, "fingerprint_not_recognized"));
      if (v->animate) {
        v->shake_frame = 0;
        SetTimer(dialog, kTimerShake, kFrameMs, nullptr);
      }
      return TRUE;
    case kMsgBadCapture:
      SetLook(v, Look::kWaiting, GesherUiText(v->language, "fingerprint_bad_capture"));
      return TRUE;
    case kMsgDone: {
      const int result = static_cast<int>(wparam);
      EnableWindow(GetDlgItem(dialog, kIdNegative), FALSE);
      EnableWindow(GetDlgItem(dialog, kIdCredential), FALSE);
      if (result == kVerified) {
        SetLook(v, Look::kVerified, GesherUiText(v->language, "fingerprint_verified"));
        SetTimer(dialog, kTimerHold, kHoldVerifiedMs, nullptr);
      } else if (result == kLockout) {
        SetLook(v, Look::kLockout, GesherUiText(v->language, "fingerprint_lockout"));
        SetTimer(dialog, kTimerHold, kHoldLockoutMs, nullptr);
      } else {
        DestroyWindow(dialog);  // a cancel: no lingering
      }
      return TRUE;
    }
    case WM_TIMER:
      switch (wparam) {
        case kTimerFadeIn:
          v->alpha = v->alpha + kFadeStep > 255 ? 255 : v->alpha + kFadeStep;
          SetLayeredWindowAttributes(dialog, 0, static_cast<BYTE>(v->alpha), LWA_ALPHA);
          if (v->alpha == 255) KillTimer(dialog, kTimerFadeIn);
          return TRUE;
        case kTimerFadeOut:
          v->alpha = v->alpha - kFadeStep < 0 ? 0 : v->alpha - kFadeStep;
          SetLayeredWindowAttributes(dialog, 0, static_cast<BYTE>(v->alpha), LWA_ALPHA);
          if (v->alpha == 0) DestroyWindow(dialog);
          return TRUE;
        case kTimerShake: {
          // A damped side-to-side shake of the icon, as a phone's prompt does.
          const int frame = ++v->shake_frame;
          HWND icon = GetDlgItem(dialog, kIdIcon);
          int offset = 0;
          if (frame >= kShakeFrames) {
            KillTimer(dialog, kTimerShake);
          } else {
            const double amplitude = (v->icon_home.right - v->icon_home.left) * 0.12;
            offset = static_cast<int>(sin(frame * 1.25) * amplitude *
                                      (1.0 - static_cast<double>(frame) / kShakeFrames));
          }
          SetWindowPos(icon, nullptr, v->icon_home.left + offset, v->icon_home.top, 0, 0,
                       SWP_NOSIZE | SWP_NOZORDER | SWP_NOACTIVATE);
          return TRUE;
        }
        case kTimerHold:
          KillTimer(dialog, kTimerHold);
          Close(v);
          return TRUE;
        case kTimerOwner:
          // The app's window is gone (the app ended): end the prompt.
          if (!IsWindow(v->owner)) {
            RequestClose(v, kCanceled);
            return TRUE;
          }
          // The app showed another window after the prompt (its own fingerprint
          // dialog, with FingerprintManager): it came up over the prompt and took
          // the foreground, and the reader gives samples to the focused process
          // only. Put the prompt back over the app's windows.
          if (v->requested.load() < 0) {
            HWND front = GetForegroundWindow();
            DWORD front_pid = 0, owner_pid = 0;
            if (front != nullptr && front != dialog &&
                GetWindowThreadProcessId(front, &front_pid) != 0 &&
                GetWindowThreadProcessId(v->owner, &owner_pid) != 0 && front_pid == owner_pid) {
              SetWindowPos(dialog, HWND_TOP, 0, 0, 0, 0, SWP_NOMOVE | SWP_NOSIZE | SWP_NOACTIVATE);
              SetForegroundWindow(dialog);
            }
          }
          return TRUE;
      }
      break;
    case WM_COMMAND:
      switch (LOWORD(wparam)) {
        case kIdNegative:
          RequestClose(v, v->negative.empty() ? kUserCanceled : kNegative);
          return TRUE;
        case kIdCredential:
          RequestClose(v, kUseCredential);
          return TRUE;
        case IDCANCEL:  // Esc
          RequestClose(v, kUserCanceled);
          return TRUE;
      }
      break;
    case WM_CLOSE:  // the close box
      RequestClose(v, kUserCanceled);
      return TRUE;
    case WM_CTLCOLORSTATIC: {
      const int id = GetDlgCtrlID(reinterpret_cast<HWND>(lparam));
      if (id == kIdSubtitle || id == kIdDescription || id == kIdStatus) {
        HDC dc = reinterpret_cast<HDC>(wparam);
        SetTextColor(dc, id == kIdStatus ? StatusColor(v)
                         : v->theme.high_contrast ? GetSysColor(COLOR_WINDOWTEXT)
                                                  : RGB(71, 84, 103));
        SetBkColor(dc, v->theme.high_contrast ? GetSysColor(COLOR_WINDOW) : RGB(255, 255, 255));
        return reinterpret_cast<INT_PTR>(GesherHostSurface(&v->theme));
      }
      break;
    }
    case WM_DRAWITEM:
      if (wparam == kIdIcon) {
        DrawIcon(v, reinterpret_cast<const DRAWITEMSTRUCT*>(lparam));
        return TRUE;
      }
      break;
    case GESHER_HOST_REFONT:
      GesherHostSetFont(GetDlgItem(dialog, kIdTitle), &v->title_font, 125, FW_SEMIBOLD);
      return TRUE;
    case WM_DESTROY:
      KillTimer(dialog, kTimerOwner);
      if (v->title_font != nullptr) DeleteObject(v->title_font);
      if (v->glyph_font != nullptr) DeleteObject(v->glyph_font);
      v->title_font = v->glyph_font = nullptr;
      GesherHostThemeDispose(&v->theme);
      PostQuitMessage(0);
      return TRUE;
  }
  return GesherHostThemeEvent(dialog, &v->theme, message, wparam, lparam, -1);
}

// The prompt's thread: shows the prompt, runs the verification beside it, and
// reports the result once the prompt is gone.
DWORD WINAPI PromptThread(void* parameter) {
  Verification* v = static_cast<Verification*>(parameter);
  union {
    DWORD alignment;
    WORD words[160];
  } buffer = {};
  DLGTEMPLATE* tmpl = reinterpret_cast<DLGTEMPLATE*>(buffer.words);
  tmpl->style = WS_POPUP | WS_CAPTION | WS_SYSMENU | DS_MODALFRAME | DS_SETFONT;
  tmpl->dwExtendedStyle = GesherUiRtl(v->language) ? WS_EX_RTLREADING : 0;
  tmpl->cx = 200;
  tmpl->cy = 168;
  WORD* at = reinterpret_cast<WORD*>(tmpl + 1);
  *at++ = 0;  // no menu
  *at++ = 0;  // the default dialog class
  const wchar_t* caption = GesherUiText(v->language, "fingerprint_window_title");
  const wchar_t font[] = L"Segoe UI";
  const size_t caption_chars = wcslen(caption) + 1;
  const size_t needed = static_cast<size_t>(at - buffer.words) + caption_chars + 1 +
                        sizeof(font) / sizeof(font[0]);
  HWND dialog = nullptr;
  if (needed <= sizeof(buffer.words) / sizeof(buffer.words[0])) {
    for (size_t i = 0; i < caption_chars; ++i) *at++ = caption[i];
    *at++ = 9;  // point size
    for (size_t i = 0; i < sizeof(font) / sizeof(font[0]); ++i) *at++ = font[i];
    GesherHostLoadIcons(&v->icons);
    // Modeless and owned by the app's window: it stays above it without
    // disabling a window of another process.
    dialog = CreateDialogIndirectParamW(GetModuleHandleW(nullptr), tmpl, v->owner, PromptProc,
                                        reinterpret_cast<LPARAM>(v));
    if (dialog != nullptr && !v->controls_ok) {
      DestroyWindow(dialog);
      dialog = nullptr;
    }
  }
  if (dialog == nullptr) {
    GesherHostFreeIcons(&v->icons);
    v->shown = false;
    SetEvent(v->ready);
    return 0;
  }
  v->dialog_handle.store(dialog);
  PlaceOverOwner(v);
  ShowWindow(dialog, SW_SHOWNORMAL);
  // The framework gives samples to the focused process: take the foreground
  // from the app's window, as Gesher's consent dialogs do.
  if (!SetForegroundWindow(dialog)) {
    FLASHWINFO flash = {sizeof(flash), dialog, FLASHW_TRAY, 3, 0};
    FlashWindowEx(&flash);
  }
  v->worker = CreateThread(nullptr, 0, VerifyThread, v, 0, nullptr);
  if (v->worker == nullptr) {
    DestroyWindow(dialog);
    MSG drain;
    while (PeekMessageW(&drain, nullptr, 0, 0, PM_REMOVE)) {
    }
    GesherHostFreeIcons(&v->icons);
    v->dialog_handle.store(nullptr);
    v->shown = false;
    SetEvent(v->ready);
    return 0;
  }
  v->shown = true;
  SetEvent(v->ready);

  MSG msg;
  while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
    if (!IsDialogMessageW(dialog, &msg)) {
      TranslateMessage(&msg);
      DispatchMessageW(&msg);
    }
  }
  // The prompt is gone. If it went before the reader answered (it should not),
  // stop the reader so the worker returns.
  if (WaitForSingleObject(v->worker, 0) == WAIT_TIMEOUT) RequestClose(v, kCanceled);
  WaitForSingleObject(v->worker, INFINITE);
  v->dialog_handle.store(nullptr);
  GesherHostFreeIcons(&v->icons);
  Push(v, v->outcome.load());
  return 0;
}

}  // namespace

int Availability(HRESULT* hr) {
  *hr = S_OK;
  const WinbioApi* api = Api();
  if (api == nullptr) return kNoHardware;
  WinbioUnitSchema* units = nullptr;
  SIZE_T count = 0;
  HRESULT r = api->enum_units(kTypeFingerprint, &units, &count);
  if (FAILED(r)) {
    Log("WinBioEnumBiometricUnits", r);
    *hr = r;
    return -1;
  }
  if (count == 0) {
    if (units != nullptr) api->free(units);
    return kNoHardware;
  }
  WinbioIdentity identity;
  if (!CurrentUser(&identity)) {
    api->free(units);
    *hr = HRESULT_FROM_WIN32(GetLastError());
    return -1;
  }
  ULONG session = 0;
  r = api->open_session(kTypeFingerprint, kPoolSystem, kFlagDefault, nullptr, 0,
                        kDatabaseDefault, &session);
  if (FAILED(r)) {
    Log("WinBioOpenSession", r);
    api->free(units);
    *hr = r;
    return -1;
  }
  int answer = kNotEnrolled;
  for (SIZE_T i = 0; i < count && answer != kAvailable; ++i) {
    UCHAR* subfactors = nullptr;
    SIZE_T enrolled = 0;
    r = api->enum_enrollments(session, units[i].unit_id, &identity, &subfactors, &enrolled);
    if (subfactors != nullptr) api->free(subfactors);
    if (SUCCEEDED(r) && enrolled > 0) {
      answer = kAvailable;
    } else if (FAILED(r) && r != kUnknownId) {
      Log("WinBioEnumEnrollments", r);
      *hr = r;
      answer = -1;
    }
  }
  api->close_session(session);
  api->free(units);
  return answer;
}

Verification* Start(DWORD pid, const Prompt& prompt, StartFailure* failure, HRESULT* hr) {
  *failure = StartFailure::kNone;
  *hr = S_OK;
  const WinbioApi* api = Api();
  if (api == nullptr) {
    *failure = StartFailure::kWindows;
    *hr = HRESULT_FROM_WIN32(ERROR_MOD_NOT_FOUND);
    return nullptr;
  }
  HWND owner = ForegroundWindowOf(pid);
  if (owner == nullptr) {
    *failure = StartFailure::kNotForeground;
    return nullptr;
  }
  Verification* v = new Verification;
  v->title = prompt.title != nullptr ? prompt.title : L"";
  v->subtitle = prompt.subtitle != nullptr ? prompt.subtitle : L"";
  v->description = prompt.description != nullptr ? prompt.description : L"";
  v->negative = prompt.negative != nullptr ? prompt.negative : L"";
  v->credential_allowed = prompt.credential_allowed;
  v->owner = owner;
  v->language = GesherUiCurrentLanguage();
  if (!CurrentUser(&v->identity)) {
    *failure = StartFailure::kWindows;
    *hr = HRESULT_FROM_WIN32(GetLastError());
    delete v;
    return nullptr;
  }
  HRESULT r = api->open_session(kTypeFingerprint, kPoolSystem, kFlagDefault, nullptr, 0,
                                kDatabaseDefault, &v->session);
  if (FAILED(r)) {
    Log("WinBioOpenSession", r);
    *failure = StartFailure::kWindows;
    *hr = r;
    delete v;
    return nullptr;
  }
  v->ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
  v->ui_thread = v->ready != nullptr ? CreateThread(nullptr, 0, PromptThread, v, 0, nullptr)
                                     : nullptr;
  if (v->ui_thread != nullptr) WaitForSingleObject(v->ready, INFINITE);
  if (v->ui_thread == nullptr || !v->shown) {
    if (v->ui_thread != nullptr) {
      WaitForSingleObject(v->ui_thread, INFINITE);
      CloseHandle(v->ui_thread);
    }
    if (v->ready != nullptr) CloseHandle(v->ready);
    api->close_session(v->session);
    *failure = StartFailure::kWindows;
    *hr = HRESULT_FROM_WIN32(ERROR_CANNOT_MAKE);
    delete v;
    return nullptr;
  }
  return v;
}

int Next(Verification* v) {
  std::unique_lock<std::mutex> guard(v->lock);
  v->changed.wait(guard, [v] { return !v->events.empty(); });
  int event = v->events.front();
  v->events.pop_front();
  return event;
}

void Cancel(Verification* v) {
  RequestClose(v, kCanceled);
}

void Release(Verification* v) {
  // Next has reported the result, so the prompt's thread has ended.
  WaitForSingleObject(v->ui_thread, INFINITE);
  CloseHandle(v->ui_thread);
  if (v->worker != nullptr) CloseHandle(v->worker);
  CloseHandle(v->ready);
  Api()->close_session(v->session);
  delete v;
}

}  // namespace gesher::devices::fingerprint
