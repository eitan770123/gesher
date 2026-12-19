// Copyright (C) 2026 The Gesher Authors; SPDX-License-Identifier: Apache-2.0
#pragma once
#include <windows.h>
#include <dwmapi.h>
#include <cstring>
#include "../../windows/host_dialog_theme.h"

namespace gesher::window_presentation {
// Some protected desktop processes get classic non-client drawing even
// on a composed desktop. Keep Windows hit testing, menu and resize geometry.
inline void PreferNativeCaption(HWND hwnd) {
  HIGHCONTRASTW contrast{};
  contrast.cbSize = sizeof(contrast);
  if (!SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(contrast), &contrast, 0) ||
      (contrast.dwFlags & HCF_HIGHCONTRASTON)) return;
  HMODULE module = LoadLibraryExW(L"dwmapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
  if (!module) return;
  using Set = HRESULT(WINAPI*)(HWND, DWORD, LPCVOID, DWORD);
  FARPROC address = GetProcAddress(module, "DwmSetWindowAttribute");
  Set set = nullptr;
  std::memcpy(&set, &address, sizeof(set));
  const DWMNCRENDERINGPOLICY policy = DWMNCRP_ENABLED;
  if (set) set(hwnd, DWMWA_NCRENDERING_POLICY, &policy, sizeof(policy));
  FreeLibrary(module);
  GesherHostApplyCaption(hwnd);  // the shell splash's native corner, text and caption colors
}

inline bool ClassicFrame(HWND hwnd) {
  if (!hwnd || IsIconic(hwnd)) return false;
  using Query = HRESULT(WINAPI*)(HWND, DWORD, PVOID, DWORD);
  static const auto query = [] {
    HMODULE module = LoadLibraryExW(L"dwmapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    FARPROC address = module ? GetProcAddress(module, "DwmGetWindowAttribute") : nullptr;
    Query result = nullptr;
    std::memcpy(&result, &address, sizeof(result));
    return result;
  }();
  // A protected app can have no access to the compositor at all. Only defer
  // to DWM when it actually owns the frame. Respect system contrast either way.
  BOOL enabled = FALSE;
  if (query && SUCCEEDED(query(hwnd, DWMWA_NCRENDERING_ENABLED, &enabled, sizeof(enabled))) &&
      enabled) return false;
  HIGHCONTRASTW contrast{};
  contrast.cbSize = sizeof(contrast);
  return SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(contrast), &contrast, 0) &&
         !(contrast.dwFlags & HCF_HIGHCONTRASTON);
}

// Use one layout for the paint and mouse paths. The classic system buttons
// are narrower than Windows 11's caption targets. Keep the outer resize edge.
struct CaptionLayout {
  RECT buttons[3]{};
  int first = 0;
  bool rtl = false;
  bool Init(HWND hwnd, const RECT& w, int top) {
    TITLEBARINFOEX title{};
    title.cbSize = sizeof(title);
    SendMessageW(hwnd, WM_GETTITLEBARINFOEX, 0, reinterpret_cast<LPARAM>(&title));
    const RECT close = title.rgrect[5];
    if (top < 2) return false;
    const int width = w.right - w.left;
    const int dpi = static_cast<int>(GetDpiForWindow(hwnd));
    const auto style = GetWindowLongPtrW(hwnd, GWL_STYLE);
    first = (style & (WS_MINIMIZEBOX | WS_MAXIMIZEBOX)) ? 0 : 2;
    const bool has_close = close.right > close.left && close.left >= w.left && close.right <= w.right;
    rtl = has_close && close.left - w.left < width / 2;
    // Dialogs use native mouse tracking, so keep their actual close target.
    if (first == 2) {
      if (!has_close) return false;
      buttons[2] = {close.left - w.left, 1, close.right - w.left, top};
      return true;
    }
    return LayoutButtons(width, top, dpi, rtl);
  }

  bool LayoutButtons(int width, int top, int dpi, bool mirrored) {
    rtl = mirrored;
    first = 0;
    int span = MulDiv(46, dpi, 96);
    const int available = (width - MulDiv(54, dpi, 96)) / 3;
    if (span > available) span = available;
    if (span < MulDiv(16, dpi, 96)) return false;
    for (int i = first; i < 3; ++i) {
      int x = rtl ? 1 + (2 - i) * span : width - 1 - (3 - i) * span;
      buttons[i] = {x, 1, x + span, top};
    }
    return true;
  }

  int Hit(POINT p) const {
    const int hits[] = {HTMINBUTTON, HTMAXBUTTON, HTCLOSE};
    for (int i = first; i < 3; ++i)
      if (PtInRect(&buttons[i], p)) return hits[i];
    return HTNOWHERE;
  }
};

inline int CaptionHit(HWND hwnd, POINT screen) {
  RECT w{};
  POINT client{};
  if (!GetWindowRect(hwnd, &w) || !PtInRect(&w, screen) || !ClientToScreen(hwnd, &client) ||
      screen.y >= client.y || !ClassicFrame(hwnd)) return HTNOWHERE;
  CaptionLayout layout;
  if (!layout.Init(hwnd, w, client.y - w.top)) return HTNOWHERE;
  return layout.Hit({screen.x - w.left, screen.y - w.top});
}

inline void PaintFlatCaption(HWND hwnd, int hot = 0) {
  if (!ClassicFrame(hwnd)) return;
  RECT w{}, client{};
  POINT pt{};
  if (!GetWindowRect(hwnd, &w) || !GetClientRect(hwnd, &client) || !ClientToScreen(hwnd, &pt)) return;
  const int width = w.right - w.left, height = w.bottom - w.top;
  int left = pt.x - w.left, top = pt.y - w.top;
  if (left < 0 || top < 1 || width < 1 || height < 1) return;
  CaptionLayout layout;
  if (!layout.Init(hwnd, w, top)) return;
  const auto& buttons = layout.buttons;
  const int first = layout.first;
  const bool active = GetForegroundWindow() == hwnd;
  const UINT dpi = GetDpiForWindow(hwnd);
  const auto dip = [dpi](int n) { return MulDiv(n, dpi, 96); };
  wchar_t text[512]{};
  GetWindowTextW(hwnd, text, 512);
  HICON icon = reinterpret_cast<HICON>(SendMessageW(hwnd, WM_GETICON, ICON_SMALL2, 0));
  if (!icon) icon = reinterpret_cast<HICON>(GetClassLongPtrW(hwnd, GCLP_HICONSM));
  HDC dc = GetWindowDC(hwnd);
  if (!dc) return;
  const int saved = SaveDC(dc);
  if (!saved) { ReleaseDC(hwnd, dc); return; }
  RECT bounds{0, 0, width, height};
  const COLORREF bg = RGB(255,255,255);
  const COLORREF ink = active ? RGB(16,24,40) : RGB(100,106,116);
  HBRUSH brush = static_cast<HBRUSH>(GetStockObject(DC_BRUSH));
  SetDCBrushColor(dc, bg);
  RECT bar{0, 0, width, top};
  FillRect(dc, &bar, brush);
  RECT side{0, top, left, height};
  FillRect(dc, &side, brush);
  side = {left + client.right, top, width, height};
  FillRect(dc, &side, brush);
  // The app's navigation bar also lives outside the client rectangle.
  side = {0, height - left, width, height};
  FillRect(dc, &side, brush);
  SetDCBrushColor(dc, RGB(176,184,195));
  FrameRect(dc, &bounds, brush);
  const int cy = (buttons[2].top + buttons[2].bottom) / 2;
  const bool rtl = layout.rtl;
  const int size = dip(16), pad = dip(9);
  if (icon) DrawIconEx(dc, rtl ? width-left-pad-size : left+pad, cy-size/2,
                       icon, size, size, 0, nullptr, DI_NORMAL);
  int start = left + pad + (icon ? size + pad : 0);
  RECT label{start, buttons[2].top, buttons[first].left - pad, buttons[2].bottom};
  if (rtl) { label.left = buttons[first].right + pad; label.right = width - start; }
  HFONT font = CreateFontW(-dip(13),0,0,0,FW_NORMAL,FALSE,FALSE,FALSE,DEFAULT_CHARSET,
      OUT_DEFAULT_PRECIS,CLIP_DEFAULT_PRECIS,CLEARTYPE_QUALITY,DEFAULT_PITCH,L"Segoe UI");
  if (font) SelectObject(dc, font);
  SetBkMode(dc, TRANSPARENT);
  SetTextColor(dc, ink);
  if (label.right > label.left)
    DrawTextW(dc, text, -1, &label, DT_SINGLELINE|DT_VCENTER|DT_END_ELLIPSIS|DT_NOPREFIX|
              (rtl ? DT_RIGHT|DT_RTLREADING : 0));
  const int hits[] = {HTMINBUTTON, HTMAXBUTTON, HTCLOSE};
  SelectObject(dc, GetStockObject(DC_PEN));
  SelectObject(dc, GetStockObject(NULL_BRUSH));
  for (int i = first; i < 3; ++i) {
    RECT r = buttons[i];
    int x = (r.left+r.right)/2, a = dip(5);
    if (hot == hits[i]) {
      SetDCBrushColor(dc, i == 2 ? RGB(196,43,28) : RGB(233,233,233));
      FillRect(dc, &r, brush);
    }
    SetDCPenColor(dc, hot == HTCLOSE && i == 2 ? RGB(255,255,255) : ink);
    if (i == 0) { MoveToEx(dc,x-a,cy,nullptr); LineTo(dc,x+a+1,cy); }
    if (i == 1) {
      if (IsZoomed(hwnd)) {
        MoveToEx(dc,x-a+2,cy-a+1,nullptr); LineTo(dc,x-a+2,cy-a);
        LineTo(dc,x+a,cy-a); LineTo(dc,x+a,cy+a-2); LineTo(dc,x+a-2,cy+a-2);
        Rectangle(dc,x-a,cy-a+2,x+a-1,cy+a+1);
      } else Rectangle(dc,x-a,cy-a,x+a+1,cy+a+1);
    }
    if (i == 2) {
      MoveToEx(dc,x-a,cy-a,nullptr); LineTo(dc,x+a+1,cy+a+1);
      MoveToEx(dc,x-a,cy+a,nullptr); LineTo(dc,x+a+1,cy-a-1);
    }
  }
  RestoreDC(dc, saved);
  if (font) DeleteObject(font);
  ReleaseDC(hwnd, dc);
}

// Handle the enlarged part of the controls too. Native non-client tracking
// otherwise checks the old, smaller button rectangles again on mouse-up.
inline bool CaptionMouse(HWND hwnd, UINT msg, WPARAM wp, LPARAM lp, LRESULT* result) {
  constexpr wchar_t press[] = L"GesherCaptionPressed";
  *result = 0;
  if (msg == WM_NCHITTEST) {
    const POINT screen{static_cast<short>(LOWORD(lp)), static_cast<short>(HIWORD(lp))};
    const int hit = CaptionHit(hwnd, screen);
    if (hit == HTNOWHERE) return false;
    const LRESULT original = DefWindowProcW(hwnd, msg, wp, lp);
    *result = (original >= HTLEFT && original <= HTBOTTOMRIGHT) ? original : hit;
    return true;
  }
  if ((msg == WM_NCLBUTTONDOWN || msg == WM_NCLBUTTONDBLCLK) &&
      (wp == HTCLOSE || wp == HTMINBUTTON || wp == HTMAXBUTTON)) {
    const POINT screen{static_cast<short>(LOWORD(lp)), static_cast<short>(HIWORD(lp))};
    if (CaptionHit(hwnd, screen) != static_cast<int>(wp)) return false;
    if (!SetPropW(hwnd, press, reinterpret_cast<HANDLE>(wp))) return false;
    SetCapture(hwnd);
    if (GetCapture() != hwnd) {
      RemovePropW(hwnd, press);
      return false;
    }
    PaintFlatCaption(hwnd, static_cast<int>(wp));
    return true;
  }
  if (msg == WM_CAPTURECHANGED && reinterpret_cast<HWND>(lp) == hwnd) return false;
  if (msg == WM_CANCELMODE || msg == WM_CAPTURECHANGED || msg == WM_NCDESTROY) {
    if (RemovePropW(hwnd, press) && msg != WM_NCDESTROY) PaintFlatCaption(hwnd);
    return false;
  }
  if (msg != WM_MOUSEMOVE && msg != WM_LBUTTONUP) return false;
  if (GetCapture() != hwnd) return false;
  const int button = static_cast<int>(reinterpret_cast<INT_PTR>(GetPropW(hwnd, press)));
  if (!button) return false;
  POINT p{static_cast<short>(LOWORD(lp)), static_cast<short>(HIWORD(lp))};
  const bool inside = ClientToScreen(hwnd, &p) && CaptionHit(hwnd, p) == button;
  if (msg == WM_MOUSEMOVE) {
    PaintFlatCaption(hwnd, inside ? button : 0);
    return true;
  }
  RemovePropW(hwnd, press);
  ReleaseCapture();
  PaintFlatCaption(hwnd);
  if (inside) {
    const auto style = GetWindowLongPtrW(hwnd, GWL_STYLE);
    if ((button == HTMINBUTTON && !(style & WS_MINIMIZEBOX)) ||
        (button == HTMAXBUTTON && !(style & WS_MAXIMIZEBOX))) return true;
    const WPARAM command = button == HTCLOSE ? SC_CLOSE : button == HTMINBUTTON ?
        SC_MINIMIZE : IsZoomed(hwnd) ? SC_RESTORE : SC_MAXIMIZE;
    PostMessageW(hwnd, WM_SYSCOMMAND, command, MAKELPARAM(p.x, p.y));
  }
  return true;
}
}  // namespace gesher::window_presentation
