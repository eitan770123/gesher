// Copyright (C) 2026 The Gesher Authors; SPDX-License-Identifier: Apache-2.0
#pragma once
#include <windows.h>
#include <dwmapi.h>
#include <cstring>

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
}

inline bool ClassicFrame(HWND hwnd) {
  using Query = HRESULT(WINAPI*)(HWND, DWORD, PVOID, DWORD);
  static const auto query = [] {
    HMODULE module = LoadLibraryExW(L"dwmapi.dll", nullptr, LOAD_LIBRARY_SEARCH_SYSTEM32);
    FARPROC address = module ? GetProcAddress(module, "DwmGetWindowAttribute") : nullptr;
    Query result = nullptr;
    std::memcpy(&result, &address, sizeof(result));
    return result;
  }();
  BOOL enabled = TRUE;
  if (!query || FAILED(query(hwnd, DWMWA_NCRENDERING_ENABLED, &enabled, sizeof(enabled))) ||
      enabled || IsIconic(hwnd)) return false;
  HIGHCONTRASTW contrast{};
  contrast.cbSize = sizeof(contrast);
  return SystemParametersInfoW(SPI_GETHIGHCONTRAST, sizeof(contrast), &contrast, 0) &&
         !(contrast.dwFlags & HCF_HIGHCONTRASTON);
}

inline void PaintFlatCaption(HWND hwnd, int hot = 0) {
  if (!ClassicFrame(hwnd)) return;
  RECT w{}, client{};
  POINT pt{};
  if (!GetWindowRect(hwnd, &w) || !GetClientRect(hwnd, &client) || !ClientToScreen(hwnd, &pt)) return;
  const int width = w.right - w.left, height = w.bottom - w.top;
  int left = pt.x - w.left, top = pt.y - w.top;
  if (left < 0 || top < 1 || width < 1 || height < 1) return;
  TITLEBARINFOEX title{};
  title.cbSize = sizeof(title);
  SendMessageW(hwnd, WM_GETTITLEBARINFOEX, 0, reinterpret_cast<LPARAM>(&title));
  RECT buttons[3] = {title.rgrect[2], title.rgrect[3], title.rgrect[5]};
  // A modal dialog with a system menu has only the close button. Windows
  // reports empty rectangles for its absent minimize and maximize buttons.
  const LONG_PTR style = GetWindowLongPtrW(hwnd, GWL_STYLE);
  const int first = (style & (WS_MINIMIZEBOX | WS_MAXIMIZEBOX)) ? 0 : 2;
  for (int i = first; i < 3; ++i) {
    RECT& rect = buttons[i];
    OffsetRect(&rect, -w.left, -w.top);
    if (rect.right <= rect.left || rect.left < 0 || rect.right > width ||
        rect.top < 0 || rect.bottom > top) return;
  }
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
  const COLORREF bg = active ? RGB(242,245,248) : RGB(247,247,247);
  const COLORREF ink = active ? RGB(32,38,46) : RGB(100,106,116);
  HBRUSH brush = static_cast<HBRUSH>(GetStockObject(DC_BRUSH));
  SetDCBrushColor(dc, bg);
  RECT bar{0, 0, width, top};
  FillRect(dc, &bar, brush);
  RECT side{0, top, left, height};
  FillRect(dc, &side, brush);
  side = {left + client.right, top, width, height};
  FillRect(dc, &side, brush);
  side = {0, top + client.bottom, width, height};
  FillRect(dc, &side, brush);
  SetDCBrushColor(dc, RGB(176,184,195));
  FrameRect(dc, &bounds, brush);
  const int cy = (buttons[2].top + buttons[2].bottom) / 2;
  const bool rtl = buttons[2].left < width / 2;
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
      SetDCBrushColor(dc, i == 2 ? RGB(196,43,28) : RGB(219,225,232));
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
}  // namespace gesher::window_presentation
