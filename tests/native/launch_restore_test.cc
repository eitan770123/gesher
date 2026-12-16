// SPDX-License-Identifier: Apache-2.0
// Compile as a console test, with the same Windows libraries as gesher-launch.
#include "../../compat/shell/gesher_launch.cc"

int main() {
  if (FAILED(CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED))) return 1;
  WNDCLASSW wc = {};
  wc.hInstance = GetModuleHandleW(nullptr);
  wc.lpfnWndProc = DefWindowProcW;
  wc.lpszClassName = L"GesherWindow";
  if (!RegisterClassW(&wc)) return 2;
  wchar_t module[32768];
  if (!GetModuleFileNameW(nullptr, module, 32768)) return 3;
  std::wstring id = L"Gesher.App.test.restore." + std::to_wstring(GetCurrentProcessId());
  auto make = [&]() {
    HWND h = CreateWindowW(wc.lpszClassName, L"Gesher restore test", WS_OVERLAPPEDWINDOW,
                           -24000, -24000, 200, 120, nullptr, nullptr, wc.hInstance, nullptr);
    if (h) {
      SetWindowAppUserModelId(h, id);
      ShowWindow(h, SW_SHOWMINNOACTIVE);
    }
    return h;
  };
  HWND first = make(), second = make();
  if (!first || !second || !IsIconic(first)) return 4;
  const std::vector<HWND> before;
  WindowSearch two = {nullptr, &id, &before, nullptr, true};
  EnumWindows(FindAppWindow, reinterpret_cast<LPARAM>(&two));
  if (!two.multiple) return 5;
  DestroyWindow(second);
  WindowSearch one = {nullptr, &id, &before, nullptr, true};
  if (!EnumWindows(FindAppWindow, reinterpret_cast<LPARAM>(&one)) ||
      one.multiple || one.found != first) return 6;
  if (RestoreRunningWindow(first, L"other.exe", id) ||
      RestoreRunningWindow(first, module, id + L".other")) return 7;
  EnableWindow(first, FALSE);
  if (RestoreRunningWindow(first, module, id)) return 8;
  EnableWindow(first, TRUE);
  const ULONGLONG start = GetTickCount64();
  if (!RestoreRunningWindow(first, module, id)) return 9;
  while (IsIconic(first) && GetTickCount64() - start < 2000) {
    MSG msg;
    if (PeekMessageW(&msg, nullptr, 0, 0, PM_REMOVE)) DispatchMessageW(&msg);
    else Sleep(1);
  }
  if (IsIconic(first) || RestoreRunningWindow(first, module, id)) return 10;
  std::printf("PASS: unique window restored in %llu ms\n", GetTickCount64() - start);
  DestroyWindow(first);
  CoUninitialize();
  return 0;
}
