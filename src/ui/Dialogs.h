#pragma once
#include <string>
#include <windows.h>

namespace nsx::ui::dialogs {

// Native dialogs. Return an empty string when the user cancels.
std::string openCaptureFile(HWND owner);
std::string saveCaptureFile(HWND owner, const std::string& suggestedName);
std::string chooseFolder(HWND owner);

void openInExplorer(const std::string& path);
void openUrl(const std::string& url);

}  // namespace nsx::ui::dialogs
