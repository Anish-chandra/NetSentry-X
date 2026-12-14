#include "ui/Dialogs.h"

#include "core/Log.h"

#include <shobjidl.h>
#include <shellapi.h>

#include <string>

namespace nsx::ui::dialogs {
namespace {

std::string wideToUtf8(const wchar_t* w) {
    if (!w || !*w) return {};
    int n = WideCharToMultiByte(CP_UTF8, 0, w, -1, nullptr, 0, nullptr, nullptr);
    if (n <= 1) return {};
    std::string out(static_cast<size_t>(n - 1), '\0');
    WideCharToMultiByte(CP_UTF8, 0, w, -1, out.data(), n, nullptr, nullptr);
    return out;
}

std::wstring utf8ToWide(const std::string& s) {
    if (s.empty()) return {};
    int n = MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), nullptr, 0);
    std::wstring out(static_cast<size_t>(n), L'\0');
    MultiByteToWideChar(CP_UTF8, 0, s.c_str(), static_cast<int>(s.size()), out.data(), n);
    return out;
}

std::string resultPath(IFileDialog* dialog) {
    IShellItem* item = nullptr;
    std::string out;
    if (SUCCEEDED(dialog->GetResult(&item)) && item) {
        PWSTR path = nullptr;
        if (SUCCEEDED(item->GetDisplayName(SIGDN_FILESYSPATH, &path)) && path) {
            out = wideToUtf8(path);
            CoTaskMemFree(path);
        }
        item->Release();
    }
    return out;
}

}  // namespace

std::string openCaptureFile(HWND owner) {
    IFileOpenDialog* dialog = nullptr;
    std::string result;
    HRESULT hr = CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog));
    if (FAILED(hr)) {
        NSX_ERROR("Cannot open the file dialog (0x{:08x})", static_cast<unsigned>(hr));
        return {};
    }
    COMDLG_FILTERSPEC types[] = {{L"Capture files", L"*.pcap;*.pcapng;*.cap"},
                                 {L"All files", L"*.*"}};
    dialog->SetFileTypes(2, types);
    DWORD options = 0;
    dialog->GetOptions(&options);
    dialog->SetOptions(options | FOS_FILEMUSTEXIST | FOS_PATHMUSTEXIST);
    if (SUCCEEDED(dialog->Show(owner))) result = resultPath(dialog);
    dialog->Release();
    return result;
}

std::string saveCaptureFile(HWND owner, const std::string& suggestedName) {
    IFileSaveDialog* dialog = nullptr;
    std::string result;
    HRESULT hr = CoCreateInstance(CLSID_FileSaveDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog));
    if (FAILED(hr)) return {};
    COMDLG_FILTERSPEC types[] = {{L"PCAP file", L"*.pcap"}};
    dialog->SetFileTypes(1, types);
    dialog->SetDefaultExtension(L"pcap");
    std::wstring name = utf8ToWide(suggestedName);
    if (!name.empty()) dialog->SetFileName(name.c_str());
    if (SUCCEEDED(dialog->Show(owner))) result = resultPath(dialog);
    dialog->Release();
    return result;
}

std::string chooseFolder(HWND owner) {
    IFileOpenDialog* dialog = nullptr;
    std::string result;
    if (FAILED(CoCreateInstance(CLSID_FileOpenDialog, nullptr, CLSCTX_INPROC_SERVER, IID_PPV_ARGS(&dialog)))) return {};
    DWORD options = 0;
    dialog->GetOptions(&options);
    dialog->SetOptions(options | FOS_PICKFOLDERS | FOS_PATHMUSTEXIST);
    if (SUCCEEDED(dialog->Show(owner))) result = resultPath(dialog);
    dialog->Release();
    return result;
}

void openInExplorer(const std::string& path) {
    if (path.empty()) return;
    ShellExecuteW(nullptr, L"open", utf8ToWide(path).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

void openUrl(const std::string& url) {
    if (url.empty()) return;
    ShellExecuteW(nullptr, L"open", utf8ToWide(url).c_str(), nullptr, nullptr, SW_SHOWNORMAL);
}

}  // namespace nsx::ui::dialogs
