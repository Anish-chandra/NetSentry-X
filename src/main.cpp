#include "ui/App.h"

#include <winsock2.h>
#include <windows.h>
#include <objbase.h>

int WINAPI wWinMain(HINSTANCE hInstance, HINSTANCE, PWSTR, int) {
    // Winsock is required for address formatting and adapters.
    WSADATA wsa{};
    if (WSAStartup(MAKEWORD(2, 2), &wsa) != 0) {
        MessageBoxW(nullptr, L"Winsock could not start.", L"NetSentry X", MB_ICONERROR);
        return 1;
    }
    HRESULT com = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    (void)com;

    int code = 0;
    {
        nsx::ui::Application app;
        code = app.run(hInstance);
    }
    CoUninitialize();
    WSACleanup();
    return code;
}
