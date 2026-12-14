#include "platform/Window.h"

#include "core/Log.h"

#include <d3dcompiler.h>
#include <shellapi.h>
#include <cstdint>
#include <fstream>
#include <imgui.h>
#include <vector>
#include <imgui_impl_dx11.h>
#include <imgui_impl_win32.h>

extern IMGUI_IMPL_API LRESULT ImGui_ImplWin32_WndProcHandler(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam);

namespace nsx::platform {
namespace {
constexpr wchar_t kClassName[] = L"NetSentryXMainWindow";
constexpr int kMinWidth = 1180;
constexpr int kMinHeight = 720;

// QA screenshot mode (--shot) must produce the same client area on every
// machine, including CI runners with a smaller work area. The normal window
// starts at 1500x950 and centre-clamps to the work area. Those two paths give
// different client sizes on a 1024x768 runner, which breaks every baseline.
// QA mode therefore requests one fixed client size and skips the clamp.
constexpr int kQaClientWidth = 1482;
constexpr int kQaClientHeight = 903;

bool hasShotArgument() {
    int argc = 0;
    LPWSTR* argv = CommandLineToArgvW(GetCommandLineW(), &argc);
    if (!argv) return false;
    bool found = false;
    for (int i = 1; i < argc; ++i) {
        if (wcsncmp(argv[i], L"--shot=", 7) == 0) found = true;
    }
    LocalFree(argv);
    return found;
}

LRESULT WINAPI windowProc(HWND hWnd, UINT msg, WPARAM wParam, LPARAM lParam) {
    if (ImGui_ImplWin32_WndProcHandler(hWnd, msg, wParam, lParam)) return 1;
    auto* self = reinterpret_cast<Window*>(GetWindowLongPtrW(hWnd, GWLP_USERDATA));
    switch (msg) {
        case WM_SIZE:
            if (self && wParam != SIZE_MINIMIZED) self->handleResize(LOWORD(lParam), HIWORD(lParam));
            return 0;
        case WM_SYSCOMMAND:
            if ((wParam & 0xFFF0) == SC_KEYMENU) return 0;  // disable the ALT menu
            break;
        case WM_GETMINMAXINFO: {
            auto* info = reinterpret_cast<MINMAXINFO*>(lParam);
            info->ptMinTrackSize.x = kMinWidth;
            info->ptMinTrackSize.y = kMinHeight;
            return 0;
        }
        case WM_CLOSE:
            DestroyWindow(hWnd);
            return 0;
        case WM_DESTROY:
            PostQuitMessage(0);
            return 0;
        default:
            break;
    }
    return DefWindowProcW(hWnd, msg, wParam, lParam);
}
}  // namespace

Window::~Window() { destroy(); }

bool Window::create(const wchar_t* title, int width, int height, std::string& error) {
    ImGui_ImplWin32_EnableDpiAwareness();

    const bool qaShot = hasShotArgument();
    if (qaShot) {
        width = kQaClientWidth;
        height = kQaClientHeight;
    }

    WNDCLASSEXW wc{};
    wc.cbSize = sizeof(wc);
    wc.style = CS_HREDRAW | CS_VREDRAW;
    wc.lpfnWndProc = windowProc;
    wc.hInstance = GetModuleHandleW(nullptr);
    wc.hCursor = LoadCursorW(nullptr, MAKEINTRESOURCEW(32512));  // IDC_ARROW
    wc.hIcon = LoadIconW(nullptr, MAKEINTRESOURCEW(32512));      // IDI_APPLICATION
    wc.lpszClassName = kClassName;
    if (!RegisterClassExW(&wc) && GetLastError() != ERROR_CLASS_ALREADY_EXISTS) {
        error = "Cannot register the window class";
        return false;
    }

    hwnd_ = CreateWindowExW(0, kClassName, title, WS_OVERLAPPEDWINDOW, CW_USEDEFAULT, CW_USEDEFAULT, width, height,
                            nullptr, nullptr, wc.hInstance, nullptr);
    if (!hwnd_) {
        error = "Cannot create the application window";
        return false;
    }
    SetWindowLongPtrW(hwnd_, GWLP_USERDATA, reinterpret_cast<LONG_PTR>(this));

    // In QA shot mode keep the exact requested size. The centre clamp below
    // would shrink the window on a small runner work area.
    if (qaShot) {
        RECT fixed{100, 100, 100 + width, 100 + height};
        AdjustWindowRectEx(&fixed, WS_OVERLAPPEDWINDOW, FALSE, 0);
        SetWindowPos(hwnd_, nullptr, fixed.left, fixed.top, fixed.right - fixed.left, fixed.bottom - fixed.top,
                     SWP_NOZORDER | SWP_NOACTIVATE);
        NSX_INFO("QA screenshot mode: fixed window client size {}x{}", width, height);
    } else {
        // Keep the whole window on the current monitor and centre it.
        MONITORINFO monitor{};
        monitor.cbSize = sizeof(monitor);
        if (GetMonitorInfoW(MonitorFromWindow(hwnd_, MONITOR_DEFAULTTONEAREST), &monitor)) {
            const RECT& work = monitor.rcWork;
            int workW = work.right - work.left;
            int workH = work.bottom - work.top;
            int w = width > workW - 16 ? workW - 16 : width;
            int h = height > workH - 16 ? workH - 16 : height;
            int x = work.left + (workW - w) / 2;
            int y = work.top + (workH - h) / 2;
            SetWindowPos(hwnd_, nullptr, x, y, w, h, SWP_NOZORDER | SWP_NOACTIVATE);
        }
    }

    if (!createDevice()) {
        destroy();
        error = "Cannot create the Direct3D 11 device";
        return false;
    }
    ShowWindow(hwnd_, SW_SHOWDEFAULT);
    UpdateWindow(hwnd_);

    IMGUI_CHECKVERSION();
    ImGui::CreateContext();
    ImGuiIO& io = ImGui::GetIO();
    io.ConfigFlags |= ImGuiConfigFlags_NavEnableKeyboard;
    io.IniFilename = nullptr;  // layout is fixed by the application
    ImGui_ImplWin32_Init(hwnd_);
    ImGui_ImplDX11_Init(device_, context_);
    error.clear();
    return true;
}

bool Window::createDevice() {
    DXGI_SWAP_CHAIN_DESC sd{};
    sd.BufferCount = 2;
    sd.BufferDesc.Width = 0;
    sd.BufferDesc.Height = 0;
    sd.BufferDesc.Format = DXGI_FORMAT_R8G8B8A8_UNORM;
    sd.BufferDesc.RefreshRate.Numerator = 60;
    sd.BufferDesc.RefreshRate.Denominator = 1;
    sd.BufferUsage = DXGI_USAGE_RENDER_TARGET_OUTPUT;
    sd.OutputWindow = hwnd_;
    sd.SampleDesc.Count = 1;
    sd.Windowed = TRUE;
    sd.SwapEffect = DXGI_SWAP_EFFECT_DISCARD;

    UINT flags = 0;
    D3D_FEATURE_LEVEL level = D3D_FEATURE_LEVEL_11_0;
    D3D_FEATURE_LEVEL levels[] = {D3D_FEATURE_LEVEL_11_0, D3D_FEATURE_LEVEL_10_0};
    HRESULT hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_HARDWARE, nullptr, flags, levels, 2,
                                               D3D11_SDK_VERSION, &sd, &swapChain_, &device_, &level, &context_);
    if (FAILED(hr)) {
        NSX_WARN("Hardware Direct3D device failed (0x{:08x}); trying WARP", static_cast<unsigned>(hr));
        hr = D3D11CreateDeviceAndSwapChain(nullptr, D3D_DRIVER_TYPE_WARP, nullptr, flags, levels, 2,
                                           D3D11_SDK_VERSION, &sd, &swapChain_, &device_, &level, &context_);
        if (FAILED(hr)) return false;
    }
    createRenderTarget();
    return true;
}

void Window::createRenderTarget() {
    ID3D11Texture2D* backBuffer = nullptr;
    if (swapChain_ && SUCCEEDED(swapChain_->GetBuffer(0, IID_PPV_ARGS(&backBuffer)))) {
        device_->CreateRenderTargetView(backBuffer, nullptr, &renderTarget_);
        backBuffer->Release();
    }
}

void Window::releaseRenderTarget() {
    if (renderTarget_) {
        renderTarget_->Release();
        renderTarget_ = nullptr;
    }
}

void Window::destroyDevice() {
    releaseRenderTarget();
    if (swapChain_) {
        swapChain_->Release();
        swapChain_ = nullptr;
    }
    if (context_) {
        context_->Release();
        context_ = nullptr;
    }
    if (device_) {
        device_->Release();
        device_ = nullptr;
    }
}

void Window::destroy() {
    if (ImGui::GetCurrentContext()) {
        ImGui_ImplDX11_Shutdown();
        ImGui_ImplWin32_Shutdown();
        ImGui::DestroyContext();
    }
    destroyDevice();
    if (hwnd_) {
        DestroyWindow(hwnd_);
        hwnd_ = nullptr;
    }
    UnregisterClassW(kClassName, GetModuleHandleW(nullptr));
}

bool Window::pump() {
    MSG msg;
    while (PeekMessageW(&msg, nullptr, 0U, 0U, PM_REMOVE)) {
        TranslateMessage(&msg);
        DispatchMessageW(&msg);
        if (msg.message == WM_QUIT) quit_ = true;
    }
    return !quit_;
}

void Window::handleResize(UINT width, UINT height) {
    if (!device_ || !swapChain_) return;
    minimized_ = (width == 0 || height == 0);
    if (minimized_) return;
    releaseRenderTarget();
    swapChain_->ResizeBuffers(0, width, height, DXGI_FORMAT_UNKNOWN, 0);
    createRenderTarget();
}

void Window::beginFrame() {
    ImGui_ImplDX11_NewFrame();
    ImGui_ImplWin32_NewFrame();
    if (preFrameHook_) preFrameHook_();
    ImGui::NewFrame();
}

void Window::requestCapture(const std::string& utf8Path) {
    capturePath_ = utf8Path;
    captureRequested_ = true;
    captureDone_ = false;
    captureOk_ = false;
}

bool Window::saveBackBuffer(const std::string& utf8Path) {
    if (!swapChain_ || !context_) return false;
    ID3D11Texture2D* back = nullptr;
    if (FAILED(swapChain_->GetBuffer(0, IID_PPV_ARGS(&back))) || !back) return false;
    D3D11_TEXTURE2D_DESC desc{};
    back->GetDesc(&desc);
    D3D11_TEXTURE2D_DESC staging = desc;
    staging.BindFlags = 0;
    staging.MiscFlags = 0;
    staging.Usage = D3D11_USAGE_STAGING;
    staging.CPUAccessFlags = D3D11_CPU_ACCESS_READ;
    ID3D11Texture2D* copy = nullptr;
    if (FAILED(device_->CreateTexture2D(&staging, nullptr, &copy)) || !copy) {
        back->Release();
        return false;
    }
    context_->CopyResource(copy, back);
    D3D11_MAPPED_SUBRESOURCE map{};
    bool ok = false;
    if (SUCCEEDED(context_->Map(copy, 0, D3D11_MAP_READ, 0, &map))) {
        const uint32_t width = desc.Width;
        const uint32_t height = desc.Height;
        const uint32_t rowSize = (width * 3u + 3u) & ~3u;
        BITMAPFILEHEADER fh{};
        BITMAPINFOHEADER ih{};
        fh.bfType = 0x4D42;
        fh.bfOffBits = sizeof(fh) + sizeof(ih);
        fh.bfSize = fh.bfOffBits + rowSize * height;
        ih.biSize = sizeof(ih);
        ih.biWidth = static_cast<LONG>(width);
        ih.biHeight = static_cast<LONG>(height);
        ih.biPlanes = 1;
        ih.biBitCount = 24;
        ih.biCompression = BI_RGB;
        ih.biSizeImage = rowSize * height;
        std::ofstream out(utf8Path, std::ios::binary);
        if (out) {
            out.write(reinterpret_cast<const char*>(&fh), sizeof(fh));
            out.write(reinterpret_cast<const char*>(&ih), sizeof(ih));
            std::vector<uint8_t> row(rowSize, 0);
            const auto* src = static_cast<const uint8_t*>(map.pData);
            for (int y = static_cast<int>(height) - 1; y >= 0; --y) {
                const uint8_t* line = src + static_cast<size_t>(y) * map.RowPitch;
                for (uint32_t x = 0; x < width; ++x) {
                    const uint8_t* px = line + x * 4u;  // BGRA in the back buffer
                    row[x * 3u + 0] = px[0];
                    row[x * 3u + 1] = px[1];
                    row[x * 3u + 2] = px[2];
                }
                out.write(reinterpret_cast<const char*>(row.data()), rowSize);
            }
            ok = out.good();
        }
        context_->Unmap(copy, 0);
    }
    copy->Release();
    back->Release();
    return ok;
}

void Window::present(bool vsync) {
    ImGui::Render();
    if (renderTarget_) {
        const float clear[4] = {0.055f, 0.065f, 0.086f, 1.0f};
        context_->OMSetRenderTargets(1, &renderTarget_, nullptr);
        context_->ClearRenderTargetView(renderTarget_, clear);
        ImGui_ImplDX11_RenderDrawData(ImGui::GetDrawData());
    }
    if (captureRequested_) {
        captureOk_ = renderTarget_ && saveBackBuffer(capturePath_);
        captureRequested_ = false;
        captureDone_ = true;
        if (captureOk_)
            NSX_INFO("QA screenshot saved: {}", capturePath_);
        else
            NSX_ERROR("QA screenshot could not be saved: {}", capturePath_);
    }
    HRESULT hr = swapChain_ ? swapChain_->Present(vsync ? 1 : 0, 0) : E_FAIL;
    if (hr == DXGI_ERROR_DEVICE_REMOVED || hr == DXGI_ERROR_DEVICE_RESET) {
        deviceLost_ = true;
        NSX_ERROR("Direct3D device lost, rebuilding");
        ImGui_ImplDX11_InvalidateDeviceObjects();
        destroyDevice();
        if (createDevice()) {
            ImGui_ImplDX11_CreateDeviceObjects();
        }
        deviceLost_ = false;
    }
}

}  // namespace nsx::platform
