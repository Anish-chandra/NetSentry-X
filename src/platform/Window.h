#pragma once
// Win32 window + DirectX 11 device hosting Dear ImGui.
#include <d3d11.h>
#include <functional>
#include <string>
#include <windows.h>

namespace nsx::platform {

class Window {
public:
    Window() = default;
    ~Window();
    Window(const Window&) = delete;
    Window& operator=(const Window&) = delete;

    bool create(const wchar_t* title, int width, int height, std::string& error);
    void destroy();

    // Processes pending messages. Returns false when the window closes.
    bool pump();
    void beginFrame();
    void present(bool vsync = true);
    // QA support: the hook runs after the backend updates its devices and before
    // ImGui::NewFrame(), so injected input events reach ImGui in this frame.
    void setPreFrameHook(std::function<void()> hook) { preFrameHook_ = std::move(hook); }

    HWND hwnd() const { return hwnd_; }
    // QA support: save the rendered frame directly from the swap-chain back
    // buffer. It does not depend on the desktop compositor or window focus.
    void requestCapture(const std::string& utf8Path);
    bool captureDone() const { return captureDone_; }
    bool captureOk() const { return captureOk_; }
    bool minimized() const { return minimized_; }
    void handleResize(UINT width, UINT height);
    bool deviceLost() const { return deviceLost_; }
    void clearDeviceLost() { deviceLost_ = false; }

private:
    bool createDevice();
    void destroyDevice();
    void createRenderTarget();
    void releaseRenderTarget();
    bool saveBackBuffer(const std::string& utf8Path);

    HWND hwnd_{nullptr};
    ID3D11Device* device_{nullptr};
    ID3D11DeviceContext* context_{nullptr};
    IDXGISwapChain* swapChain_{nullptr};
    ID3D11RenderTargetView* renderTarget_{nullptr};
    bool minimized_{false};
    bool quit_{false};
    bool deviceLost_{false};
    bool captureRequested_{false};
    bool captureDone_{false};
    bool captureOk_{false};
    std::string capturePath_;
    std::function<void()> preFrameHook_;
};

}  // namespace nsx::platform
