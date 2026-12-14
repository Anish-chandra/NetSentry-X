#include "ui/Theme.h"

#include "core/Types.h"

#include <cstdarg>
#include <cstdio>
#include <filesystem>

namespace nsx::ui::theme {
namespace {
ImFont* g_regular = nullptr;
ImFont* g_bold = nullptr;
ImFont* g_mono = nullptr;

bool loadFont(ImFont*& target, const char* path, float size) {
    if (!std::filesystem::exists(path)) return false;
    ImFontConfig cfg;
    cfg.OversampleH = 2;
    cfg.OversampleV = 2;
    cfg.PixelSnapH = true;
    target = ImGui::GetIO().Fonts->AddFontFromFileTTF(path, size, &cfg);
    return target != nullptr;
}
}  // namespace

void loadFonts(float uiScale) {
    auto& io = ImGui::GetIO();
    io.Fonts->Clear();
    const float base = 16.0f * uiScale;
    if (!loadFont(g_regular, "C:\\Windows\\Fonts\\segoeui.ttf", base)) {
        g_regular = io.Fonts->AddFontDefault();
    }
    if (!loadFont(g_bold, "C:\\Windows\\Fonts\\seguisb.ttf", base + 1.0f)) g_bold = g_regular;
    if (!loadFont(g_mono, "C:\\Windows\\Fonts\\consola.ttf", base - 1.0f)) g_mono = g_regular;
    io.FontDefault = g_regular;
}

ImFont* regular() { return g_regular ? g_regular : ImGui::GetIO().FontDefault; }
ImFont* bold() { return g_bold ? g_bold : ImGui::GetFont(); }
ImFont* mono() { return g_mono ? g_mono : ImGui::GetFont(); }

void apply(bool dark, float uiScale) {
    ImGuiStyle& style = ImGui::GetStyle();
    style = ImGuiStyle();
    style.WindowRounding = 0.0f;
    style.ChildRounding = 8.0f;
    style.FrameRounding = 6.0f;
    style.PopupRounding = 6.0f;
    style.GrabRounding = 6.0f;
    style.TabRounding = 6.0f;
    style.ScrollbarRounding = 8.0f;
    style.WindowBorderSize = 0.0f;
    style.ChildBorderSize = 1.0f;
    style.FrameBorderSize = 0.0f;
    style.WindowPadding = ImVec2(16 * uiScale, 12 * uiScale);
    style.FramePadding = ImVec2(10 * uiScale, 6 * uiScale);
    style.ItemSpacing = ImVec2(10 * uiScale, 8 * uiScale);
    style.CellPadding = ImVec2(8 * uiScale, 5 * uiScale);
    style.IndentSpacing = 18.0f * uiScale;

    ImVec4* c = style.Colors;
    if (dark) {
        c[ImGuiCol_Text] = ImVec4(0.87f, 0.89f, 0.94f, 1.00f);
        c[ImGuiCol_TextDisabled] = ImVec4(0.50f, 0.55f, 0.65f, 1.00f);
        c[ImGuiCol_WindowBg] = ImVec4(0.055f, 0.065f, 0.086f, 1.00f);
        c[ImGuiCol_ChildBg] = ImVec4(0.086f, 0.102f, 0.133f, 1.00f);
        c[ImGuiCol_PopupBg] = ImVec4(0.098f, 0.114f, 0.149f, 0.98f);
        c[ImGuiCol_Border] = ImVec4(0.157f, 0.180f, 0.227f, 1.00f);
        c[ImGuiCol_BorderShadow] = ImVec4(0, 0, 0, 0);
        c[ImGuiCol_FrameBg] = ImVec4(0.129f, 0.149f, 0.192f, 1.00f);
        c[ImGuiCol_FrameBgHovered] = ImVec4(0.176f, 0.204f, 0.259f, 1.00f);
        c[ImGuiCol_FrameBgActive] = ImVec4(0.212f, 0.247f, 0.314f, 1.00f);
        c[ImGuiCol_TitleBg] = ImVec4(0.055f, 0.065f, 0.086f, 1.00f);
        c[ImGuiCol_TitleBgActive] = ImVec4(0.086f, 0.102f, 0.133f, 1.00f);
        c[ImGuiCol_MenuBarBg] = ImVec4(0.086f, 0.102f, 0.133f, 1.00f);
        c[ImGuiCol_ScrollbarBg] = ImVec4(0.055f, 0.065f, 0.086f, 1.00f);
        c[ImGuiCol_ScrollbarGrab] = ImVec4(0.212f, 0.247f, 0.314f, 1.00f);
        c[ImGuiCol_ScrollbarGrabHovered] = ImVec4(0.267f, 0.310f, 0.388f, 1.00f);
        c[ImGuiCol_ScrollbarGrabActive] = ImVec4(0.310f, 0.360f, 0.447f, 1.00f);
        c[ImGuiCol_CheckMark] = ImVec4(0.345f, 0.651f, 1.00f, 1.00f);
        c[ImGuiCol_SliderGrab] = ImVec4(0.345f, 0.651f, 1.00f, 1.00f);
        c[ImGuiCol_SliderGrabActive] = ImVec4(0.416f, 0.702f, 1.00f, 1.00f);
        c[ImGuiCol_Button] = ImVec4(0.145f, 0.176f, 0.231f, 1.00f);
        c[ImGuiCol_ButtonHovered] = ImVec4(0.212f, 0.267f, 0.353f, 1.00f);
        c[ImGuiCol_ButtonActive] = ImVec4(0.259f, 0.325f, 0.427f, 1.00f);
        c[ImGuiCol_Header] = ImVec4(0.145f, 0.184f, 0.243f, 1.00f);
        c[ImGuiCol_HeaderHovered] = ImVec4(0.196f, 0.247f, 0.325f, 1.00f);
        c[ImGuiCol_HeaderActive] = ImVec4(0.231f, 0.290f, 0.380f, 1.00f);
        c[ImGuiCol_Separator] = ImVec4(0.157f, 0.180f, 0.227f, 1.00f);
        c[ImGuiCol_SeparatorHovered] = ImVec4(0.310f, 0.360f, 0.447f, 1.00f);
        c[ImGuiCol_SeparatorActive] = ImVec4(0.345f, 0.651f, 1.00f, 1.00f);
        c[ImGuiCol_ResizeGrip] = ImVec4(0.212f, 0.247f, 0.314f, 0.60f);
        c[ImGuiCol_Tab] = ImVec4(0.098f, 0.114f, 0.149f, 1.00f);
        c[ImGuiCol_TabHovered] = ImVec4(0.212f, 0.267f, 0.353f, 1.00f);
        c[ImGuiCol_TabActive] = ImVec4(0.145f, 0.184f, 0.243f, 1.00f);
        c[ImGuiCol_TabUnfocused] = ImVec4(0.086f, 0.102f, 0.133f, 1.00f);
        c[ImGuiCol_TabUnfocusedActive] = ImVec4(0.129f, 0.149f, 0.192f, 1.00f);
        c[ImGuiCol_TableHeaderBg] = ImVec4(0.098f, 0.114f, 0.149f, 1.00f);
        c[ImGuiCol_TableBorderStrong] = ImVec4(0.157f, 0.180f, 0.227f, 1.00f);
        c[ImGuiCol_TableBorderLight] = ImVec4(0.129f, 0.149f, 0.192f, 1.00f);
        c[ImGuiCol_TableRowBg] = ImVec4(0, 0, 0, 0);
        c[ImGuiCol_TableRowBgAlt] = ImVec4(1, 1, 1, 0.02f);
        c[ImGuiCol_TextSelectedBg] = ImVec4(0.345f, 0.651f, 1.00f, 0.35f);
        c[ImGuiCol_PlotLines] = ImVec4(0.345f, 0.651f, 1.00f, 1.00f);
        c[ImGuiCol_PlotHistogram] = ImVec4(0.345f, 0.651f, 1.00f, 0.85f);
        c[ImGuiCol_NavHighlight] = ImVec4(0.345f, 0.651f, 1.00f, 1.00f);
    } else {
        ImGui::StyleColorsLight();
    }
    style.ScaleAllSizes(uiScale);
}

ImVec4 colorForSeverity(int severity) {
    switch (severity) {
        case 4: return ImGui::ColorConvertU32ToFloat4(Palette::Critical);
        case 3: return ImGui::ColorConvertU32ToFloat4(Palette::High);
        case 2: return ImGui::ColorConvertU32ToFloat4(Palette::Medium);
        case 1: return ImGui::ColorConvertU32ToFloat4(Palette::Low);
        default: return ImGui::ColorConvertU32ToFloat4(Palette::Muted);
    }
}

void sectionTitle(const char* text) {
    ImGui::PushFont(bold());
    ImGui::TextUnformatted(text);
    ImGui::PopFont();
    ImGui::Spacing();
}

bool toolbarButton(const char* label, bool primary) {
    if (primary) {
        ImGui::PushStyleColor(ImGuiCol_Button, ImGui::ColorConvertU32ToFloat4(Palette::AccentDim));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImGui::ColorConvertU32ToFloat4(Palette::Accent));
    }
    bool pressed = ImGui::Button(label);
    if (primary) ImGui::PopStyleColor(2);
    return pressed;
}

void mutedText(const char* fmt, ...) {
    va_list args;
    va_start(args, fmt);
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(Palette::Muted));
    ImGui::TextV(fmt, args);
    ImGui::PopStyleColor();
    va_end(args);
}

void mutedTextWrapped(const char* fmt, ...) {
    char buf[1024];
    va_list args;
    va_start(args, fmt);
    std::vsnprintf(buf, sizeof(buf), fmt, args);
    va_end(args);
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(Palette::Muted));
    ImGui::PushTextWrapPos(ImGui::GetCursorPosX() + ImGui::GetContentRegionAvail().x);
    ImGui::TextUnformatted(buf);
    ImGui::PopTextWrapPos();
    ImGui::PopStyleColor();
}

void statusDot(float radius, ImU32 color, const char* label) {
    ImVec2 pos = ImGui::GetCursorScreenPos();
    float height = ImGui::GetTextLineHeight();
    ImGui::GetWindowDrawList()->AddCircleFilled(ImVec2(pos.x + radius + 2, pos.y + height * 0.5f), radius, color);
    ImGui::Dummy(ImVec2(radius * 2 + 8, height));
    ImGui::SameLine(0, 2);
    ImGui::TextUnformatted(label);
}

}  // namespace nsx::ui::theme
