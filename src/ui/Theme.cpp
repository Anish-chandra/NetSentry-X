#include "ui/Theme.h"

#include "core/Log.h"
#include "core/Types.h"

#include <algorithm>
#include <cmath>
#include <cstdarg>
#include <cstdio>
#include <filesystem>

namespace nsx::ui::theme {

// Palette values are defined here and filled by apply().
ImU32 Palette::Accent = IM_COL32(0, 55, 176, 255);
ImU32 Palette::AccentDim = IM_COL32(29, 78, 216, 255);
ImU32 Palette::AccentSoft = IM_COL32(224, 231, 255, 255);
ImU32 Palette::OnAccentSoft = IM_COL32(30, 58, 138, 255);
ImU32 Palette::Good = IM_COL32(21, 128, 61, 255);
ImU32 Palette::GoodSoft = IM_COL32(220, 252, 231, 255);
ImU32 Palette::Warn = IM_COL32(180, 83, 9, 255);
ImU32 Palette::WarnSoft = IM_COL32(254, 243, 199, 255);
ImU32 Palette::Bad = IM_COL32(186, 26, 26, 255);
ImU32 Palette::BadSoft = IM_COL32(254, 226, 226, 255);
ImU32 Palette::Text = IM_COL32(15, 23, 42, 255);
ImU32 Palette::Muted = IM_COL32(71, 85, 105, 255);
ImU32 Palette::Bg = IM_COL32(248, 250, 252, 255);
ImU32 Palette::Panel = IM_COL32(255, 255, 255, 255);
ImU32 Palette::PanelAlt = IM_COL32(241, 245, 249, 255);
ImU32 Palette::Border = IM_COL32(203, 213, 225, 255);
ImU32 Palette::Critical = IM_COL32(186, 26, 26, 255);
ImU32 Palette::High = IM_COL32(180, 83, 9, 255);
ImU32 Palette::Medium = IM_COL32(161, 98, 7, 255);
ImU32 Palette::Low = IM_COL32(71, 85, 105, 255);

namespace {
ImFont* g_regular = nullptr;
ImFont* g_bold = nullptr;
ImFont* g_mono = nullptr;
ImFont* g_display = nullptr;
bool g_dark = true;

bool loadFont(ImFont*& target, const char* path, float size) {
    if (!std::filesystem::exists(path)) return false;
    ImFontConfig cfg;
    cfg.OversampleH = 2;
    cfg.OversampleV = 2;
    cfg.PixelSnapH = true;
    target = ImGui::GetIO().Fonts->AddFontFromFileTTF(path, size, &cfg);
    return target != nullptr;
}

ImU32 rgb(int r, int g, int b) { return IM_COL32(r, g, b, 255); }
}  // namespace

void loadFonts(float uiScale) {
    auto& io = ImGui::GetIO();
    io.Fonts->Clear();
    const float base = 15.0f * uiScale;
    // Log every fallback. A missing Segoe UI changes all text sizes and fails
    // every screenshot baseline at once, so the log must name the cause.
    if (!loadFont(g_regular, "C:\\Windows\\Fonts\\segoeui.ttf", base)) {
        NSX_WARN("GUI font missing (segoeui.ttf); using the ImGui default font");
        g_regular = io.Fonts->AddFontDefault();
    }
    if (!loadFont(g_bold, "C:\\Windows\\Fonts\\seguisb.ttf", base + 0.5f)) {
        NSX_WARN("GUI font missing (seguisb.ttf); bold text uses the regular font");
        g_bold = g_regular;
    }
    if (!loadFont(g_mono, "C:\\Windows\\Fonts\\consola.ttf", base - 1.5f)) {
        NSX_WARN("GUI font missing (consola.ttf); mono text uses the regular font");
        g_mono = g_regular;
    }
    if (!loadFont(g_display, "C:\\Windows\\Fonts\\seguisb.ttf", base + 13.0f)) g_display = g_bold;
    io.FontDefault = g_regular;
}

ImFont* regular() { return g_regular ? g_regular : ImGui::GetIO().FontDefault; }
ImFont* bold() { return g_bold ? g_bold : ImGui::GetFont(); }
ImFont* mono() { return g_mono ? g_mono : ImGui::GetFont(); }
ImFont* display() { return g_display ? g_display : bold(); }
bool dark() { return g_dark; }

void apply(bool dark, float uiScale) {
    g_dark = dark;
    ImGuiStyle& style = ImGui::GetStyle();
    style = ImGuiStyle();
    style.WindowRounding = 0.0f;
    style.ChildRounding = 8.0f;
    style.FrameRounding = 6.0f;
    style.PopupRounding = 8.0f;
    style.GrabRounding = 6.0f;
    style.TabRounding = 6.0f;
    style.ScrollbarRounding = 8.0f;
    style.WindowBorderSize = 0.0f;
    style.ChildBorderSize = 1.0f;
    style.FrameBorderSize = 0.0f;
    style.PopupBorderSize = 1.0f;
    style.WindowPadding = ImVec2(18 * uiScale, 14 * uiScale);
    style.FramePadding = ImVec2(10 * uiScale, 6 * uiScale);
    style.ItemSpacing = ImVec2(10 * uiScale, 8 * uiScale);
    style.CellPadding = ImVec2(10 * uiScale, 7 * uiScale);
    style.IndentSpacing = 18.0f * uiScale;
    style.ScrollbarSize = 12.0f * uiScale;

    if (dark) {
        Palette::Accent = rgb(105, 137, 255);
        Palette::AccentDim = rgb(29, 78, 216);
        Palette::AccentSoft = rgb(30, 41, 59);
        Palette::OnAccentSoft = rgb(224, 231, 255);
        Palette::Good = rgb(74, 222, 128);
        Palette::GoodSoft = rgb(20, 83, 45);
        Palette::Warn = rgb(251, 191, 36);
        Palette::WarnSoft = rgb(120, 53, 15);
        Palette::Bad = rgb(252, 165, 165);
        Palette::BadSoft = rgb(127, 29, 29);
        Palette::Text = rgb(241, 245, 249);
        Palette::Muted = rgb(148, 163, 184);
        Palette::Bg = rgb(15, 17, 21);
        Palette::Panel = rgb(22, 25, 32);
        Palette::PanelAlt = rgb(26, 30, 38);
        Palette::Border = rgb(46, 53, 69);
        Palette::Critical = rgb(252, 165, 165);
        Palette::High = rgb(251, 191, 36);
        Palette::Medium = rgb(250, 204, 21);
        Palette::Low = rgb(148, 163, 184);
    } else {
        Palette::Accent = rgb(0, 55, 176);
        Palette::AccentDim = rgb(29, 78, 216);
        Palette::AccentSoft = rgb(224, 231, 255);
        Palette::OnAccentSoft = rgb(30, 58, 138);
        Palette::Good = rgb(21, 128, 61);
        Palette::GoodSoft = rgb(220, 252, 231);
        Palette::Warn = rgb(180, 83, 9);
        Palette::WarnSoft = rgb(254, 243, 199);
        Palette::Bad = rgb(186, 26, 26);
        Palette::BadSoft = rgb(254, 226, 226);
        Palette::Text = rgb(15, 23, 42);
        Palette::Muted = rgb(71, 85, 105);
        Palette::Bg = rgb(248, 250, 252);
        Palette::Panel = rgb(255, 255, 255);
        Palette::PanelAlt = rgb(241, 245, 249);
        Palette::Border = rgb(203, 213, 225);
        Palette::Critical = rgb(186, 26, 26);
        Palette::High = rgb(180, 83, 9);
        Palette::Medium = rgb(161, 98, 7);
        Palette::Low = rgb(71, 85, 105);
    }

    ImVec4* c = style.Colors;
    auto cv = [](ImU32 v) { return ImGui::ColorConvertU32ToFloat4(v); };
    const ImVec4 dim = ImGui::ColorConvertU32ToFloat4(Palette::Muted);
    c[ImGuiCol_Text] = cv(Palette::Text);
    c[ImGuiCol_TextDisabled] = dim;
    c[ImGuiCol_WindowBg] = cv(Palette::Bg);
    c[ImGuiCol_ChildBg] = cv(Palette::Panel);
    c[ImGuiCol_PopupBg] = cv(Palette::Panel);
    c[ImGuiCol_Border] = cv(Palette::Border);
    c[ImGuiCol_BorderShadow] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_FrameBg] = cv(Palette::PanelAlt);
    c[ImGuiCol_FrameBgHovered] = dark ? cv(rgb(42, 48, 61)) : cv(rgb(226, 232, 240));
    c[ImGuiCol_FrameBgActive] = dark ? cv(rgb(52, 60, 76)) : cv(rgb(203, 213, 225));
    c[ImGuiCol_TitleBg] = cv(Palette::Panel);
    c[ImGuiCol_TitleBgActive] = cv(Palette::Panel);
    c[ImGuiCol_MenuBarBg] = cv(Palette::Panel);
    c[ImGuiCol_ScrollbarBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_ScrollbarGrab] = dark ? cv(rgb(52, 60, 76)) : cv(rgb(203, 213, 225));
    c[ImGuiCol_ScrollbarGrabHovered] = dark ? cv(rgb(71, 85, 105)) : cv(rgb(148, 163, 184));
    c[ImGuiCol_ScrollbarGrabActive] = cv(Palette::Accent);
    c[ImGuiCol_CheckMark] = cv(Palette::Accent);
    c[ImGuiCol_SliderGrab] = cv(Palette::Accent);
    c[ImGuiCol_SliderGrabActive] = cv(Palette::AccentDim);
    c[ImGuiCol_Button] = dark ? cv(rgb(38, 44, 56)) : cv(rgb(241, 245, 249));
    c[ImGuiCol_ButtonHovered] = dark ? cv(rgb(52, 60, 76)) : cv(rgb(226, 232, 240));
    c[ImGuiCol_ButtonActive] = dark ? cv(rgb(66, 76, 94)) : cv(rgb(203, 213, 225));
    c[ImGuiCol_Header] = cv(Palette::AccentSoft);
    c[ImGuiCol_HeaderHovered] = dark ? cv(rgb(42, 48, 61)) : cv(rgb(226, 232, 240));
    c[ImGuiCol_HeaderActive] = cv(Palette::AccentSoft);
    c[ImGuiCol_Separator] = cv(Palette::Border);
    c[ImGuiCol_SeparatorHovered] = cv(Palette::Accent);
    c[ImGuiCol_SeparatorActive] = cv(Palette::Accent);
    c[ImGuiCol_ResizeGrip] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_Tab] = cv(Palette::PanelAlt);
    c[ImGuiCol_TabHovered] = cv(Palette::AccentSoft);
    c[ImGuiCol_TabActive] = cv(Palette::Panel);
    c[ImGuiCol_TabUnfocused] = cv(Palette::PanelAlt);
    c[ImGuiCol_TabUnfocusedActive] = cv(Palette::Panel);
    c[ImGuiCol_TableHeaderBg] = cv(Palette::PanelAlt);
    c[ImGuiCol_TableBorderStrong] = cv(Palette::Border);
    c[ImGuiCol_TableBorderLight] = cv(Palette::Border);
    c[ImGuiCol_TableRowBg] = ImVec4(0, 0, 0, 0);
    c[ImGuiCol_TableRowBgAlt] = dark ? ImVec4(1, 1, 1, 0.02f) : ImVec4(0, 0, 0, 0.015f);
    c[ImGuiCol_TextSelectedBg] = cv(Palette::AccentSoft);
    c[ImGuiCol_PlotLines] = cv(Palette::Accent);
    c[ImGuiCol_PlotHistogram] = cv(Palette::Accent);
    c[ImGuiCol_NavHighlight] = cv(Palette::Accent);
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

// ------------------------------------------------------------------- icons
void glyph(Glyph g, const ImVec2& pos, float size, ImU32 color) {
    ImDrawList* dl = ImGui::GetWindowDrawList();
    const float s = size;
    const float t = std::max(1.2f, s * 0.09f);
    const ImVec2 o(pos.x + s * 0.5f, pos.y + s * 0.5f);
    switch (g) {
        case Glyph::Grid: {
            const float q = s * 0.38f;
            const float r = s * 0.10f;
            dl->AddRectFilled(ImVec2(pos.x, pos.y), ImVec2(pos.x + q, pos.y + q), color, r);
            dl->AddRectFilled(ImVec2(pos.x + s - q, pos.y), ImVec2(pos.x + s, pos.y + q), color, r);
            dl->AddRectFilled(ImVec2(pos.x, pos.y + s - q), ImVec2(pos.x + q, pos.y + s), color, r);
            dl->AddRectFilled(ImVec2(pos.x + s - q, pos.y + s - q), ImVec2(pos.x + s, pos.y + s), color, r);
            break;
        }
        case Glyph::Pulse: {
            const ImVec2 pts[] = {
                ImVec2(pos.x, pos.y + s * 0.62f),      ImVec2(pos.x + s * 0.28f, pos.y + s * 0.62f),
                ImVec2(pos.x + s * 0.42f, pos.y + s * 0.26f), ImVec2(pos.x + s * 0.58f, pos.y + s * 0.80f),
                ImVec2(pos.x + s * 0.72f, pos.y + s * 0.46f), ImVec2(pos.x + s, pos.y + s * 0.46f)};
            dl->AddPolyline(pts, 6, color, 0, t);
            break;
        }
        case Glyph::Packet: {
            for (int i = 0; i < 3; ++i) {
                const float y = pos.y + s * (0.24f + 0.26f * static_cast<float>(i));
                dl->AddCircleFilled(ImVec2(pos.x + s * 0.12f, y), t * 1.1f, color);
                dl->AddLine(ImVec2(pos.x + s * 0.30f, y), ImVec2(pos.x + s, y), color, t);
            }
            break;
        }
        case Glyph::Devices: {
            dl->AddRect(ImVec2(pos.x, pos.y + s * 0.12f), ImVec2(pos.x + s, pos.y + s * 0.74f), color, 2.0f, 0, t);
            dl->AddLine(ImVec2(pos.x + s * 0.34f, pos.y + s), ImVec2(pos.x + s * 0.66f, pos.y + s), color, t);
            dl->AddLine(ImVec2(o.x, pos.y + s * 0.74f), ImVec2(o.x, pos.y + s), color, t);
            break;
        }
        case Glyph::Link: {
            dl->AddCircle(ImVec2(pos.x + s * 0.22f, pos.y + s * 0.5f), s * 0.19f, color, 12, t);
            dl->AddCircle(ImVec2(pos.x + s * 0.78f, pos.y + s * 0.5f), s * 0.19f, color, 12, t);
            dl->AddLine(ImVec2(pos.x + s * 0.42f, pos.y + s * 0.5f), ImVec2(pos.x + s * 0.58f, pos.y + s * 0.5f), color, t);
            break;
        }
        case Glyph::Topology: {
            const ImVec2 a(pos.x + s * 0.15f, pos.y + s * 0.20f);
            const ImVec2 b(pos.x + s * 0.85f, pos.y + s * 0.30f);
            const ImVec2 cc(pos.x + s * 0.30f, pos.y + s * 0.85f);
            dl->AddLine(a, o, color, t);
            dl->AddLine(b, o, color, t);
            dl->AddLine(cc, o, color, t);
            dl->AddCircleFilled(o, s * 0.15f, color);
            dl->AddCircleFilled(a, s * 0.10f, color);
            dl->AddCircleFilled(b, s * 0.10f, color);
            dl->AddCircleFilled(cc, s * 0.10f, color);
            break;
        }
        case Glyph::Shield: {
            const ImVec2 p1(pos.x + s * 0.5f, pos.y);
            const ImVec2 p2(pos.x + s, pos.y + s * 0.20f);
            const ImVec2 p3(pos.x + s, pos.y + s * 0.55f);
            const ImVec2 p4(pos.x + s * 0.5f, pos.y + s);
            const ImVec2 p5(pos.x, pos.y + s * 0.55f);
            const ImVec2 p6(pos.x, pos.y + s * 0.20f);
            const ImVec2 poly[] = {p1, p2, p3, p4, p5, p6};
            dl->AddPolyline(poly, 6, color, ImDrawFlags_Closed, t);
            const ImVec2 tick[] = {ImVec2(pos.x + s * 0.30f, pos.y + s * 0.50f),
                                   ImVec2(pos.x + s * 0.45f, pos.y + s * 0.66f),
                                   ImVec2(pos.x + s * 0.72f, pos.y + s * 0.34f)};
            dl->AddPolyline(tick, 3, color, 0, t);
            break;
        }
        case Glyph::Bars: {
            const float w = s * 0.16f;
            const float hs[] = {0.45f, 0.75f, 0.30f, 0.60f};
            for (int i = 0; i < 4; ++i) {
                const float x = pos.x + s * (0.06f + 0.24f * static_cast<float>(i));
                dl->AddRectFilled(ImVec2(x, pos.y + s * (1.0f - hs[i])), ImVec2(x + w, pos.y + s), color, 1.5f);
            }
            break;
        }
        case Glyph::Folder: {
            dl->AddRect(ImVec2(pos.x, pos.y + s * 0.22f), ImVec2(pos.x + s, pos.y + s * 0.92f), color, 2.0f, 0, t);
            dl->AddLine(ImVec2(pos.x, pos.y + s * 0.22f), ImVec2(pos.x + s * 0.42f, pos.y + s * 0.22f), color, t);
            dl->AddLine(ImVec2(pos.x + s * 0.42f, pos.y + s * 0.22f), ImVec2(pos.x + s * 0.52f, pos.y + s * 0.08f), color, t);
            dl->AddLine(ImVec2(pos.x + s * 0.52f, pos.y + s * 0.08f), ImVec2(pos.x + s, pos.y + s * 0.08f), color, t);
            break;
        }
        case Glyph::Chart: {
            dl->AddLine(ImVec2(pos.x, pos.y + s), ImVec2(pos.x + s, pos.y + s), color, t);
            dl->AddLine(ImVec2(pos.x, pos.y), ImVec2(pos.x, pos.y + s), color, t);
            dl->AddLine(ImVec2(pos.x + s * 0.12f, pos.y + s * 0.62f), ImVec2(pos.x + s * 0.44f, pos.y + s * 0.38f), color, t);
            dl->AddLine(ImVec2(pos.x + s * 0.44f, pos.y + s * 0.38f), ImVec2(pos.x + s * 0.94f, pos.y + s * 0.14f), color, t);
            break;
        }
        case Glyph::Gear: {
            dl->AddCircle(o, s * 0.34f, color, 16, t);
            for (int i = 0; i < 8; ++i) {
                const float a = static_cast<float>(i) * 3.14159265f / 4.0f;
                dl->AddLine(ImVec2(o.x + std::cos(a) * s * 0.36f, o.y + std::sin(a) * s * 0.36f),
                            ImVec2(o.x + std::cos(a) * s * 0.47f, o.y + std::sin(a) * s * 0.47f), color, t);
            }
            break;
        }
        case Glyph::Logs: {
            const float w[] = {1.0f, 0.72f, 0.86f, 0.58f};
            for (int i = 0; i < 4; ++i) {
                const float y = pos.y + s * (0.14f + 0.24f * static_cast<float>(i));
                dl->AddLine(ImVec2(pos.x, y), ImVec2(pos.x + s * w[i], y), color, t);
            }
            break;
        }
        case Glyph::Search: {
            dl->AddCircle(ImVec2(pos.x + s * 0.42f, pos.y + s * 0.42f), s * 0.30f, color, 16, t);
            dl->AddLine(ImVec2(pos.x + s * 0.66f, pos.y + s * 0.66f), ImVec2(pos.x + s * 0.95f, pos.y + s * 0.95f), color, t);
            break;
        }
        case Glyph::Play: {
            const ImVec2 tri[] = {ImVec2(pos.x + s * 0.22f, pos.y + s * 0.10f),
                                  ImVec2(pos.x + s * 0.88f, pos.y + s * 0.50f),
                                  ImVec2(pos.x + s * 0.22f, pos.y + s * 0.90f)};
            dl->AddConvexPolyFilled(tri, 3, color);
            break;
        }
        case Glyph::Pause: {
            dl->AddRectFilled(ImVec2(pos.x + s * 0.22f, pos.y + s * 0.14f), ImVec2(pos.x + s * 0.40f, pos.y + s * 0.86f), color, 1.5f);
            dl->AddRectFilled(ImVec2(pos.x + s * 0.60f, pos.y + s * 0.14f), ImVec2(pos.x + s * 0.78f, pos.y + s * 0.86f), color, 1.5f);
            break;
        }
        case Glyph::Alert: {
            const ImVec2 tri[] = {ImVec2(o.x, pos.y), ImVec2(pos.x + s, pos.y + s), ImVec2(pos.x, pos.y + s)};
            dl->AddPolyline(tri, 3, color, ImDrawFlags_Closed, t);
            dl->AddLine(ImVec2(o.x, pos.y + s * 0.34f), ImVec2(o.x, pos.y + s * 0.66f), color, t);
            dl->AddCircleFilled(ImVec2(o.x, pos.y + s * 0.82f), t * 0.75f, color);
            break;
        }
        case Glyph::Check: {
            const ImVec2 tick[] = {ImVec2(pos.x, pos.y + s * 0.55f), ImVec2(pos.x + s * 0.36f, pos.y + s * 0.88f),
                                   ImVec2(pos.x + s, pos.y + s * 0.12f)};
            dl->AddPolyline(tick, 3, color, 0, t * 1.2f);
            break;
        }
        case Glyph::Clock: {
            dl->AddCircle(o, s * 0.46f, color, 16, t);
            dl->AddLine(o, ImVec2(o.x, pos.y + s * 0.22f), color, t);
            dl->AddLine(o, ImVec2(pos.x + s * 0.74f, o.y), color, t);
            break;
        }
    }
}

// -------------------------------------------------------------- primitives
void sectionTitle(const char* text) {
    ImGui::PushFont(bold());
    ImGui::TextUnformatted(text);
    ImGui::PopFont();
    ImGui::Spacing();
}

void h1(const char* text) {
    ImGui::PushFont(display());
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(Palette::Text));
    ImGui::TextUnformatted(text);
    ImGui::PopStyleColor();
    ImGui::PopFont();
}

void subtitle(const char* text) {
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(Palette::Muted));
    ImGui::TextUnformatted(text);
    ImGui::PopStyleColor();
}

void overline(const char* text) {
    ImGui::PushFont(bold());
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(Palette::Muted));
    ImGui::TextUnformatted(text);
    ImGui::PopStyleColor();
    ImGui::PopFont();
}

void numLarge(const char* text, ImU32 color) {
    ImGui::PushFont(display());
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(color));
    ImGui::TextUnformatted(text);
    ImGui::PopStyleColor();
    ImGui::PopFont();
}

bool toolbarButton(const char* label, bool primary) {
    if (primary) {
        ImGui::PushStyleColor(ImGuiCol_Button, ImGui::ColorConvertU32ToFloat4(Palette::Accent));
        ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImGui::ColorConvertU32ToFloat4(Palette::AccentDim));
        ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImGui::ColorConvertU32ToFloat4(Palette::AccentDim));
        ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(dark() ? IM_COL32(0, 21, 81, 255)
                                                                                   : IM_COL32(255, 255, 255, 255)));
        ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(14, 7));
        bool pressed = ImGui::Button(label);
        ImGui::PopStyleVar();
        ImGui::PopStyleColor(4);
        return pressed;
    }
    ImGui::PushStyleColor(ImGuiCol_Button, ImGui::ColorConvertU32ToFloat4(Palette::Panel));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered, ImGui::ColorConvertU32ToFloat4(Palette::PanelAlt));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive, ImGui::ColorConvertU32ToFloat4(Palette::Border));
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(Palette::Text));
    ImGui::PushStyleColor(ImGuiCol_Border, ImGui::ColorConvertU32ToFloat4(Palette::Border));
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(14, 7));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameBorderSize, 1.0f);
    bool pressed = ImGui::Button(label);
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(5);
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

void divider() {
    ImGui::PushStyleColor(ImGuiCol_Separator, ImGui::ColorConvertU32ToFloat4(Palette::Border));
    ImGui::Separator();
    ImGui::PopStyleColor();
}

void panelBegin(const char* id, const ImVec2& size, bool bordered, ImU32 background, ImGuiWindowFlags flags) {
    ImGui::PushStyleColor(ImGuiCol_ChildBg,
                          ImGui::ColorConvertU32ToFloat4(background ? background : Palette::Panel));
    ImGui::PushStyleColor(ImGuiCol_Border, ImGui::ColorConvertU32ToFloat4(Palette::Border));
    ImGui::PushStyleVar(ImGuiStyleVar_ChildRounding, 8.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_ChildBorderSize, bordered ? 1.0f : 0.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_WindowPadding, ImVec2(16, 14));
    ImGui::BeginChild(id, size, bordered ? ImGuiChildFlags_Borders : ImGuiChildFlags_None, flags);
}

void panelEnd() {
    ImGui::EndChild();
    ImGui::PopStyleVar(3);
    ImGui::PopStyleColor(2);
}

void pill(const char* text, ImU32 bg, ImU32 fg) {
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const ImVec2 ts = ImGui::CalcTextSize(text);
    const float h = ImGui::GetTextLineHeight() + 6.0f;
    const float w = ts.x + 18.0f;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(pos, ImVec2(pos.x + w, pos.y + h), bg, h * 0.5f);
    dl->AddText(ImVec2(pos.x + 9.0f, pos.y + 3.0f), fg, text);
    ImGui::Dummy(ImVec2(w, h));
}

void pillIcon(Glyph g, const char* text, ImU32 bg, ImU32 fg) {
    const ImVec2 pos = ImGui::GetCursorScreenPos();
    const ImVec2 ts = ImGui::CalcTextSize(text);
    const float h = ImGui::GetTextLineHeight() + 6.0f;
    const float w = ts.x + 18.0f + h * 0.7f;
    ImDrawList* dl = ImGui::GetWindowDrawList();
    dl->AddRectFilled(pos, ImVec2(pos.x + w, pos.y + h), bg, h * 0.5f);
    glyph(g, ImVec2(pos.x + 8.0f, pos.y + (h - (h * 0.55f)) * 0.5f), h * 0.55f, fg);
    dl->AddText(ImVec2(pos.x + 10.0f + h * 0.7f, pos.y + 3.0f), fg, text);
    ImGui::Dummy(ImVec2(w, h));
}

bool chip(const char* label, bool selected) {
    ImGui::PushID(label);
    const bool isDark = dark();
    ImGui::PushStyleColor(ImGuiCol_Button,
                          ImGui::ColorConvertU32ToFloat4(selected ? Palette::Accent : Palette::PanelAlt));
    ImGui::PushStyleColor(ImGuiCol_ButtonHovered,
                          ImGui::ColorConvertU32ToFloat4(selected ? Palette::AccentDim : Palette::Border));
    ImGui::PushStyleColor(ImGuiCol_ButtonActive,
                          ImGui::ColorConvertU32ToFloat4(selected ? Palette::AccentDim : Palette::Border));
    ImGui::PushStyleColor(ImGuiCol_Text, ImGui::ColorConvertU32ToFloat4(
                                             selected ? (isDark ? IM_COL32(0, 21, 81, 255) : IM_COL32(255, 255, 255, 255))
                                                      : Palette::Muted));
    ImGui::PushStyleVar(ImGuiStyleVar_FrameRounding, 12.0f);
    ImGui::PushStyleVar(ImGuiStyleVar_FramePadding, ImVec2(12, 4));
    const bool clicked = ImGui::Button(label);
    ImGui::PopStyleVar(2);
    ImGui::PopStyleColor(4);
    ImGui::PopID();
    return clicked;
}

bool navButton(const char* label, Glyph g, bool selected, const char* badge, ImU32 badgeBg, ImU32 badgeFg) {
    ImGui::PushID(label);
    const float h = ImGui::GetTextLineHeight() + 16.0f;
    const ImVec2 p = ImGui::GetCursorScreenPos();
    const float w = ImGui::GetContentRegionAvail().x;
    const bool clicked = ImGui::InvisibleButton("##nav", ImVec2(w, h));
    const bool hovered = ImGui::IsItemHovered();
    ImDrawList* dl = ImGui::GetWindowDrawList();
    if (selected) {
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), Palette::AccentSoft, 6.0f);
    } else if (hovered) {
        dl->AddRectFilled(p, ImVec2(p.x + w, p.y + h), Palette::PanelAlt, 6.0f);
    }
    const ImU32 fg = selected ? Palette::OnAccentSoft : Palette::Muted;
    const float icon = 15.0f;
    glyph(g, ImVec2(p.x + 10.0f, p.y + (h - icon) * 0.5f), icon, fg);
    ImGui::PushFont(selected ? bold() : regular());
    const float ty = p.y + (h - ImGui::GetTextLineHeight()) * 0.5f;
    dl->AddText(ImGui::GetFont(), ImGui::GetFontSize(), ImVec2(p.x + 36.0f, ty), fg, label);
    ImGui::PopFont();
    if (badge && *badge) {
        const ImVec2 bs = ImGui::CalcTextSize(badge);
        const float bw = std::max(bs.x + 12.0f, 20.0f);
        const float bh = 18.0f;
        const ImVec2 bp(p.x + w - bw - 8.0f, p.y + (h - bh) * 0.5f);
        dl->AddRectFilled(bp, ImVec2(bp.x + bw, bp.y + bh), badgeBg ? badgeBg : Palette::PanelAlt, bh * 0.5f);
        dl->AddText(ImVec2(bp.x + (bw - bs.x) * 0.5f, bp.y + (bh - bs.y) * 0.5f),
                    badgeFg ? badgeFg : Palette::Muted, badge);
    }
    ImGui::PopID();
    return clicked;
}

}  // namespace nsx::ui::theme
