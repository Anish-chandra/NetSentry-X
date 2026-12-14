#pragma once
#include <imgui.h>

namespace nsx::ui::theme {

struct Palette {
    static constexpr ImU32 Accent = IM_COL32(88, 166, 255, 255);
    static constexpr ImU32 AccentDim = IM_COL32(50, 105, 180, 255);
    static constexpr ImU32 Good = IM_COL32(80, 200, 140, 255);
    static constexpr ImU32 Warn = IM_COL32(255, 190, 90, 255);
    static constexpr ImU32 Bad = IM_COL32(255, 99, 99, 255);
    static constexpr ImU32 Text = IM_COL32(222, 228, 240, 255);
    static constexpr ImU32 Muted = IM_COL32(140, 152, 176, 255);
    static constexpr ImU32 Critical = IM_COL32(255, 77, 79, 255);
    static constexpr ImU32 High = IM_COL32(255, 159, 64, 255);
    static constexpr ImU32 Medium = IM_COL32(255, 214, 102, 255);
    static constexpr ImU32 Low = IM_COL32(126, 200, 227, 255);
};

void apply(bool dark, float uiScale);
void loadFonts(float uiScale);

ImFont* regular();
ImFont* bold();
ImFont* mono();

ImVec4 colorForSeverity(int severity);

// Helpers used by all views.
void sectionTitle(const char* text);
bool toolbarButton(const char* label, bool primary = false);
void mutedText(const char* fmt, ...);
// Muted text that wraps inside the current column instead of being clipped.
void mutedTextWrapped(const char* fmt, ...);
void statusDot(float r, ImU32 color, const char* label);

}  // namespace nsx::ui::theme
