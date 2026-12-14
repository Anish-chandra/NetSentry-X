#pragma once
#include <imgui.h>

#include <string>

// Design system for NetSentry X 1.5.0.
//
// The palette follows the supplied UI reference: a light slate surface with a
// deep blue primary, and a dark counterpart. The Palette members are not
// constexpr on purpose: apply() fills them for the active theme, so every call
// site renders correctly in both modes.
namespace nsx::ui::theme {

struct Palette {
    static ImU32 Accent;        // primary
    static ImU32 AccentDim;     // primary-container (hover / solid button)
    static ImU32 AccentSoft;    // secondary-container (selected row)
    static ImU32 OnAccentSoft;  // on-secondary-container
    static ImU32 Good;
    static ImU32 GoodSoft;
    static ImU32 Warn;
    static ImU32 WarnSoft;
    static ImU32 Bad;
    static ImU32 BadSoft;
    static ImU32 Text;
    static ImU32 Muted;
    static ImU32 Bg;            // app background
    static ImU32 Panel;         // card surface
    static ImU32 PanelAlt;      // subtle container
    static ImU32 Border;
    static ImU32 Critical;
    static ImU32 High;
    static ImU32 Medium;
    static ImU32 Low;
};

void apply(bool dark, float uiScale);
void loadFonts(float uiScale);
bool dark();

ImFont* regular();
ImFont* bold();
ImFont* mono();
ImFont* display();

ImVec4 colorForSeverity(int severity);

// ---------------------------------------------------------------- components
// Small icon drawn with ImDrawList primitives. No icon font is required.
enum class Glyph {
    Grid,
    Pulse,
    Packet,
    Devices,
    Link,
    Topology,
    Shield,
    Bars,
    Folder,
    Chart,
    Gear,
    Logs,
    Search,
    Play,
    Pause,
    Alert,
    Check,
    Clock,
};

void glyph(Glyph g, const ImVec2& pos, float size, ImU32 color);

// Utilities kept from 1.4.0 and still used by every page.
void sectionTitle(const char* text);
bool toolbarButton(const char* label, bool primary = false);
void mutedText(const char* fmt, ...);
void mutedTextWrapped(const char* fmt, ...);
void statusDot(float radius, ImU32 color, const char* label);

// Typography.
void h1(const char* text);
void subtitle(const char* text);
void overline(const char* text);
void numLarge(const char* text, ImU32 color);

// Surfaces and bits.
void divider();
void panelBegin(const char* id, const ImVec2& size = ImVec2(0, 0), bool bordered = true, ImU32 background = 0,
                ImGuiWindowFlags flags = 0);
void panelEnd();
void pill(const char* text, ImU32 bg, ImU32 fg);
void pillIcon(Glyph g, const char* text, ImU32 bg, ImU32 fg);
bool chip(const char* label, bool selected);
bool navButton(const char* label, Glyph g, bool selected, const char* badge, ImU32 badgeBg = 0,
               ImU32 badgeFg = 0);

}  // namespace nsx::ui::theme
