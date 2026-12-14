cmake_minimum_required(VERSION 3.24)
project(NetSentryX VERSION 1.5.0 LANGUAGES C CXX)

if(NOT EXISTS "${CMAKE_SOURCE_DIR}/third_party/imgui/imgui.h")
    message(FATAL_ERROR "Third-party dependencies are missing. Run: python scripts/fetch_deps.py")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Verification-only option. MSVC AddressSanitizer needs the dynamic CRT, so the
# sanitizer build uses /MD instead of the shipped static runtime.
option(NSX_ASAN "Build with AddressSanitizer (dynamic CRT)" OFF)
if(NSX_ASAN)
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>DLL")
else()
    set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
endif()

option(NSX_ANALYZE "Run the MSVC static analyzer" OFF)

if(MSVC)
    add_compile_options(/W4 /permissive- /Zc:__cplusplus /utf-8 /MP /wd4100)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX WIN32_LEAN_AND_MEAN _WIN32_WINNT=0x0A00)
    if(NSX_ASAN)
        add_compile_options(/fsanitize=address)
        add_link_options(/INCREMENTAL:NO)
    endif()
    if(NSX_ANALYZE)
        add_compile_options(/analyze /wd6001 /wd28251)
    endif()
endif()

add_compile_definitions(NSX_VERSION="${PROJECT_VERSION}")

# ------------------------------------------------------------------ sqlite3
add_library(sqlite3 STATIC third_party/sqlite/sqlite3.c)
target_include_directories(sqlite3 PUBLIC third_party/sqlite)
target_compile_definitions(sqlite3 PRIVATE
    SQLITE_THREADSAFE=1 SQLITE_OMIT_LOAD_EXTENSION SQLITE_DQS=0
    SQLITE_DEFAULT_MEMSTATUS=0 SQLITE_MAX_VARIABLE_NUMBER=2500)
if(MSVC)
    target_compile_options(sqlite3 PRIVATE /W1)
endif()

# ------------------------------------------------------------------- spdlog
set(SPDLOG_BUILD_SHARED OFF CACHE BOOL "" FORCE)
set(SPDLOG_BUILD_EXAMPLE OFF CACHE BOOL "" FORCE)
set(SPDLOG_BUILD_EXAMPLE_HO OFF CACHE BOOL "" FORCE)
set(SPDLOG_BUILD_TESTS OFF CACHE BOOL "" FORCE)
set(SPDLOG_BUILD_BENCH OFF CACHE BOOL "" FORCE)
set(SPDLOG_INSTALL OFF CACHE BOOL "" FORCE)
add_subdirectory(third_party/spdlog EXCLUDE_FROM_ALL)

# ------------------------------------------------------- core analysis library
file(GLOB_RECURSE NSX_CORE_SOURCES CONFIGURE_DEPENDS
    src/core/*.cpp src/net/*.cpp src/proto/*.cpp src/intel/*.cpp
    src/detect/*.cpp src/behavior/*.cpp src/forensics/*.cpp
    src/ai/*.cpp src/analytics/*.cpp src/db/*.cpp src/analyze/*.cpp)

add_library(netsentry_core STATIC ${NSX_CORE_SOURCES})
target_include_directories(netsentry_core PUBLIC
    src third_party third_party/npcap-sdk/Include)
target_link_libraries(netsentry_core PUBLIC sqlite3 spdlog::spdlog ws2_32 iphlpapi crypt32 winhttp)
if(MSVC)
    target_compile_options(netsentry_core PUBLIC /W4)
endif()

# ------------------------------------------------------------------ imgui lib
add_library(imgui STATIC
    third_party/imgui/imgui.cpp
    third_party/imgui/imgui_draw.cpp
    third_party/imgui/imgui_tables.cpp
    third_party/imgui/imgui_widgets.cpp
    third_party/imgui/backends/imgui_impl_win32.cpp
    third_party/imgui/backends/imgui_impl_dx11.cpp)
target_include_directories(imgui PUBLIC third_party/imgui third_party/imgui/backends)
target_link_libraries(imgui PUBLIC d3d11 dxgi d3dcompiler)
if(MSVC)
    target_compile_options(imgui PRIVATE /W3)
endif()

# ---------------------------------------------------------------- application
if(EXISTS "${CMAKE_SOURCE_DIR}/src/main.cpp")
    add_executable(NetSentryX WIN32
        src/main.cpp
        src/platform/Window.cpp
        src/ui/App.cpp
        src/ui/Theme.cpp
        src/ui/Dialogs.cpp)
    target_link_libraries(NetSentryX PRIVATE netsentry_core imgui ole32 comdlg32 shell32)
    set_target_properties(NetSentryX PROPERTIES
        RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin" WIN32_EXECUTABLE TRUE)
endif()

# ---------------------------------------------------------------------- tools
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/make_sample.cpp")
    add_executable(nsx_samplegen tools/make_sample.cpp)
    target_link_libraries(nsx_samplegen PRIVATE netsentry_core)
    target_include_directories(nsx_samplegen PRIVATE tests)
    set_target_properties(nsx_samplegen PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
endif()

# Release verification harness. Uses the real pipeline and export functions.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/verify_exports.cpp")
    add_executable(nsx_verify tools/verify_exports.cpp)
    target_link_libraries(nsx_verify PRIVATE netsentry_core)
    set_target_properties(nsx_verify PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
endif()

# Deterministic fixture generator. Writes tests/fixtures and manifest.json.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/make_fixtures.cpp")
    add_executable(nsx_fixtures tools/make_fixtures.cpp)
    target_link_libraries(nsx_fixtures PRIVATE netsentry_core)
    target_include_directories(nsx_fixtures PRIVATE tests)
    set_target_properties(nsx_fixtures PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
endif()

# Repeatable performance measurements. Writes JSON results.
if(EXISTS "${CMAKE_SOURCE_DIR}/tools/bench_pipeline.cpp")
    add_executable(nsx_bench tools/bench_pipeline.cpp)
    target_link_libraries(nsx_bench PRIVATE netsentry_core)
    set_target_properties(nsx_bench PROPERTIES RUNTIME_OUTPUT_DIRECTORY "${CMAKE_BINARY_DIR}/bin")
endif()

# ---------------------------------------------------------------------- tests
option(NSX_BUILD_TESTS "Build the automated test suite" ON)
if(NSX_BUILD_TESTS)
    enable_testing()
    set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
    set(BUILD_GMOCK OFF CACHE BOOL "" FORCE)
    add_subdirectory(third_party/googletest EXCLUDE_FROM_ALL)
    file(GLOB NSX_TEST_SOURCES CONFIGURE_DEPENDS tests/*.cpp)
    add_executable(nsx_tests ${NSX_TEST_SOURCES})
    target_link_libraries(nsx_tests PRIVATE netsentry_core GTest::gtest_main)
    target_include_directories(nsx_tests PRIVATE src)
    target_compile_definitions(nsx_tests PRIVATE NSX_FIXTURE_DIR="${CMAKE_SOURCE_DIR}/tests/fixtures")
    add_test(NAME nsx_tests COMMAND nsx_tests)
    set_tests_properties(nsx_tests PROPERTIES TIMEOUT 300)
endif()
