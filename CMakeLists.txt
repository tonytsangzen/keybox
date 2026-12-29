cmake_minimum_required(VERSION 3.20)
project(keybox VERSION 1.0.0 DESCRIPTION "Local-first SSH key and credential manager" LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
if(NOT CMAKE_BUILD_TYPE AND NOT CMAKE_CONFIGURATION_TYPES)
  set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

if(APPLE)
  enable_language(OBJCXX)
endif()
if(WIN32)
  add_compile_definitions(NOMINMAX)
endif()
include_directories("${CMAKE_CURRENT_SOURCE_DIR}/src")

option(KEYBOX_BUILD_GUI "Build the native WebView window (disable for server-only builds)" ON)
option(KEYBOX_BUILD_TESTS "Build unit tests" ON)

find_package(OpenSSL REQUIRED COMPONENTS Crypto)
find_package(SQLite3 REQUIRED)
find_package(Threads REQUIRED)
find_package(CURL REQUIRED)
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
  pkg_check_modules(LIBSSH2 QUIET IMPORTED_TARGET libssh2)
endif()
if(TARGET PkgConfig::LIBSSH2)
  set(KEYBOX_LIBSSH2_TARGET PkgConfig::LIBSSH2)
else()
  find_path(LIBSSH2_INCLUDE_DIR NAMES libssh2.h)
  find_library(LIBSSH2_LIBRARY NAMES ssh2 libssh2)
  if(NOT LIBSSH2_INCLUDE_DIR OR NOT LIBSSH2_LIBRARY)
    message(FATAL_ERROR "libssh2 not found. Install it (macOS: brew install libssh2; Debian/Ubuntu: libssh2-1-dev) or set LIBSSH2_INCLUDE_DIR and LIBSSH2_LIBRARY.")
  endif()
  add_library(LIBSSH2::LIBSSH2 UNKNOWN IMPORTED)
  set_target_properties(LIBSSH2::LIBSSH2 PROPERTIES
    IMPORTED_LOCATION "${LIBSSH2_LIBRARY}"
    INTERFACE_INCLUDE_DIRECTORIES "${LIBSSH2_INCLUDE_DIR}")
  set(KEYBOX_LIBSSH2_TARGET LIBSSH2::LIBSSH2)
endif()
find_program(NODE_EXECUTABLE node)

# ---------------------------------------------------------------------------
# Embedded web UI (React build output in web/dist)
# ---------------------------------------------------------------------------
set(EMBED_GEN_DIR "${CMAKE_CURRENT_BINARY_DIR}/generated")
set(EMBED_CPP "${EMBED_GEN_DIR}/embedded_assets.cpp")
set(WEB_DIST "${CMAKE_CURRENT_SOURCE_DIR}/web/dist")

if(EXISTS "${WEB_DIST}/index.html" AND NODE_EXECUTABLE)
  file(GLOB_RECURSE WEB_DIST_FILES CONFIGURE_DEPENDS "${WEB_DIST}/*")
  add_custom_command(
    OUTPUT "${EMBED_CPP}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${EMBED_GEN_DIR}"
    COMMAND "${NODE_EXECUTABLE}" "${CMAKE_CURRENT_SOURCE_DIR}/scripts/embed_assets.mjs" "${WEB_DIST}" "${EMBED_CPP}"
    DEPENDS ${WEB_DIST_FILES} "${CMAKE_CURRENT_SOURCE_DIR}/scripts/embed_assets.mjs"
    COMMENT "Embedding web UI assets"
    VERBATIM)
  message(STATUS "Keybox: embedding web UI from ${WEB_DIST}")
else()
  message(STATUS "Keybox: web/dist not found - embedded UI is empty. Build it with scripts/build.sh or use --web-dir.")
  file(WRITE "${EMBED_CPP}"
"#include \"embedded_assets.h\"
namespace keybox::assets {
const Asset* find(std::string_view) { return nullptr; }
const Asset* find_or_spa(std::string_view) { return nullptr; }
bool has_assets() { return false; }
} // namespace keybox::assets
")
endif()

# ---------------------------------------------------------------------------
# Core library (C++17 + OpenSSL + SQLite)
# ---------------------------------------------------------------------------
add_library(keybox_core STATIC
  src/core/agent_config.cpp
  src/core/ai.cpp
  src/core/app_attention.cpp
  src/core/bcrypt_pbkdf.cpp
  src/core/crypto.cpp
  src/core/database.cpp
  src/core/fsutil.cpp
  src/core/kubeconfig.cpp
  src/core/kube_ops.cpp
  src/core/mcp.cpp
  src/core/netprobe.cpp
  src/core/proc.cpp
  src/core/proxy.cpp
  src/core/redact.cpp
  src/core/pod_terminal.cpp
  src/core/service.cpp
  src/core/ssh_client.cpp
  src/core/sshconfig.cpp
  src/core/sshkey.cpp
  src/core/ssh_takeover.cpp
  src/core/terminal.cpp
)
target_include_directories(keybox_core PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/src/core"
  "${CMAKE_CURRENT_SOURCE_DIR}/third_party")
if(TARGET SQLite3::SQLite3)
  set(KEYBOX_SQLITE_TARGET SQLite3::SQLite3)
else()
  set(KEYBOX_SQLITE_TARGET SQLite::SQLite3)
endif()
target_link_libraries(keybox_core PUBLIC OpenSSL::Crypto ${KEYBOX_SQLITE_TARGET} Threads::Threads ${KEYBOX_LIBSSH2_TARGET} CURL::libcurl)
if(WIN32)
  target_link_libraries(keybox_core PUBLIC iphlpapi ws2_32)
endif()
if(APPLE)
  target_sources(keybox_core PRIVATE src/core/platform_auth.mm)
  set_source_files_properties(src/core/platform_auth.mm PROPERTIES LANGUAGE OBJCXX COMPILE_OPTIONS "-fobjc-arc;-Wno-deprecated-declarations")
  target_link_libraries(keybox_core PUBLIC "-framework LocalAuthentication" "-framework LocalAuthenticationEmbeddedUI" "-framework Security" "-framework AppKit" "-framework Foundation" "-framework CFNetwork")
else()
  target_sources(keybox_core PRIVATE src/core/platform_auth.cpp)
endif()
if(MSVC)
  target_compile_options(keybox_core PRIVATE /W4 /utf-8)
else()
  target_compile_options(keybox_core PRIVATE -Wall -Wextra -Wno-unused-parameter)
endif()

# ---------------------------------------------------------------------------
# Local HTTP API server
# ---------------------------------------------------------------------------
add_library(keybox_server STATIC
  src/server/api.cpp
  "${EMBED_CPP}"
)
target_include_directories(keybox_server PUBLIC
  "${CMAKE_CURRENT_SOURCE_DIR}/src/server"
  "${CMAKE_CURRENT_SOURCE_DIR}/third_party")
target_link_libraries(keybox_server PUBLIC keybox_core)

# ---------------------------------------------------------------------------
# Native WebView shell
# ---------------------------------------------------------------------------
set(KEYBOX_GUI_TARGET "")
if(KEYBOX_BUILD_GUI)
  if(APPLE)
    add_library(keybox_gui STATIC src/app/gui.cpp)
    set_source_files_properties(src/app/gui.cpp PROPERTIES LANGUAGE OBJCXX COMPILE_OPTIONS "-Wno-deprecated-declarations")
    target_compile_definitions(keybox_gui PUBLIC WEBVIEW_COCOA)
    target_include_directories(keybox_gui PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/third_party")
    target_link_libraries(keybox_gui PUBLIC "-framework WebKit" "-framework Cocoa" "-framework Foundation")
    set(KEYBOX_GUI_TARGET keybox_gui)
  elseif(WIN32)
    set(WEBVIEW2_SDK_DIR "" CACHE PATH "Path to the Microsoft.Web.WebView2 SDK (contains build/native)")
    if(NOT WEBVIEW2_SDK_DIR)
      include(FetchContent)
      FetchContent_Declare(webview2sdk
        URL "https://www.nuget.org/api/v2/package/Microsoft.Web.WebView2/1.0.2903.40"
        DOWNLOAD_EXTRACT_TIMESTAMP TRUE)
      FetchContent_MakeAvailable(webview2sdk)
      set(WEBVIEW2_SDK_DIR "${webview2sdk_SOURCE_DIR}")
    endif()
    add_library(keybox_gui STATIC src/app/gui.cpp)
    target_compile_definitions(keybox_gui PUBLIC WEBVIEW_EDGE UNICODE _UNICODE)
    target_include_directories(keybox_gui PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/third_party")
    target_include_directories(keybox_gui PRIVATE "${WEBVIEW2_SDK_DIR}/build/native/include")
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "ARM64|arm64|aarch64")
      set(WEBVIEW2_ARCH "arm64")
    else()
      set(WEBVIEW2_ARCH "x64")
    endif()
    target_link_libraries(keybox_gui PUBLIC
      "${WEBVIEW2_SDK_DIR}/build/native/${WEBVIEW2_ARCH}/WebView2LoaderStatic.lib"
      ole32 oleaut32 user32 shell32 advapi32 version)
    set(KEYBOX_GUI_TARGET keybox_gui)
  elseif(UNIX)
    find_package(PkgConfig REQUIRED)
    pkg_check_modules(WEBKIT REQUIRED IMPORTED_TARGET webkit2gtk-4.1)
    add_library(keybox_gui STATIC src/app/gui.cpp)
    target_compile_definitions(keybox_gui PUBLIC WEBVIEW_GTK)
    target_include_directories(keybox_gui PUBLIC "${CMAKE_CURRENT_SOURCE_DIR}/third_party")
    target_link_libraries(keybox_gui PUBLIC PkgConfig::WEBKIT ${CMAKE_DL_LIBS})
    set(KEYBOX_GUI_TARGET keybox_gui)
  endif()
endif()

# ---------------------------------------------------------------------------
# Executable
# ---------------------------------------------------------------------------
add_executable(keybox src/app/main.cpp)
target_link_libraries(keybox PRIVATE keybox_server)
target_include_directories(keybox PRIVATE "${CMAKE_CURRENT_SOURCE_DIR}/src/app")
if(KEYBOX_GUI_TARGET)
  target_link_libraries(keybox PRIVATE ${KEYBOX_GUI_TARGET})
  target_compile_definitions(keybox PRIVATE KEYBOX_HAS_GUI=1)
endif()

# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------
if(KEYBOX_BUILD_TESTS)
  enable_testing()
  add_executable(keybox_tests tests/test_core.cpp)
  target_link_libraries(keybox_tests PRIVATE keybox_core)
  add_test(NAME keybox_core_tests COMMAND keybox_tests)
endif()
