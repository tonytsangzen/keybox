#include "gui.h"
#include "app_icon_data.h"
#include "core/app_attention.h"
#include "core/platform_auth.h"

#include <webview/webview.h>
#include <nlohmann/json.hpp>

#include <atomic>
#include <string>

#if defined(__APPLE__)
#import <Cocoa/Cocoa.h>
#include <dispatch/dispatch.h>

@interface KeyboxWindowDelegate : NSObject <NSWindowDelegate>
@end
#endif

namespace keybox {
namespace {

std::atomic<webview_t> g_window{nullptr};
std::atomic<bool> g_quitting{false};

#if defined(__APPLE__)

std::string g_url;
std::string g_title;
int g_width = 1280;
int g_height = 840;

NSWindow* g_main_window = nil;
NSStatusItem* g_status_item = nil;
int g_pending_count = 0;
NSMenu* g_status_menu = nil;
NSMenu* g_main_menu = nil;
id g_app_delegate = nil;
id g_window_delegate = nil;

void open_main_window_on_main_thread();

void biometric_start_cb(const char* id, const char* req, void*) {
    webview_t w = g_window.load();
    if (!w || !id) return;
    const std::string request_id = id;
    try {
        const nlohmann::json args = nlohmann::json::parse(req ? req : "[]");
        if (!args.is_array() || args.empty() || !args[0].is_object()) {
            webview_return(w, request_id.c_str(), 0, "{\"ok\":false,\"cancelled\":false,\"error\":\"无效的指纹区域参数\"}");
            return;
        }
        const auto& opts = args[0];
        void* host = webview_get_native_handle(w, WEBVIEW_NATIVE_HANDLE_KIND_BROWSER_CONTROLLER);
        if (!host) {
            webview_return(w, request_id.c_str(), 0, "{\"ok\":false,\"cancelled\":false,\"error\":\"无法获取界面视图\"}");
            return;
        }
        const double x = opts.value("x", 0.0);
        const double y = opts.value("y", 0.0);
        const double width = opts.value("width", 48.0);
        const double height = opts.value("height", 48.0);
        const std::string reason = opts.value("reason", "解锁 Keybox");
        keybox::platform_auth::biometric_embedded_start(
            host, x, y, width, height, reason,
            [w, request_id](const keybox::platform_auth::AuthResult& result) {
                if (!w || g_window.load() != w) return;
                const nlohmann::json out = {{"ok", result.ok},
                                            {"cancelled", result.cancelled},
                                            {"error", result.error},
                                            {"attestation", result.attestation}};
                webview_return(w, request_id.c_str(), 0, out.dump().c_str());
            });
    } catch (const std::exception& e) {
        webview_return(w, request_id.c_str(), 0,
                       nlohmann::json{{"ok", false}, {"cancelled", false}, {"error", e.what()}, {"attestation", ""}}.dump().c_str());
    }
}

void biometric_reposition_cb(const char* id, const char* req, void*) {
    webview_t w = g_window.load();
    if (!w) return;
    try {
        const nlohmann::json args = nlohmann::json::parse(req ? req : "[]");
        void* host = webview_get_native_handle(w, WEBVIEW_NATIVE_HANDLE_KIND_BROWSER_CONTROLLER);
        if (host && args.is_array() && !args.empty() && args[0].is_object()) {
            const auto& opts = args[0];
            keybox::platform_auth::biometric_embedded_reposition(
                host, opts.value("x", 0.0), opts.value("y", 0.0), opts.value("width", 48.0), opts.value("height", 48.0));
        }
    } catch (const std::exception&) {
    }
    if (id) webview_return(w, id, 0, "null");
}

void biometric_cancel_cb(const char* id, const char*, void*) {
    keybox::platform_auth::biometric_embedded_cancel();
    webview_t w = g_window.load();
    if (w && id) webview_return(w, id, 0, "null");
}

void show_main_window_on_main_thread() {
    if (![NSThread isMainThread]) return;
    if (!g_main_window) {
        open_main_window_on_main_thread();
        return;
    }
    NSApplication* app = [NSApplication sharedApplication];
    [app setActivationPolicy:NSApplicationActivationPolicyRegular];
    if ([g_main_window isMiniaturized]) {
        [g_main_window deminiaturize:nil];
    }
    [g_main_window makeKeyAndOrderFront:nil];
    [app activateIgnoringOtherApps:YES];
}

void open_main_window_on_main_thread() {
    if (![NSThread isMainThread] || g_quitting.load()) return;
    if (g_main_window) {
        show_main_window_on_main_thread();
        return;
    }
    if (g_url.empty()) return;
    webview_t w = webview_create(0, nullptr);
    if (!w) return;
    g_window.store(w);
    webview_set_title(w, g_title.c_str());
    webview_set_size(w, g_width, g_height, WEBVIEW_HINT_NONE);
    webview_bind(w, "__kmBiometricStart", biometric_start_cb, nullptr);
    webview_bind(w, "__kmBiometricReposition", biometric_reposition_cb, nullptr);
    webview_bind(w, "__kmBiometricCancel", biometric_cancel_cb, nullptr);
    webview_navigate(w, g_url.c_str());
    NSWindow* window = static_cast<NSWindow*>(
        webview_get_native_handle(w, WEBVIEW_NATIVE_HANDLE_KIND_UI_WINDOW));
    g_main_window = window;
    if (window) {
        g_window_delegate = [[KeyboxWindowDelegate alloc] init];
        [window setDelegate:g_window_delegate];
    }
    NSApplication* app = [NSApplication sharedApplication];
    [app setActivationPolicy:NSApplicationActivationPolicyRegular];
    if (window) [window makeKeyAndOrderFront:nil];
    [app activateIgnoringOtherApps:YES];
}

void destroy_main_window_on_main_thread() {
    if (![NSThread isMainThread] || g_quitting.load()) return;
    webview_t w = g_window.exchange(nullptr);
    g_main_window = nil;
    keybox::platform_auth::biometric_embedded_cancel();
    if (w) webview_destroy(w);
    if (g_window_delegate) {
        [g_window_delegate release];
        g_window_delegate = nil;
    }
    // No main window left: switch to a menu-bar-only accessory app so the Dock icon disappears
    // while the process, MCP listener and status bar item remain available.
    NSApplication* app = [NSApplication sharedApplication];
    [app setActivationPolicy:NSApplicationActivationPolicyAccessory];
}

void request_attention_on_main_thread() {
    if (g_quitting.load()) return;
    @autoreleasepool {
        NSApplication* app = [NSApplication sharedApplication];
        // Dock icon bounce only; never force the window or a global approval popup to the foreground.
        if (![app isActive] || !g_main_window || ![g_main_window isVisible] || [g_main_window isMiniaturized]) {
            // Critical request keeps the Dock icon bouncing until the user returns to the app.
            [app requestUserAttention:NSCriticalRequest];
        }
    }
}

void attention_main_cb(void*) {
    request_attention_on_main_thread();
}

void request_attention_from_any_thread() {
    if (g_quitting.load()) return;
    if ([NSThread isMainThread]) {
        request_attention_on_main_thread();
    } else {
        dispatch_async_f(dispatch_get_main_queue(), nullptr, attention_main_cb);
    }
}

void focus_main_window_on_main_thread() {
    if (g_quitting.load()) return;
    show_main_window_on_main_thread();
}

void focus_main_window_cb(void*) {
    focus_main_window_on_main_thread();
}

void focus_main_window_from_any_thread() {
    if (g_quitting.load()) return;
    if ([NSThread isMainThread]) {
        focus_main_window_on_main_thread();
    } else {
        dispatch_async_f(dispatch_get_main_queue(), nullptr, focus_main_window_cb);
    }
}

void stop_app_run_loop() {
    NSApplication* app = [NSApplication sharedApplication];
    [app stop:nil];
    NSEvent* event = [NSEvent otherEventWithType:NSEventTypeApplicationDefined
                                        location:NSZeroPoint
                                   modifierFlags:0
                                       timestamp:0
                                    windowNumber:0
                                         context:nil
                                         subtype:0
                                           data1:0
                                           data2:0];
    [app postEvent:event atStart:YES];
}

void quit_main_cb(void*) {
    g_quitting.store(true);
    stop_app_run_loop();
}

void begin_quit_on_main_thread() {
    g_quitting.store(true);
    stop_app_run_loop();
}

void request_quit_from_any_thread() {
    if ([NSThread isMainThread]) {
        begin_quit_on_main_thread();
    } else {
        dispatch_async_f(dispatch_get_main_queue(), nullptr, quit_main_cb);
    }
}

NSImage* make_app_icon() {
    // Matches the login-screen brand mark: gold gradient rounded tile with the dark Lucide key-round glyph.
    @autoreleasepool {
        NSString* encoded = [NSString stringWithUTF8String:app_icon::kPngBase64];
        NSData* data = [[NSData alloc] initWithBase64EncodedString:(encoded ?: @"") options:0];
        NSImage* image = data ? [[NSImage alloc] initWithData:data] : nil;
        [data release];
        return image;
    }
}

NSImage* make_status_icon(bool pending) {
    if (@available(macOS 11.0, *)) {
        NSString* symbol_name = pending ? @"bell.badge.fill" : @"key.fill";
        NSString* description = pending ? @"Keybox 有待处理请求" : @"Keybox";
        NSImage* symbol = [NSImage imageWithSystemSymbolName:symbol_name accessibilityDescription:description];
        if (!symbol && pending) {
            symbol = [NSImage imageWithSystemSymbolName:@"exclamationmark.circle.fill"
                                   accessibilityDescription:description];
        }
        if (symbol) {
            [symbol setTemplate:YES];
            [symbol retain];
            return symbol;
        }
    }

    NSImage* image = [[NSImage alloc] initWithSize:NSMakeSize(18.0, 18.0)];
    [image lockFocus];
    [[NSColor blackColor] setStroke];
    NSBezierPath* key = [NSBezierPath bezierPath];
    [key appendBezierPathWithOvalInRect:NSMakeRect(2.5, 7.5, 7.0, 7.0)];
    [key moveToPoint:NSMakePoint(9.0, 10.5)];
    [key lineToPoint:NSMakePoint(15.5, 15.5)];
    [key moveToPoint:NSMakePoint(12.5, 13.0)];
    [key lineToPoint:NSMakePoint(14.5, 11.0)];
    [key setLineWidth:1.6];
    [key setLineCapStyle:NSLineCapStyleRound];
    [key setLineJoinStyle:NSLineJoinStyleRound];
    [key stroke];
    if (pending) {
        [[NSColor blackColor] setFill];
        [[NSBezierPath bezierPathWithOvalInRect:NSMakeRect(12.5, 12.5, 5.5, 5.5)] fill];
    }
    [image unlockFocus];
    [image setTemplate:YES];
    return image;
}

void install_main_menu(id target) {
    NSMenu* main_menu = [[NSMenu alloc] initWithTitle:@"Keybox"];

    NSMenuItem* app_item = [[NSMenuItem alloc] initWithTitle:@"Keybox" action:nil keyEquivalent:@""];
    [main_menu addItem:app_item];
    NSMenu* app_menu = [[NSMenu alloc] initWithTitle:@"Keybox"];
    [app_menu addItemWithTitle:@"关于 Keybox"
                         action:@selector(orderFrontStandardAboutPanel:)
                  keyEquivalent:@""];
    [app_menu addItem:[NSMenuItem separatorItem]];
    NSMenuItem* hide_item = [[NSMenuItem alloc] initWithTitle:@"隐藏 Keybox"
                                                       action:@selector(hide:)
                                                keyEquivalent:@"h"];
    [hide_item setTarget:[NSApplication sharedApplication]];
    [app_menu addItem:hide_item];
    [hide_item release];
    [app_menu addItem:[NSMenuItem separatorItem]];
    NSMenuItem* quit_item = [[NSMenuItem alloc] initWithTitle:@"退出 Keybox"
                                                       action:@selector(quitKeybox:)
                                                keyEquivalent:@"q"];
    [quit_item setTarget:target];
    [app_menu addItem:quit_item];
    [quit_item release];
    [app_item setSubmenu:app_menu];
    [app_menu release];
    [app_item release];

    NSMenuItem* file_item = [[NSMenuItem alloc] initWithTitle:@"文件" action:nil keyEquivalent:@""];
    [main_menu addItem:file_item];
    NSMenu* file_menu = [[NSMenu alloc] initWithTitle:@"文件"];
    NSMenuItem* close_item = [[NSMenuItem alloc] initWithTitle:@"关闭窗口"
                                                        action:@selector(performClose:)
                                                 keyEquivalent:@"w"];
    [close_item setTarget:nil];
    [file_menu addItem:close_item];
    [close_item release];
    [file_item setSubmenu:file_menu];
    [file_menu release];
    [file_item release];

    NSMenuItem* edit_item = [[NSMenuItem alloc] initWithTitle:@"编辑" action:nil keyEquivalent:@""];
    [main_menu addItem:edit_item];
    NSMenu* edit_menu = [[NSMenu alloc] initWithTitle:@"编辑"];
    NSArray<NSString*>* edit_titles = @[ @"撤销", @"重做", @"剪切", @"拷贝", @"粘贴", @"全选" ];
    NSArray<NSString*>* edit_selectors = @[ @"undo:", @"redo:", @"cut:", @"copy:", @"paste:", @"selectAll:" ];
    NSArray<NSString*>* edit_keys = @[ @"z", @"Z", @"x", @"c", @"v", @"a" ];
    for (NSUInteger i = 0; i < edit_titles.count; ++i) {
        NSMenuItem* item = [[NSMenuItem alloc] initWithTitle:edit_titles[i]
                                                      action:NSSelectorFromString(edit_selectors[i])
                                               keyEquivalent:edit_keys[i]];
        [item setTarget:nil];
        [edit_menu addItem:item];
        [item release];
    }
    [edit_item setSubmenu:edit_menu];
    [edit_menu release];
    [edit_item release];

    [NSApplication sharedApplication].mainMenu = main_menu;
    g_main_menu = main_menu;
}

void install_status_item(id target) {
    NSStatusBar* bar = [NSStatusBar systemStatusBar];
    g_status_item = [[bar statusItemWithLength:NSVariableStatusItemLength] retain];
    NSImage* icon = make_status_icon(false);
    [g_status_item.button setImage:icon];
    [icon release];
    [g_status_item.button setImagePosition:NSImageLeading];
    [g_status_item.button setTitle:@""];
    [g_status_item.button setToolTip:@"Keybox"];

    NSMenu* menu = [[NSMenu alloc] initWithTitle:@"Keybox"];
    NSMenuItem* open_item = [[NSMenuItem alloc] initWithTitle:@"打开主窗口"
                                                       action:@selector(openMainWindow:)
                                                keyEquivalent:@""];
    [open_item setTarget:target];
    [menu addItem:open_item];
    [open_item release];

    [menu addItem:[NSMenuItem separatorItem]];

    NSMenuItem* quit_item = [[NSMenuItem alloc] initWithTitle:@"退出 Keybox"
                                                       action:@selector(quitKeybox:)
                                                keyEquivalent:@""];
    [quit_item setTarget:target];
    [menu addItem:quit_item];
    [quit_item release];

    [g_status_item setMenu:menu];
    g_status_menu = [menu retain];
    [menu release];
}

void update_status_item_pending_on_main_thread(int pending) {
    if (![NSThread isMainThread] || g_quitting.load()) return;
    g_pending_count = pending;
    if (!g_status_item || !g_status_item.button) return;
    NSButton* button = g_status_item.button;
    NSImage* icon = make_status_icon(pending > 0);
    [button setImage:icon];
    [icon release];
    if (pending > 1) {
        [button setTitle:[NSString stringWithFormat:@" %d", pending]];
    } else {
        [button setTitle:@""];
    }
    [button setToolTip:pending > 0 ? [NSString stringWithFormat:@"Keybox · %d 个待处理 MCP 授权请求", pending] : @"Keybox"];
    if (g_status_menu && g_status_menu.numberOfItems > 0) {
        NSMenuItem* open_item = [g_status_menu itemAtIndex:0];
        if (pending > 0) {
            [open_item setTitle:[NSString stringWithFormat:@"打开主窗口（%d 个待处理请求）", pending]];
        } else {
            [open_item setTitle:@"打开主窗口"];
        }
    }
}

void pending_status_main_cb(void* arg) {
    update_status_item_pending_on_main_thread(static_cast<int>(reinterpret_cast<intptr_t>(arg)));
}

void update_status_item_pending_from_any_thread(size_t pending) {
    if ([NSThread isMainThread]) {
        update_status_item_pending_on_main_thread(static_cast<int>(pending));
    } else {
        dispatch_async_f(dispatch_get_main_queue(),
                         reinterpret_cast<void*>(static_cast<intptr_t>(pending)), pending_status_main_cb);
    }
}

void teardown_macos_ui() {
    if (g_status_item) {
        [[NSStatusBar systemStatusBar] removeStatusItem:g_status_item];
        [g_status_item release];
        g_status_item = nil;
    }
    if (g_status_menu) {
        [g_status_menu release];
        g_status_menu = nil;
    }
    if (g_main_menu) {
        [NSApplication sharedApplication].mainMenu = nil;
        [g_main_menu release];
        g_main_menu = nil;
    }
    if (g_window_delegate) {
        [g_window_delegate release];
        g_window_delegate = nil;
    }
    if (g_app_delegate) {
        if ([NSApplication sharedApplication].delegate == g_app_delegate) {
            [NSApplication sharedApplication].delegate = nil;
        }
        [g_app_delegate release];
        g_app_delegate = nil;
    }
    g_main_window = nil;
}

#endif

} // namespace
} // namespace keybox

#if defined(__APPLE__)

@implementation KeyboxWindowDelegate

- (BOOL)windowShouldClose:(id)sender {
    (void)sender;
    if (keybox::g_quitting.load()) return YES;
    // Close only the main UI: hide immediately and destroy the webview shortly after this event,
    // keeping the process, MCP listener and status bar item alive.
    if (keybox::g_main_window) [keybox::g_main_window orderOut:nil];
    [keybox::g_app_delegate performSelector:@selector(closeMainWindowUI:) withObject:nil afterDelay:0];
    return NO;
}

@end

@interface KeyboxAppDelegate : NSObject <NSApplicationDelegate>
@end

@implementation KeyboxAppDelegate

- (void)applicationDidFinishLaunching:(NSNotification*)notification {
    (void)notification;
    keybox::open_main_window_on_main_thread();
}

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication*)sender {
    (void)sender;
    return NO;
}

- (void)closeMainWindowUI:(id)sender {
    (void)sender;
    keybox::destroy_main_window_on_main_thread();
}

- (BOOL)applicationShouldHandleReopen:(NSApplication*)sender hasVisibleWindows:(BOOL)flag {
    (void)sender;
    (void)flag;
    keybox::show_main_window_on_main_thread();
    return YES;
}

- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication*)sender {
    (void)sender;
    keybox::begin_quit_on_main_thread();
    return NSTerminateCancel;
}

- (void)openMainWindow:(id)sender {
    (void)sender;
    keybox::show_main_window_on_main_thread();
}

- (void)quitKeybox:(id)sender {
    (void)sender;
    keybox::begin_quit_on_main_thread();
}

@end

#endif

namespace keybox {

int run_gui(const std::string& url, const std::string& title, int width, int height) {
    g_quitting.store(false);

#if defined(__APPLE__)
    g_url = url;
    g_title = title;
    g_width = width;
    g_height = height;
    @autoreleasepool {
        NSApplication* app = [NSApplication sharedApplication];
        [app setActivationPolicy:NSApplicationActivationPolicyRegular];
        NSImage* app_icon = make_app_icon();
        [app setApplicationIconImage:app_icon];
        [app_icon release];

        g_app_delegate = [[KeyboxAppDelegate alloc] init];
        [app setDelegate:g_app_delegate];
        install_main_menu(g_app_delegate);
        install_status_item(g_app_delegate);
        app_attention::set_handler([] { request_attention_from_any_thread(); });
        app_attention::set_focus_handler([] { focus_main_window_from_any_thread(); });
        app_attention::set_pending_handler([](size_t count) { update_status_item_pending_from_any_thread(count); });
    }

    NSApplication* main_app = [NSApplication sharedApplication];
    [main_app run];

    app_attention::set_handler(nullptr);
    app_attention::set_focus_handler(nullptr);
    app_attention::set_pending_handler(nullptr);
    @autoreleasepool {
        webview_t w = g_window.exchange(nullptr);
        g_main_window = nil;
        keybox::platform_auth::biometric_embedded_cancel();
        if (w) webview_destroy(w);
        if (g_window_delegate) {
            [g_window_delegate release];
            g_window_delegate = nil;
        }
        teardown_macos_ui();
    }
    return 0;
#else
    webview_t w = webview_create(0, nullptr);
    if (!w) return 1;
    g_window.store(w);
    webview_set_title(w, title.c_str());
    webview_set_size(w, width, height, WEBVIEW_HINT_NONE);
    webview_navigate(w, url.c_str());
    webview_error_t rc = webview_run(w);
    g_window.store(nullptr);
    webview_destroy(w);
    return rc == WEBVIEW_ERROR_OK ? 0 : 1;
#endif
}

void terminate_gui() {
    g_quitting.store(true);
#if defined(__APPLE__)
    request_quit_from_any_thread();
#else
    webview_t w = g_window.load();
    if (w) webview_terminate(w);
#endif
}

} // namespace keybox
