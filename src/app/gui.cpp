#include "gui.h"
#include "app_icon_data.h"
#include "core/app_attention.h"

#include <webview/webview.h>

#include <atomic>

#if defined(__APPLE__)
#import <Cocoa/Cocoa.h>
#endif

namespace km {
namespace {

std::atomic<webview_t> g_window{nullptr};
std::atomic<bool> g_quitting{false};

#if defined(__APPLE__)

NSWindow* g_main_window = nil;
NSStatusItem* g_status_item = nil;
NSMenu* g_status_menu = nil;
NSMenu* g_main_menu = nil;
id g_app_delegate = nil;
id g_window_delegate = nil;

void show_main_window_on_main_thread() {
    if (!g_main_window) return;
    NSApplication* app = [NSApplication sharedApplication];
    [app setActivationPolicy:NSApplicationActivationPolicyRegular];
    if ([g_main_window isMiniaturized]) {
        [g_main_window deminiaturize:nil];
    }
    [g_main_window makeKeyAndOrderFront:nil];
    [app activateIgnoringOtherApps:YES];
}

void request_attention_on_main_thread() {
    if (g_quitting.load()) return;
    @autoreleasepool {
        NSApplication* app = [NSApplication sharedApplication];
        const bool inactive = ![app isActive];
        if (inactive) {
            // Bounce the Dock icon as a fallback even if focus stealing is denied by the system.
            [app requestUserAttention:NSInformationalRequest];
        }
        if (g_main_window) {
            [app setActivationPolicy:NSApplicationActivationPolicyRegular];
            if ([app isHidden]) [app unhide:nil];
            if ([g_main_window isMiniaturized]) {
                [g_main_window deminiaturize:nil];
            }
            // Bring the authorization popup to the foreground when the UI is hidden or in background.
            [g_main_window makeKeyAndOrderFront:nil];
            [app activateIgnoringOtherApps:YES];
        }
    }
}

void attention_dispatch(webview_t, void*) {
    request_attention_on_main_thread();
}

void request_app_attention_from_any_thread() {
    if (g_quitting.load()) return;
    webview_t w = g_window.load();
    if (w) {
        webview_dispatch(w, attention_dispatch, nullptr);
    }
}

void begin_quit_on_main_thread() {
    g_quitting.store(true);
    webview_t w = g_window.load();
    if (w) webview_terminate(w);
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

NSImage* make_status_icon() {
    if (@available(macOS 11.0, *)) {
        NSImage* symbol = [NSImage imageWithSystemSymbolName:@"key.fill"
                                     accessibilityDescription:@"Keymaker"];
        if (symbol) {
            [symbol setTemplate:YES];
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
    [image unlockFocus];
    [image setTemplate:YES];
    return image;
}

void install_main_menu(id target) {
    NSMenu* main_menu = [[NSMenu alloc] initWithTitle:@"Keymaker"];

    NSMenuItem* app_item = [[NSMenuItem alloc] initWithTitle:@"Keymaker" action:nil keyEquivalent:@""];
    [main_menu addItem:app_item];
    NSMenu* app_menu = [[NSMenu alloc] initWithTitle:@"Keymaker"];
    [app_menu addItemWithTitle:@"关于 Keymaker"
                         action:@selector(orderFrontStandardAboutPanel:)
                  keyEquivalent:@""];
    [app_menu addItem:[NSMenuItem separatorItem]];
    NSMenuItem* hide_item = [[NSMenuItem alloc] initWithTitle:@"隐藏 Keymaker"
                                                       action:@selector(hide:)
                                                keyEquivalent:@"h"];
    [hide_item setTarget:[NSApplication sharedApplication]];
    [app_menu addItem:hide_item];
    [hide_item release];
    [app_menu addItem:[NSMenuItem separatorItem]];
    NSMenuItem* quit_item = [[NSMenuItem alloc] initWithTitle:@"退出 Keymaker"
                                                       action:@selector(quitKeymaker:)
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
    [g_status_item.button setImage:make_status_icon()];
    [g_status_item.button setImagePosition:NSImageOnly];
    [g_status_item.button setToolTip:@"Keymaker"];

    NSMenu* menu = [[NSMenu alloc] initWithTitle:@"Keymaker"];
    NSMenuItem* open_item = [[NSMenuItem alloc] initWithTitle:@"打开主窗口"
                                                       action:@selector(openMainWindow:)
                                                keyEquivalent:@""];
    [open_item setTarget:target];
    [menu addItem:open_item];
    [open_item release];

    [menu addItem:[NSMenuItem separatorItem]];

    NSMenuItem* quit_item = [[NSMenuItem alloc] initWithTitle:@"退出 Keymaker"
                                                       action:@selector(quitKeymaker:)
                                                keyEquivalent:@""];
    [quit_item setTarget:target];
    [menu addItem:quit_item];
    [quit_item release];

    [g_status_item setMenu:menu];
    g_status_menu = [menu retain];
    [menu release];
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
} // namespace km

#if defined(__APPLE__)

@interface KmWindowDelegate : NSObject <NSWindowDelegate>
@end

@implementation KmWindowDelegate

- (BOOL)windowShouldClose:(id)sender {
    (void)sender;
    if (!km::g_quitting.load()) {
        if (km::g_main_window) {
            [km::g_main_window orderOut:nil];
        }
        return NO;
    }
    return YES;
}

@end

@interface KmAppDelegate : NSObject <NSApplicationDelegate>
@end

@implementation KmAppDelegate

- (BOOL)applicationShouldTerminateAfterLastWindowClosed:(NSApplication*)sender {
    (void)sender;
    return NO;
}

- (BOOL)applicationShouldHandleReopen:(NSApplication*)sender hasVisibleWindows:(BOOL)flag {
    (void)sender;
    (void)flag;
    km::show_main_window_on_main_thread();
    return YES;
}

- (NSApplicationTerminateReply)applicationShouldTerminate:(NSApplication*)sender {
    (void)sender;
    km::begin_quit_on_main_thread();
    return NSTerminateCancel;
}

- (void)openMainWindow:(id)sender {
    (void)sender;
    km::show_main_window_on_main_thread();
}

- (void)quitKeymaker:(id)sender {
    (void)sender;
    km::begin_quit_on_main_thread();
}

@end

#endif

namespace km {

int run_gui(const std::string& url, const std::string& title, int width, int height) {
    g_quitting.store(false);

    webview_t w = webview_create(0, nullptr);
    if (!w) return 1;
    g_window.store(w);
    webview_set_title(w, title.c_str());
    webview_set_size(w, width, height, WEBVIEW_HINT_NONE);
    webview_navigate(w, url.c_str());

#if defined(__APPLE__)
    @autoreleasepool {
        NSApplication* app = [NSApplication sharedApplication];
        NSWindow* window = static_cast<NSWindow*>(
            webview_get_native_handle(w, WEBVIEW_NATIVE_HANDLE_KIND_UI_WINDOW));
        g_main_window = window;

        NSImage* app_icon = make_app_icon();
        [app setApplicationIconImage:app_icon];
        [app_icon release];

        if (window) {
            g_window_delegate = [[KmWindowDelegate alloc] init];
            [window setDelegate:g_window_delegate];
        }

        g_app_delegate = [[KmAppDelegate alloc] init];
        [app setDelegate:g_app_delegate];
        install_main_menu(g_app_delegate);
        install_status_item(g_app_delegate);
        app_attention::set_handler([] { request_app_attention_from_any_thread(); });
    }
#endif

    webview_error_t rc = webview_run(w);
#if defined(__APPLE__)
    app_attention::set_handler(nullptr);
#endif
    g_window.store(nullptr);

#if defined(__APPLE__)
    @autoreleasepool {
        webview_destroy(w);
        teardown_macos_ui();
    }
#else
    webview_destroy(w);
#endif
    return rc == WEBVIEW_ERROR_OK ? 0 : 1;
}

void terminate_gui() {
    g_quitting.store(true);
    webview_t w = g_window.load();
    if (!w) return;
#if defined(__APPLE__)
    if ([NSThread isMainThread]) {
        webview_terminate(w);
    } else {
        webview_dispatch(w, [](webview_t handle, void *) { webview_terminate(handle); }, nullptr);
    }
#else
    webview_terminate(w);
#endif
}

} // namespace km
