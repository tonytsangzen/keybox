#include "platform_auth.h"
#include "crypto.h"

#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <LocalAuthenticationEmbeddedUI/LocalAuthenticationEmbeddedUI.h>
#import <Security/Security.h>

#include <chrono>
#include <cstring>
#include <sys/stat.h>
#include <map>
#include <memory>
#include <mutex>
#include <string>

namespace keybox::platform_auth {

bool biometric_available() {
    @autoreleasepool {
        LAContext* ctx = [[LAContext alloc] init];
        NSError* error = nil;
        BOOL ok = [ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error];
        return ok == YES;
    }
}

AuthResult authenticate_biometric(const std::string& reason) {
    @autoreleasepool {
        AuthResult result;
        LAContext* ctx = [[LAContext alloc] init];
        NSError* error = nil;
        if (![ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&error]) {
            result.error = error ? std::string([[error localizedDescription] UTF8String]) : std::string("当前设备不支持或未启用 Touch ID");
            return result;
        }
        dispatch_semaphore_t sem = dispatch_semaphore_create(0);
        __block bool ok = false;
        __block bool cancelled = false;
        __block std::string err_msg;
        NSString* why = [NSString stringWithUTF8String:reason.c_str()];
        if (why == nil) why = @"解锁 Keybox";
        [ctx evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
           localizedReason:why
                     reply:^(BOOL success, NSError* _Nullable evalError) {
                       ok = success == YES;
                       if (!success) {
                           if (evalError) {
                               const NSInteger code = evalError.code;
                               cancelled = (code == LAErrorUserCancel || code == LAErrorSystemCancel || code == LAErrorAppCancel);
                               const char* msg = [[evalError localizedDescription] UTF8String];
                               err_msg = msg ? std::string(msg) : std::string("认证失败");
                           } else {
                               err_msg = "认证失败";
                           }
                       }
                       dispatch_semaphore_signal(sem);
                     }];
        dispatch_semaphore_wait(sem, DISPATCH_TIME_FOREVER);
        result.ok = ok;
        result.cancelled = cancelled;
        result.error = err_msg;
        return result;
    }
}

namespace {

struct EmbeddedBiometricSession {
    LAContext* context = nil;
    LAAuthenticationView* auth_view = nil;
    NSSize native_size = NSZeroSize;
    BiometricCallback done;
    bool finished = false;
};

std::shared_ptr<EmbeddedBiometricSession> g_embedded_session;

std::mutex g_attestation_mu;
std::map<std::string, int64_t> g_attestations;

int64_t now_ms() {
    return std::chrono::duration_cast<std::chrono::milliseconds>(
               std::chrono::system_clock::now().time_since_epoch())
        .count();
}

std::string issue_attestation() {
    const std::string token = keybox::crypto::random_hex(24);
    std::lock_guard<std::mutex> lk(g_attestation_mu);
    const int64_t now = now_ms();
    for (auto it = g_attestations.begin(); it != g_attestations.end();) {
        if (it->second <= now) it = g_attestations.erase(it);
        else ++it;
    }
    g_attestations[token] = now + 30000;
    return token;
}

BOOL is_cancelled_error(NSError* error) {
    if (!error) return NO;
    return error.code == LAErrorUserCancel;
}

std::string ns_error_text(NSError* error, const char* fallback) {
    if (!error) return fallback;
    const char* msg = [[error localizedDescription] UTF8String];
    return msg ? std::string(msg) : std::string(fallback);
}

NSRect embedded_frame(NSView* host, double x, double y, double width, double height, NSSize native_size) {
    const CGFloat inner_w = native_size.width > 0 ? MIN(native_size.width, width) : width;
    const CGFloat inner_h = native_size.height > 0 ? MIN(native_size.height, height) : height;
    const CGFloat dx = (width - inner_w) / 2.0;
    const CGFloat dy = (height - inner_h) / 2.0;
    const CGFloat host_height = host.bounds.size.height;
    const CGFloat y_pos = [host isFlipped] ? (y + dy) : (host_height - y - height + dy);
    return NSMakeRect(x + dx, y_pos, inner_w, inner_h);
}

} // namespace

void biometric_embedded_start(void* host_view, double x, double y, double width, double height,
                              const std::string& reason, BiometricCallback done) {
    @autoreleasepool {
        if (![NSThread isMainThread]) {
            AuthResult r;
            r.error = "内嵌指纹视图必须在主线程启动";
            if (done) done(r);
            return;
        }
        biometric_embedded_cancel();
        if (!host_view) {
            AuthResult r;
            r.error = "无法获取界面视图";
            if (done) done(r);
            return;
        }
        if (@available(macOS 12.0, *)) {
            NSView* host = (__bridge NSView*)host_view;
            LAContext* ctx = [[LAContext alloc] init];
            NSError* policy_error = nil;
            if (![ctx canEvaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics error:&policy_error]) {
                AuthResult r;
                r.error = ns_error_text(policy_error, "当前设备不支持或未启用 Touch ID");
                if (done) done(r);
                return;
            }
            auto session = std::make_shared<EmbeddedBiometricSession>();
            session->context = ctx;
            session->done = std::move(done);
            session->auth_view = [[LAAuthenticationView alloc] initWithContext:ctx controlSize:NSControlSizeSmall];
            session->native_size = session->auth_view.fittingSize;
            session->auth_view.frame = embedded_frame(host, x, y, width, height, session->native_size);
            [host addSubview:session->auth_view];
            [host layoutSubtreeIfNeeded];
            g_embedded_session = session;
            NSString* why = [NSString stringWithUTF8String:reason.c_str()];
            if (why == nil) why = @"解锁 Keybox";
            dispatch_async(dispatch_get_main_queue(), ^{
                if (session->finished || g_embedded_session != session) return;
                NSWindow* window = host.window;
                NSApplication* app = [NSApplication sharedApplication];
                if (!window || !window.isVisible || !window.isKeyWindow || !app.isActive) {
                    session->finished = true;
                    if (g_embedded_session == session) g_embedded_session.reset();
                    if (session->auth_view) {
                        [session->auth_view removeFromSuperview];
                        session->auth_view = nil;
                    }
                    AuthResult result;
                    result.error = "应用窗口未激活，请在窗口聚焦后重新验证指纹";
                    auto callback = std::move(session->done);
                    if (callback) callback(result);
                    return;
                }
                [ctx evaluatePolicy:LAPolicyDeviceOwnerAuthenticationWithBiometrics
                   localizedReason:why
                             reply:^(BOOL success, NSError* _Nullable evalError) {
                               const bool ok = success == YES;
                               const bool cancelled = !ok && is_cancelled_error(evalError);
                               const std::string err = ok ? std::string() :
                                   ns_error_text(evalError, cancelled ? "已取消指纹验证" : "指纹验证失败");
                               dispatch_async(dispatch_get_main_queue(), ^{
                                   if (session->finished) return;
                                   session->finished = true;
                                   if (g_embedded_session == session) g_embedded_session.reset();
                                   if (session->auth_view) {
                                       [session->auth_view removeFromSuperview];
                                       session->auth_view = nil;
                                   }
                                   AuthResult result;
                                   result.ok = ok;
                                   result.cancelled = cancelled;
                                   result.error = err;
                                   if (ok) result.attestation = issue_attestation();
                                   auto callback = std::move(session->done);
                                   if (callback) callback(result);
                               });
                             }];
            });
            return;
        }
        AuthResult r;
        r.error = "内嵌 Touch ID 需要 macOS 12 或更高版本";
        if (done) done(r);
    }
}

void biometric_embedded_reposition(void* host_view, double x, double y, double width, double height) {
    if (![NSThread isMainThread] || !host_view) return;
    auto session = g_embedded_session;
    if (!session || session->finished || !session->auth_view) return;
    NSView* host = (__bridge NSView*)host_view;
    session->auth_view.frame = embedded_frame(host, x, y, width, height, session->native_size);
}

void biometric_embedded_cancel() {
    if (![NSThread isMainThread]) return;
    auto session = g_embedded_session;
    if (!session || session->finished) return;
    g_embedded_session.reset();
    session->finished = true;
    if (session->context) [session->context invalidate];
    if (session->auth_view) {
        [session->auth_view removeFromSuperview];
        session->auth_view = nil;
    }
    auto callback = std::move(session->done);
    if (callback) {
        AuthResult result;
        result.cancelled = true;
        result.error = "已取消指纹验证";
        callback(result);
    }
}

bool consume_biometric_attestation(const std::string& attestation, std::string& error) {
    if (attestation.empty()) {
        error = "缺少指纹认证凭据";
        return false;
    }
    std::lock_guard<std::mutex> lk(g_attestation_mu);
    const int64_t now = now_ms();
    for (auto it = g_attestations.begin(); it != g_attestations.end();) {
        if (it->second <= now) it = g_attestations.erase(it);
        else ++it;
    }
    auto it = g_attestations.find(attestation);
    if (it == g_attestations.end()) {
        error = "指纹认证已失效或已使用，请重新验证";
        return false;
    }
    g_attestations.erase(it);
    return true;
}

namespace {

std::string keychain_error_text(OSStatus status) {
    CFStringRef msg = SecCopyErrorMessageString(status, nullptr);
    std::string out = "错误码 " + std::to_string(static_cast<int>(status));
    if (msg) {
        NSString* s = [NSString stringWithFormat:@"%@（%d）", (__bridge NSString*)msg, static_cast<int>(status)];
        out = [s UTF8String] ?: out;
        CFRelease(msg);
    }
    return out;
}

NSString* const kVaultKeychainService = @"com.keybox.vault.biometric.v2";

std::string code_identity() {
    @autoreleasepool {
        SecCodeRef self = nullptr;
        if (SecCodeCopySelf(kSecCSDefaultFlags, &self) != errSecSuccess || !self) return "";
        std::string requirement_text;
        SecRequirementRef requirement = nullptr;
        if (SecCodeCopyDesignatedRequirement(self, kSecCSDefaultFlags, &requirement) == errSecSuccess && requirement) {
            CFStringRef text = nullptr;
            if (SecRequirementCopyString(requirement, kSecCSDefaultFlags, &text) == errSecSuccess && text) {
                const char* utf8 = [(__bridge NSString*)text UTF8String];
                if (utf8) requirement_text = utf8;
                CFRelease(text);
            }
            CFRelease(requirement);
        }
        if (!requirement_text.empty()) {
            CFRelease(self);
            return "req-" + keybox::crypto::hex_encode(
                                 keybox::crypto::sha256("keybox-code-requirement-v1:" + requirement_text));
        }
        CFDictionaryRef info = nullptr;
        const OSStatus status = SecCodeCopySigningInformation(self, kSecCSSigningInformation, &info);
        CFRelease(self);
        if (status != errSecSuccess || !info) return "";
        std::string out;
        const void* unique = CFDictionaryGetValue(info, kSecCodeInfoUnique);
        if (unique && CFGetTypeID(unique) == CFDataGetTypeID()) {
            NSData* data = (__bridge NSData*)unique;
            if (data.length > 0) {
                out = keybox::crypto::hex_encode(std::string_view(static_cast<const char*>(data.bytes), data.length));
            }
        }
        CFRelease(info);
        return out;
    }
}

SecKeychainRef open_custom_keychain(const std::string& path, bool create, std::string& error) {
    NSString* ns_path = [NSString stringWithUTF8String:path.c_str()];
    if (!ns_path) {
        error = "独立钥匙串路径无效";
        return nullptr;
    }
    SecKeychainRef kc = nullptr;
    struct stat file_stat {};
    if (::stat(path.c_str(), &file_stat) != 0) {
        if (!create) {
            error = "独立钥匙串不存在";
            return nullptr;
        }
        OSStatus st = SecKeychainCreate(ns_path.UTF8String, 0, "", false, nullptr, &kc);
        if (st != errSecSuccess || !kc) {
            error = "无法创建独立钥匙串：" + keychain_error_text(st);
            return nullptr;
        }
        ::chmod(path.c_str(), 0600);
    } else {
        OSStatus st = SecKeychainOpen(ns_path.UTF8String, &kc);
        if (st != errSecSuccess || !kc) {
            error = "无法打开独立钥匙串：" + keychain_error_text(st);
            return nullptr;
        }
    }
    SecKeychainUnlock(kc, 0, "", true);
    return kc;
}

SecKeychainItemRef find_item(SecKeychainRef kc, NSString* acct, OSStatus& status) {
    SecKeychainItemRef item = nullptr;
    const char* service = [kVaultKeychainService UTF8String];
    const char* account = [acct UTF8String];
    status = SecKeychainFindGenericPassword(
        kc, static_cast<UInt32>(std::strlen(service)), service,
        static_cast<UInt32>(std::strlen(account)), account, nullptr, nullptr, &item);
    return item;
}

} // namespace

std::string vault_keychain_code_identity() {
    return code_identity();
}

bool vault_keychain_store(const std::string& path, const std::string& account, const std::string& key, std::string& error) {
    @autoreleasepool {
        if (key.size() != 32) {
            error = "保险库解锁密钥长度无效";
            return false;
        }
        NSString* acct = [NSString stringWithUTF8String:account.c_str()];
        if (!acct) {
            error = "钥匙串账户标识无效";
            return false;
        }
        SecKeychainRef kc = open_custom_keychain(path, true, error);
        if (!kc) return false;

        OSStatus find_status = errSecSuccess;
        SecKeychainItemRef existing = find_item(kc, acct, find_status);
        if (existing) {
            SecKeychainItemDelete(existing);
            CFRelease(existing);
        }

        SecTrustedApplicationRef ta = nullptr;
        OSStatus tr = SecTrustedApplicationCreateFromPath(nullptr, &ta);
        NSArray* trusted = (tr == errSecSuccess && ta) ? @[(__bridge id)ta] : @[];
        SecAccessRef access = nullptr;
        OSStatus ar = SecAccessCreate(CFSTR("Keybox 保险库指纹解锁密钥"), (__bridge CFArrayRef)trusted, &access);
        if (ar != errSecSuccess || !access) {
            error = "无法创建钥匙串访问控制：" + keychain_error_text(ar);
            if (ta) CFRelease(ta);
            CFRelease(kc);
            return false;
        }

        const char* service = [kVaultKeychainService UTF8String];
        const char* account_c = [acct UTF8String];
        SecKeychainAttribute attrs[2];
        attrs[0].tag = kSecServiceItemAttr;
        attrs[0].length = static_cast<UInt32>(std::strlen(service));
        attrs[0].data = const_cast<char*>(service);
        attrs[1].tag = kSecAccountItemAttr;
        attrs[1].length = static_cast<UInt32>(std::strlen(account_c));
        attrs[1].data = const_cast<char*>(account_c);
        SecKeychainAttributeList list = {2, attrs};
        SecKeychainItemRef item = nullptr;
        OSStatus st = SecKeychainItemCreateFromContent(
            kSecGenericPasswordItemClass, &list, static_cast<UInt32>(key.size()),
            key.data(), kc, access, &item);
        if (item) CFRelease(item);
        CFRelease(access);
        if (ta) CFRelease(ta);
        CFRelease(kc);
        if (st != errSecSuccess) {
            error = "无法保存指纹解锁密钥：" + keychain_error_text(st);
            return false;
        }
        return true;
    }
}

bool vault_keychain_load(const std::string& path, const std::string& account, std::string& key, bool& not_found,
                         std::string& error) {
    @autoreleasepool {
        key.clear();
        not_found = false;
        NSString* acct = [NSString stringWithUTF8String:account.c_str()];
        if (!acct) {
            error = "钥匙串账户标识无效";
            return false;
        }
        std::string open_error;
        SecKeychainRef kc = open_custom_keychain(path, false, open_error);
        if (!kc) {
            if (open_error == "独立钥匙串不存在") {
                not_found = true;
                error.clear();
            } else {
                error = open_error;
            }
            return false;
        }
        const char* service = [kVaultKeychainService UTF8String];
        const char* account_c = [acct UTF8String];
        UInt32 len = 0;
        void* data = nullptr;
        SecKeychainItemRef item = nullptr;
        OSStatus st = SecKeychainFindGenericPassword(
            kc, static_cast<UInt32>(std::strlen(service)), service,
            static_cast<UInt32>(std::strlen(account_c)), account_c, &len, &data, &item);
        if (item) CFRelease(item);
        CFRelease(kc);
        if (st == errSecItemNotFound) {
            not_found = true;
            error.clear();
            return false;
        }
        if (st != errSecSuccess || !data) {
            error = "读取指纹解锁密钥失败：" + keychain_error_text(st);
            if (data) SecKeychainItemFreeContent(nullptr, data);
            return false;
        }
        key.assign(static_cast<const char*>(data), len);
        SecKeychainItemFreeContent(nullptr, data);
        return true;
    }
}

bool vault_keychain_has_item(const std::string& path, const std::string& account, bool& exists, std::string& error) {
    @autoreleasepool {
        exists = false;
        NSString* acct = [NSString stringWithUTF8String:account.c_str()];
        if (!acct) {
            error = "钥匙串账户标识无效";
            return false;
        }
        std::string open_error;
        SecKeychainRef kc = open_custom_keychain(path, false, open_error);
        if (!kc) {
            if (open_error == "独立钥匙串不存在") {
                error.clear();
                return true;
            }
            error = open_error;
            return false;
        }
        OSStatus st = errSecSuccess;
        SecKeychainItemRef item = find_item(kc, acct, st);
        if (item) CFRelease(item);
        CFRelease(kc);
        if (st == errSecSuccess) {
            exists = true;
            return true;
        }
        if (st == errSecItemNotFound) {
            exists = false;
            return true;
        }
        error = "检查独立钥匙串失败：" + keychain_error_text(st);
        return false;
    }
}

bool vault_keychain_delete(const std::string& path, const std::string& account, std::string& error) {
    @autoreleasepool {
        NSString* acct = [NSString stringWithUTF8String:account.c_str()];
        if (!acct) {
            error = "钥匙串账户标识无效";
            return false;
        }
        std::string open_error;
        SecKeychainRef kc = open_custom_keychain(path, false, open_error);
        if (!kc) {
            if (open_error == "独立钥匙串不存在") return true;
            error = open_error;
            return false;
        }
        OSStatus st = errSecSuccess;
        SecKeychainItemRef item = find_item(kc, acct, st);
        if (item) {
            OSStatus del = SecKeychainItemDelete(item);
            CFRelease(item);
            CFRelease(kc);
            if (del != errSecSuccess && del != errSecItemNotFound) {
                error = "无法删除指纹解锁密钥：" + keychain_error_text(del);
                return false;
            }
            return true;
        }
        CFRelease(kc);
        if (st == errSecItemNotFound) return true;
        error = "无法定位指纹解锁密钥：" + keychain_error_text(st);
        return false;
    }
}

} // namespace keybox::platform_auth
