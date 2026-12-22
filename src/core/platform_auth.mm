#include "platform_auth.h"

#import <Foundation/Foundation.h>
#import <LocalAuthentication/LocalAuthentication.h>
#import <Security/Security.h>

#include <cstring>
#include <string>

namespace km::platform_auth {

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
        if (why == nil) why = @"解锁 Keymaker";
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

NSString* const kVaultKeychainService = @"com.keymaker.vault.biometric";

NSDictionary* vault_key_query(NSString* account) {
    return @{
        (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
        (__bridge id)kSecAttrService : kVaultKeychainService,
        (__bridge id)kSecAttrAccount : account,
    };
}

} // namespace

bool vault_keychain_store(const std::string& account, const std::string& key, std::string& error) {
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
        NSDictionary* query = vault_key_query(acct);
        OSStatus del_status = SecItemDelete((__bridge CFDictionaryRef)query);
        if (del_status != errSecSuccess && del_status != errSecItemNotFound) {
            error = "无法更新已保存的指纹解锁密钥：" + keychain_error_text(del_status);
            return false;
        }
        NSData* data = [NSData dataWithBytes:key.data() length:key.size()];
        NSDictionary* add_query = @{
            (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService : kVaultKeychainService,
            (__bridge id)kSecAttrAccount : acct,
            (__bridge id)kSecAttrAccessible : (__bridge id)kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
            (__bridge id)kSecValueData : data,
            (__bridge id)kSecAttrLabel : @"Keymaker 保险库指纹解锁密钥",
            (__bridge id)kSecAttrDescription : @"Keymaker Touch ID 保险库解锁包装密钥",
        };
        OSStatus add_status = SecItemAdd((__bridge CFDictionaryRef)add_query, nullptr);
        if (add_status != errSecSuccess) {
            error = "无法保存指纹解锁密钥：" + keychain_error_text(add_status);
            return false;
        }
        return true;
    }
}

bool vault_keychain_load(const std::string& account, std::string& key, bool& not_found, std::string& error) {
    @autoreleasepool {
        key.clear();
        not_found = false;
        NSString* acct = [NSString stringWithUTF8String:account.c_str()];
        if (!acct) {
            error = "钥匙串账户标识无效";
            return false;
        }
        NSDictionary* query = @{
            (__bridge id)kSecClass : (__bridge id)kSecClassGenericPassword,
            (__bridge id)kSecAttrService : kVaultKeychainService,
            (__bridge id)kSecAttrAccount : acct,
            (__bridge id)kSecReturnData : @YES,
            (__bridge id)kSecMatchLimit : (__bridge id)kSecMatchLimitOne,
        };
        CFTypeRef result = nullptr;
        OSStatus status = SecItemCopyMatching((__bridge CFDictionaryRef)query, &result);
        if (status == errSecSuccess && result) {
            NSData* data = (__bridge_transfer NSData*)result;
            key.assign(static_cast<const char*>(data.bytes), data.length);
            return true;
        }
        if (result) CFRelease(result);
        if (status == errSecItemNotFound) {
            not_found = true;
            error = "尚未启用 Touch ID 解锁保险库，请先使用主密码解锁";
            return false;
        }
        error = "读取指纹解锁密钥失败：" + keychain_error_text(status);
        return false;
    }
}

bool vault_keychain_delete(const std::string& account, std::string& error) {
    @autoreleasepool {
        NSString* acct = [NSString stringWithUTF8String:account.c_str()];
        if (!acct) {
            error = "钥匙串账户标识无效";
            return false;
        }
        NSDictionary* query = vault_key_query(acct);
        OSStatus status = SecItemDelete((__bridge CFDictionaryRef)query);
        if (status == errSecSuccess || status == errSecItemNotFound) return true;
        error = "无法删除指纹解锁密钥：" + keychain_error_text(status);
        return false;
    }
}

} // namespace km::platform_auth
