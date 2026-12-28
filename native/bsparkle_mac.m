#include "bsparkle_mac.h"

#import <AppKit/AppKit.h>
#import <Foundation/Foundation.h>
#import <Security/Authorization.h>
#import <Security/AuthorizationTags.h>
#import <Security/Security.h>

#include <dlfcn.h>
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/event.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static NSString *ns_str_from_bytes(const uint8_t *bytes, size_t len) {
    if (!bytes || len == 0) {
        return nil;
    }
    return [[NSString alloc] initWithBytes:bytes length:len encoding:NSUTF8StringEncoding];
}

static size_t copy_ns_str(NSString *str, uint8_t *out_buf, size_t out_cap) {
    if (!str || !out_buf || out_cap == 0) {
        return 0;
    }
    const char *utf8 = [str UTF8String];
    if (!utf8) {
        return 0;
    }
    size_t len = strlen(utf8);
    if (len == 0 || len > out_cap) {
        return 0;
    }
    memcpy(out_buf, utf8, len);
    return len;
}

static bool running_in_app_bundle(void) {
    NSString *bp = [[NSBundle mainBundle] bundlePath];
    return bp != nil && [bp hasSuffix:@".app"];
}

static bool is_url_translocated(NSURL *url) {
    if (!url) {
        return false;
    }
    NSString *path = url.path;
    if (path && [path containsString:@"/AppTranslocation/"]) {
        return true;
    }
    typedef Boolean (*SecTranslocateIsTranslocatedURLFn)(CFURLRef path, bool *isTranslocated, CFErrorRef *error);
    void *handle = dlopen("/System/Library/Frameworks/Security.framework/Security", RTLD_LAZY);
    if (handle) {
        SecTranslocateIsTranslocatedURLFn fn =
            (SecTranslocateIsTranslocatedURLFn)dlsym(handle, "SecTranslocateIsTranslocatedURL");
        if (fn) {
            bool translocated = false;
            CFErrorRef err = NULL;
            Boolean ok = fn((__bridge CFURLRef)url, &translocated, &err);
            if (err) {
                CFRelease(err);
            }
            dlclose(handle);
            if (ok) {
                return translocated;
            }
            return false;
        }
        dlclose(handle);
    }
    return false;
}

static int run_tool_wait(const char *path, char *const argv[]) {
    pid_t pid = -1;
    int rc = posix_spawn(&pid, path, NULL, NULL, argv, environ);
    if (rc != 0) {
        return -1;
    }
    int status = 0;
    for (;;) {
        pid_t waited = waitpid(pid, &status, 0);
        if (waited < 0) {
            if (errno == EINTR) {
                continue;
            }
            return -1;
        }
        break;
    }
    if (WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        return 0;
    }
    return -1;
}

static NSString *copy_self_team_id(void) {
    SecCodeRef selfCode = NULL;
    if (SecCodeCopySelf(kSecCSDefaultFlags, &selfCode) != errSecSuccess || !selfCode) {
        return nil;
    }
    SecStaticCodeRef staticCode = NULL;
    OSStatus st = SecCodeCopyStaticCode(selfCode, kSecCSDefaultFlags, &staticCode);
    CFRelease(selfCode);
    if (st != errSecSuccess || !staticCode) {
        return nil;
    }
    CFDictionaryRef info = NULL;
    st = SecCodeCopySigningInformation(staticCode, kSecCSSigningInformation, &info);
    CFRelease(staticCode);
    if (st != errSecSuccess || !info) {
        return nil;
    }
    NSDictionary *dict = (__bridge_transfer NSDictionary *)info;
    id team = dict[(__bridge NSString *)kSecCodeInfoTeamIdentifier];
    if ([team isKindOfClass:[NSString class]] && [(NSString *)team length] > 0) {
        return (NSString *)team;
    }
    return nil;
}

static bool is_safe_requirement_token(NSString *s) {
    if (!s || s.length == 0 || s.length > 256) {
        return false;
    }
    for (NSUInteger i = 0; i < s.length; i++) {
        unichar c = [s characterAtIndex:i];
        bool ok = (c >= 'a' && c <= 'z') ||
                  (c >= 'A' && c <= 'Z') ||
                  (c >= '0' && c <= '9') ||
                  c == '.' || c == '-' || c == '_';
        if (!ok) {
            return false;
        }
    }
    return true;
}

size_t bsparkle_mac_os_version(uint8_t *out_buf, size_t out_cap) {
    @autoreleasepool {
        NSOperatingSystemVersion v = [[NSProcessInfo processInfo] operatingSystemVersion];
        NSString *s = [NSString stringWithFormat:@"%ld.%ld.%ld",
                       (long)v.majorVersion, (long)v.minorVersion, (long)v.patchVersion];
        return copy_ns_str(s, out_buf, out_cap);
    }
}

size_t bsparkle_mac_main_bundle_path(uint8_t *out_buf, size_t out_cap) {
    @autoreleasepool {
        if (!running_in_app_bundle()) {
            return 0;
        }
        return copy_ns_str([[NSBundle mainBundle] bundlePath], out_buf, out_cap);
    }
}

static size_t read_bundle_plist_string(const uint8_t *app_path, size_t app_path_len,
                                       NSString *key, uint8_t *out_buf, size_t out_cap) {
    @autoreleasepool {
        NSString *path = ns_str_from_bytes(app_path, app_path_len);
        if (!path) {
            return 0;
        }
        NSString *plistPath = [path stringByAppendingPathComponent:@"Contents/Info.plist"];
        NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:plistPath];
        if (!plist) {
            return 0;
        }
        id val = plist[key];
        if (![val isKindOfClass:[NSString class]]) {
            return 0;
        }
        return copy_ns_str((NSString *)val, out_buf, out_cap);
    }
}

size_t bsparkle_mac_bundle_version(const uint8_t *app_path, size_t app_path_len,
                                   uint8_t *out_buf, size_t out_cap) {
    return read_bundle_plist_string(app_path, app_path_len, @"CFBundleShortVersionString", out_buf, out_cap);
}

size_t bsparkle_mac_bundle_id(const uint8_t *app_path, size_t app_path_len,
                              uint8_t *out_buf, size_t out_cap) {
    return read_bundle_plist_string(app_path, app_path_len, @"CFBundleIdentifier", out_buf, out_cap);
}

int32_t bsparkle_mac_install_capability(void) {
    @autoreleasepool {
        if (!running_in_app_bundle()) {
            return BSPARKLE_CAP_NOT_IN_APP_BUNDLE;
        }
        NSString *bundlePath = [[NSBundle mainBundle] bundlePath];
        NSURL *bundleURL = [NSURL fileURLWithPath:bundlePath];
        if (is_url_translocated(bundleURL)) {
            return BSPARKLE_CAP_TRANSLOCATED;
        }
        NSString *parentDir = [bundlePath stringByDeletingLastPathComponent];
        const char *bundleC = [bundlePath fileSystemRepresentation];
        const char *parentC = [parentDir fileSystemRepresentation];
        if (bundleC && parentC && access(bundleC, W_OK) == 0 && access(parentC, W_OK) == 0) {
            return BSPARKLE_CAP_READY_DIRECT;
        }
        return BSPARKLE_CAP_READY_ELEVATED;
    }
}

int32_t bsparkle_mac_verify_bundle(const uint8_t *app_path, size_t app_path_len,
                                   const uint8_t *expected_bid, size_t expected_bid_len,
                                   int32_t require_same_team) {
    @autoreleasepool {
        NSString *path = ns_str_from_bytes(app_path, app_path_len);
        NSString *expBid = ns_str_from_bytes(expected_bid, expected_bid_len);
        if (!path || !expBid || ![path hasSuffix:@".app"]) {
            return BSPARKLE_VERIFY_BAD_PATH;
        }

        NSFileManager *fm = [NSFileManager defaultManager];
        BOOL isDir = NO;
        if (![fm fileExistsAtPath:path isDirectory:&isDir] || !isDir) {
            return BSPARKLE_VERIFY_BAD_PATH;
        }

        // Verify Info.plist bundle ID first.
        NSString *plistPath = [path stringByAppendingPathComponent:@"Contents/Info.plist"];
        NSDictionary *plist = [NSDictionary dictionaryWithContentsOfFile:plistPath];
        id actualBid = plist[@"CFBundleIdentifier"];
        if (![actualBid isKindOfClass:[NSString class]] || ![(NSString *)actualBid isEqualToString:expBid]) {
            return BSPARKLE_VERIFY_ID_MISMATCH;
        }

        NSURL *url = [NSURL fileURLWithPath:path];
        SecStaticCodeRef targetCode = NULL;
        if (SecStaticCodeCreateWithPath((__bridge CFURLRef)url, kSecCSDefaultFlags, &targetCode) != errSecSuccess ||
            !targetCode) {
            return BSPARKLE_VERIFY_BAD_SIGNATURE;
        }

        SecCSFlags checkFlags = kSecCSCheckAllArchitectures | kSecCSCheckNestedCode | kSecCSStrictValidate;
        SecRequirementRef req = NULL;

        NSString *selfTeam = copy_self_team_id();
        if (selfTeam != nil && require_same_team != 0) {
            if (!is_safe_requirement_token(expBid) || !is_safe_requirement_token(selfTeam)) {
                CFRelease(targetCode);
                return BSPARKLE_VERIFY_BAD_PATH;
            }
            NSString *reqStr = [NSString stringWithFormat:
                @"identifier \"%@\" and anchor apple generic and certificate leaf[subject.OU] = \"%@\"",
                expBid, selfTeam];
            OSStatus reqSt = SecRequirementCreateWithString((__bridge CFStringRef)reqStr, kSecCSDefaultFlags, &req);
            if (reqSt != errSecSuccess || !req) {
                CFRelease(targetCode);
                return BSPARKLE_VERIFY_BAD_SIGNATURE;
            }
        } else if (require_same_team == 2) {
            // Strict mode demanded a real Developer ID team, but running binary has none.
            CFRelease(targetCode);
            return BSPARKLE_VERIFY_TEAM_MISMATCH;
        }

        CFErrorRef cfErr = NULL;
        OSStatus validSt = SecStaticCodeCheckValidityWithErrors(targetCode, checkFlags, req, &cfErr);
        if (req) {
            CFRelease(req);
        }
        if (cfErr) {
            CFRelease(cfErr);
        }

        if (validSt != errSecSuccess) {
            CFRelease(targetCode);
            return (validSt == errSecCSReqFailed) ? BSPARKLE_VERIFY_TEAM_MISMATCH : BSPARKLE_VERIFY_BAD_SIGNATURE;
        }

        // Confirm signed identifier matches expected bundle ID even for ad-hoc dev builds.
        CFDictionaryRef signInfo = NULL;
        OSStatus infoSt = SecCodeCopySigningInformation(targetCode, kSecCSSigningInformation, &signInfo);
        CFRelease(targetCode);
        if (infoSt != errSecSuccess || !signInfo) {
            return BSPARKLE_VERIFY_BAD_SIGNATURE;
        }
        NSDictionary *dict = (__bridge_transfer NSDictionary *)signInfo;
        id signedId = dict[(__bridge NSString *)kSecCodeInfoIdentifier];
        if (![signedId isKindOfClass:[NSString class]] || ![(NSString *)signedId isEqualToString:expBid]) {
            return BSPARKLE_VERIFY_ID_MISMATCH;
        }

        return BSPARKLE_VERIFY_OK;
    }
}

int32_t bsparkle_mac_extract_zip(const uint8_t *zip_path, size_t zip_path_len,
                                 const uint8_t *dest_dir, size_t dest_dir_len) {
    @autoreleasepool {
        NSString *zip = ns_str_from_bytes(zip_path, zip_path_len);
        NSString *dst = ns_str_from_bytes(dest_dir, dest_dir_len);
        if (!zip || !dst) {
            return -1;
        }
        const char *zipC = [zip fileSystemRepresentation];
        const char *dstC = [dst fileSystemRepresentation];
        if (!zipC || !dstC) {
            return -1;
        }
        char *argv[] = { "/usr/bin/ditto", "-x", "-k", (char *)zipC, (char *)dstC, NULL };
        return run_tool_wait("/usr/bin/ditto", argv);
    }
}

int32_t bsparkle_mac_remove_quarantine(const uint8_t *path, size_t path_len) {
    @autoreleasepool {
        NSString *nsPath = ns_str_from_bytes(path, path_len);
        if (!nsPath) {
            return -1;
        }
        const char *pC = [nsPath fileSystemRepresentation];
        if (!pC) {
            return -1;
        }
        char *argv[] = { "/usr/bin/xattr", "-d", "-r", "com.apple.quarantine", (char *)pC, NULL };
        // Best-effort: xattr returns non-zero when attribute is absent, which is fine.
        (void)run_tool_wait("/usr/bin/xattr", argv);
        return 0;
    }
}

int32_t bsparkle_mac_wait_pid_exit(int32_t pid, uint64_t timeout_ms) {
    if (pid <= 0) {
        return 0;
    }
    if (kill((pid_t)pid, 0) != 0 && errno == ESRCH) {
        return 0;
    }

    int kq = kqueue();
    if (kq < 0) {
        return -1;
    }

    struct kevent kev;
    EV_SET(&kev, (uintptr_t)pid, EVFILT_PROC, EV_ADD | EV_ONESHOT, NOTE_EXIT, 0, NULL);
    struct timespec ts;
    ts.tv_sec = (time_t)(timeout_ms / 1000u);
    ts.tv_nsec = (long)((timeout_ms % 1000u) * 1000000u);

    int rc = kevent(kq, &kev, 1, &kev, 1, &ts);
    int saved_errno = errno;
    close(kq);

    if (rc > 0) {
        return 0;
    }
    if (rc < 0 && saved_errno == ESRCH) {
        return 0;
    }
    // Re-check if process exited right before timeout/race.
    if (kill((pid_t)pid, 0) != 0 && errno == ESRCH) {
        return 0;
    }
    return -1;
}

int32_t bsparkle_mac_stat_owner(const uint8_t *path, size_t path_len,
                                uint32_t *out_uid, uint32_t *out_gid) {
    if (!out_uid || !out_gid) {
        return -1;
    }
    *out_uid = 0;
    *out_gid = 0;
    @autoreleasepool {
        NSString *nsPath = ns_str_from_bytes(path, path_len);
        if (!nsPath) {
            return -1;
        }
        const char *pC = [nsPath fileSystemRepresentation];
        struct stat st;
        if (!pC || stat(pC, &st) != 0) {
            return -1;
        }
        *out_uid = (uint32_t)st.st_uid;
        *out_gid = (uint32_t)st.st_gid;
        return 0;
    }
}

int32_t bsparkle_mac_atomic_replace(const uint8_t *target_app, size_t target_app_len,
                                    const uint8_t *staged_app, size_t staged_app_len,
                                    uint32_t owner_uid, uint32_t owner_gid,
                                    int32_t preserve_owner) {
    @autoreleasepool {
        NSString *targetPath = ns_str_from_bytes(target_app, target_app_len);
        NSString *stagedPath = ns_str_from_bytes(staged_app, staged_app_len);
        if (!targetPath || !stagedPath) {
            return -1;
        }

        NSURL *targetURL = [NSURL fileURLWithPath:targetPath];
        NSURL *stagedURL = [NSURL fileURLWithPath:stagedPath];
        NSString *backupName = [NSString stringWithFormat:@".%@.bsparkle-backup-%d",
                                [targetPath lastPathComponent], (int)getpid()];

        NSError *err = nil;
        NSURL *resultingURL = nil;
        BOOL ok = [[NSFileManager defaultManager]
            replaceItemAtURL:targetURL
               withItemAtURL:stagedURL
              backupItemName:backupName
                     options:0
            resultingItemURL:&resultingURL
                       error:&err];
        if (!ok) {
            fprintf(stderr, "bsparkle: atomic replace failed: %s\n",
                    err ? err.localizedDescription.UTF8String : "unknown error");
            return -1;
        }

        if (preserve_owner != 0 && geteuid() == 0) {
            NSString *ownerSpec = [NSString stringWithFormat:@"%u:%u", owner_uid, owner_gid];
            const char *ownerC = [ownerSpec UTF8String];
            const char *targetC = [targetPath fileSystemRepresentation];
            if (ownerC && targetC) {
                char *argv[] = { "/usr/sbin/chown", "-R", (char *)ownerC, (char *)targetC, NULL };
                (void)run_tool_wait("/usr/sbin/chown", argv);
            }
        }
        return 0;
    }
}

int32_t bsparkle_mac_relaunch_app(const uint8_t *app_path, size_t app_path_len,
                                  uint32_t as_uid, int32_t elevated) {
    @autoreleasepool {
        NSString *nsPath = ns_str_from_bytes(app_path, app_path_len);
        if (!nsPath) {
            return -1;
        }
        const char *pC = [nsPath fileSystemRepresentation];
        if (!pC) {
            return -1;
        }

        if (elevated != 0 && geteuid() == 0) {
            char uidBuf[32];
            snprintf(uidBuf, sizeof(uidBuf), "%u", as_uid);
            char *argv[] = { "/bin/launchctl", "asuser", uidBuf, "/usr/bin/open", "-n", (char *)pC, NULL };
            return run_tool_wait("/bin/launchctl", argv);
        }

        char *argv[] = { "/usr/bin/open", "-n", (char *)pC, NULL };
        return run_tool_wait("/usr/bin/open", argv);
    }
}

int32_t bsparkle_mac_spawn_apply_direct(const uint8_t *self_exe, size_t self_exe_len,
                                        int32_t wait_pid,
                                        const uint8_t *target_app, size_t target_app_len,
                                        const uint8_t *staged_app, size_t staged_app_len,
                                        const uint8_t *stage_dir, size_t stage_dir_len,
                                        const uint8_t *state_file, size_t state_file_len,
                                        const uint8_t *bundle_id, size_t bundle_id_len) {
    @autoreleasepool {
        NSString *exe = ns_str_from_bytes(self_exe, self_exe_len);
        NSString *target = ns_str_from_bytes(target_app, target_app_len);
        NSString *staged = ns_str_from_bytes(staged_app, staged_app_len);
        NSString *stage = ns_str_from_bytes(stage_dir, stage_dir_len);
        NSString *state = ns_str_from_bytes(state_file, state_file_len);
        NSString *bid = ns_str_from_bytes(bundle_id, bundle_id_len);
        if (!exe || !target || !staged || !stage || !state || !bid) {
            return -1;
        }

        char pidBuf[32];
        snprintf(pidBuf, sizeof(pidBuf), "%d", wait_pid);

        const char *exeC = [exe fileSystemRepresentation];
        char *argv[] = {
            (char *)exeC,
            "--bsparkle-apply",
            "--wait-pid", pidBuf,
            "--target", (char *)[target fileSystemRepresentation],
            "--staged", (char *)[staged fileSystemRepresentation],
            "--stage-dir", (char *)[stage fileSystemRepresentation],
            "--state-file", (char *)[state fileSystemRepresentation],
            "--bundle-id", (char *)[bid UTF8String],
            NULL
        };

        posix_spawnattr_t attr;
        if (posix_spawnattr_init(&attr) != 0) {
            return -1;
        }
        (void)posix_spawnattr_setflags(&attr, POSIX_SPAWN_SETSID);

        pid_t child = -1;
        int rc = posix_spawn(&child, exeC, NULL, &attr, argv, environ);
        posix_spawnattr_destroy(&attr);
        return (rc == 0 && child > 0) ? 0 : -1;
    }
}

static bool wait_for_ready_marker(FILE *commPipe, int timeout_ms) {
    if (!commPipe) {
        return false;
    }
    int fd = fileno(commPipe);
    if (fd < 0) {
        return false;
    }
    char buf[128];
    size_t used = 0;
    struct timeval start_tv;
    gettimeofday(&start_tv, NULL);

    for (;;) {
        struct timeval now_tv;
        gettimeofday(&now_tv, NULL);
        long elapsed_ms = (now_tv.tv_sec - start_tv.tv_sec) * 1000L +
                          (now_tv.tv_usec - start_tv.tv_usec) / 1000L;
        int remaining = timeout_ms - (int)elapsed_ms;
        if (remaining <= 0) {
            return false;
        }
        struct pollfd pfd = { .fd = fd, .events = POLLIN, .revents = 0 };
        int prc = poll(&pfd, 1, remaining);
        if (prc <= 0) {
            if (prc < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
        ssize_t n = read(fd, buf + used, sizeof(buf) - 1u - used);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            return false;
        }
        used += (size_t)n;
        buf[used] = '\0';
        if (strstr(buf, "BSPARKLE_READY") != NULL) {
            return true;
        }
        if (used >= sizeof(buf) - 1u) {
            return false;
        }
    }
}

int32_t bsparkle_mac_spawn_apply_elevated(const uint8_t *self_exe, size_t self_exe_len,
                                          int32_t wait_pid,
                                          uint32_t owner_uid, uint32_t owner_gid,
                                          const uint8_t *target_app, size_t target_app_len,
                                          const uint8_t *staged_app, size_t staged_app_len,
                                          const uint8_t *stage_dir, size_t stage_dir_len,
                                          const uint8_t *state_file, size_t state_file_len,
                                          const uint8_t *bundle_id, size_t bundle_id_len) {
    @autoreleasepool {
        NSString *exe = ns_str_from_bytes(self_exe, self_exe_len);
        NSString *target = ns_str_from_bytes(target_app, target_app_len);
        NSString *staged = ns_str_from_bytes(staged_app, staged_app_len);
        NSString *stage = ns_str_from_bytes(stage_dir, stage_dir_len);
        NSString *state = ns_str_from_bytes(state_file, state_file_len);
        NSString *bid = ns_str_from_bytes(bundle_id, bundle_id_len);
        if (!exe || !target || !staged || !stage || !state || !bid) {
            return BSPARKLE_ELEV_FAILED;
        }

        const char *exeC = [exe fileSystemRepresentation];
        if (!exeC) {
            return BSPARKLE_ELEV_FAILED;
        }

        AuthorizationRef auth = NULL;
        OSStatus st = AuthorizationCreate(NULL, kAuthorizationEmptyEnvironment, kAuthorizationFlagDefaults, &auth);
        if (st != errAuthorizationSuccess || !auth) {
            return BSPARKLE_ELEV_FAILED;
        }

        AuthorizationItem right = {
            .name = kAuthorizationRightExecute,
            .valueLength = strlen(exeC),
            .value = (void *)exeC,
            .flags = 0,
        };
        AuthorizationRights rights = { .count = 1, .items = &right };
        AuthorizationFlags flags = kAuthorizationFlagDefaults |
                                   kAuthorizationFlagInteractionAllowed |
                                   kAuthorizationFlagPreAuthorize |
                                   kAuthorizationFlagExtendRights;

        st = AuthorizationCopyRights(auth, &rights, kAuthorizationEmptyEnvironment, flags, NULL);
        if (st == errAuthorizationCanceled) {
            AuthorizationFree(auth, kAuthorizationFlagDefaults);
            return BSPARKLE_ELEV_CANCELLED;
        }
        if (st != errAuthorizationSuccess) {
            AuthorizationFree(auth, kAuthorizationFlagDefaults);
            return BSPARKLE_ELEV_FAILED;
        }

        char pidBuf[32];
        char uidBuf[32];
        char gidBuf[32];
        char relaunchUidBuf[32];
        snprintf(pidBuf, sizeof(pidBuf), "%d", wait_pid);
        snprintf(uidBuf, sizeof(uidBuf), "%u", owner_uid);
        snprintf(gidBuf, sizeof(gidBuf), "%u", owner_gid);
        snprintf(relaunchUidBuf, sizeof(relaunchUidBuf), "%u", (uint32_t)getuid());

        char *argv[] = {
            "--bsparkle-apply",
            "--elevated",
            "--wait-pid", pidBuf,
            "--owner-uid", uidBuf,
            "--owner-gid", gidBuf,
            "--relaunch-uid", relaunchUidBuf,
            "--target", (char *)[target fileSystemRepresentation],
            "--staged", (char *)[staged fileSystemRepresentation],
            "--stage-dir", (char *)[stage fileSystemRepresentation],
            "--state-file", (char *)[state fileSystemRepresentation],
            "--bundle-id", (char *)[bid UTF8String],
            NULL
        };

        FILE *commPipe = NULL;
#pragma clang diagnostic push
#pragma clang diagnostic ignored "-Wdeprecated-declarations"
        st = AuthorizationExecuteWithPrivileges(auth, exeC, kAuthorizationFlagDefaults, argv, &commPipe);
#pragma clang diagnostic pop
        AuthorizationFree(auth, kAuthorizationFlagDefaults);

        if (st == errAuthorizationCanceled) {
            if (commPipe) {
                fclose(commPipe);
            }
            return BSPARKLE_ELEV_CANCELLED;
        }
        if (st != errAuthorizationSuccess) {
            if (commPipe) {
                fclose(commPipe);
            }
            return BSPARKLE_ELEV_FAILED;
        }

        bool ready = wait_for_ready_marker(commPipe, 15000);
        if (commPipe) {
            fclose(commPipe);
        }
        return ready ? BSPARKLE_ELEV_OK : BSPARKLE_ELEV_FAILED;
    }
}

int32_t bsparkle_mac_reveal_in_finder(const uint8_t *path, size_t path_len) {
    @autoreleasepool {
        NSString *nsPath = ns_str_from_bytes(path, path_len);
        if (!nsPath) {
            return 0;
        }
        NSURL *url = [NSURL fileURLWithPath:nsPath];
        if (!url) {
            return 0;
        }
        [[NSWorkspace sharedWorkspace] activateFileViewerSelectingURLs:@[url]];
        return 1;
    }
}

uint32_t bsparkle_mac_getuid(void) {
    return (uint32_t)getuid();
}

uint32_t bsparkle_mac_getgid(void) {
    return (uint32_t)getgid();
}

uint32_t bsparkle_mac_geteuid(void) {
    return (uint32_t)geteuid();
}

static bool set_nonblock_cloexec(int fd) {
    int fl = fcntl(fd, F_GETFL, 0);
    if (fl < 0 || fcntl(fd, F_SETFL, fl | O_NONBLOCK) < 0) {
        return false;
    }
    int fdfl = fcntl(fd, F_GETFD, 0);
    if (fdfl < 0 || fcntl(fd, F_SETFD, fdfl | FD_CLOEXEC) < 0) {
        return false;
    }
    return true;
}

int32_t bsparkle_mac_pipe_create(int32_t *out_rd, int32_t *out_wr) {
    if (!out_rd || !out_wr) {
        return -1;
    }
    *out_rd = -1;
    *out_wr = -1;
    int fds[2] = { -1, -1 };
    if (pipe(fds) != 0) {
        return -1;
    }
    if (!set_nonblock_cloexec(fds[0]) || !set_nonblock_cloexec(fds[1])) {
        close(fds[0]);
        close(fds[1]);
        return -1;
    }
    *out_rd = fds[0];
    *out_wr = fds[1];
    return 0;
}

void bsparkle_mac_pipe_notify(int32_t wr_fd) {
    if (wr_fd < 0) {
        return;
    }
    uint8_t byte = 1u;
    ssize_t rc = write(wr_fd, &byte, 1u);
    (void)rc;
}

void bsparkle_mac_pipe_drain(int32_t rd_fd) {
    if (rd_fd < 0) {
        return;
    }
    uint8_t buf[256];
    for (;;) {
        ssize_t n = read(rd_fd, buf, sizeof(buf));
        if (n <= 0) {
            if (n < 0 && errno == EINTR) {
                continue;
            }
            break;
        }
    }
}

void bsparkle_mac_pipe_close(int32_t fd) {
    if (fd >= 0) {
        close(fd);
    }
}
