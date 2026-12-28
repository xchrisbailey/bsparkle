#ifndef BSPARKLE_MAC_H
#define BSPARKLE_MAC_H

#include <stddef.h>
#include <stdint.h>

// InstallCapability raw codes.
#define BSPARKLE_CAP_READY_DIRECT      0
#define BSPARKLE_CAP_READY_ELEVATED    1
#define BSPARKLE_CAP_NOT_IN_APP_BUNDLE 2
#define BSPARKLE_CAP_TRANSLOCATED      3
#define BSPARKLE_CAP_UNSUPPORTED       4

// Spawn elevated helper return codes.
#define BSPARKLE_ELEV_OK               0
#define BSPARKLE_ELEV_CANCELLED        1
#define BSPARKLE_ELEV_FAILED          (-1)

// Bundle verification return codes.
#define BSPARKLE_VERIFY_OK             0
#define BSPARKLE_VERIFY_BAD_PATH      (-1)
#define BSPARKLE_VERIFY_BAD_SIGNATURE (-2)
#define BSPARKLE_VERIFY_TEAM_MISMATCH (-3)
#define BSPARKLE_VERIFY_ID_MISMATCH   (-4)

size_t  bsparkle_mac_os_version(uint8_t *out_buf, size_t out_cap);
size_t  bsparkle_mac_main_bundle_path(uint8_t *out_buf, size_t out_cap);
size_t  bsparkle_mac_bundle_version(const uint8_t *app_path, size_t app_path_len,
                                    uint8_t *out_buf, size_t out_cap);
size_t  bsparkle_mac_bundle_id(const uint8_t *app_path, size_t app_path_len,
                               uint8_t *out_buf, size_t out_cap);
int32_t bsparkle_mac_install_capability(void);
int32_t bsparkle_mac_verify_bundle(const uint8_t *app_path, size_t app_path_len,
                                   const uint8_t *expected_bid, size_t expected_bid_len,
                                   int32_t require_same_team);
int32_t bsparkle_mac_extract_zip(const uint8_t *zip_path, size_t zip_path_len,
                                 const uint8_t *dest_dir, size_t dest_dir_len);
int32_t bsparkle_mac_remove_quarantine(const uint8_t *path, size_t path_len);
int32_t bsparkle_mac_wait_pid_exit(int32_t pid, uint64_t timeout_ms);
int32_t bsparkle_mac_stat_owner(const uint8_t *path, size_t path_len,
                                uint32_t *out_uid, uint32_t *out_gid);
int32_t bsparkle_mac_atomic_replace(const uint8_t *target_app, size_t target_app_len,
                                    const uint8_t *staged_app, size_t staged_app_len,
                                    uint32_t owner_uid, uint32_t owner_gid,
                                    int32_t preserve_owner);
int32_t bsparkle_mac_relaunch_app(const uint8_t *app_path, size_t app_path_len,
                                  uint32_t as_uid, int32_t elevated);
int32_t bsparkle_mac_spawn_apply_direct(const uint8_t *self_exe, size_t self_exe_len,
                                        int32_t wait_pid,
                                        const uint8_t *target_app, size_t target_app_len,
                                        const uint8_t *staged_app, size_t staged_app_len,
                                        const uint8_t *stage_dir, size_t stage_dir_len,
                                        const uint8_t *state_file, size_t state_file_len,
                                        const uint8_t *bundle_id, size_t bundle_id_len);
int32_t bsparkle_mac_spawn_apply_elevated(const uint8_t *self_exe, size_t self_exe_len,
                                          int32_t wait_pid,
                                          uint32_t owner_uid, uint32_t owner_gid,
                                          const uint8_t *target_app, size_t target_app_len,
                                          const uint8_t *staged_app, size_t staged_app_len,
                                          const uint8_t *stage_dir, size_t stage_dir_len,
                                          const uint8_t *state_file, size_t state_file_len,
                                          const uint8_t *bundle_id, size_t bundle_id_len);
int32_t bsparkle_mac_reveal_in_finder(const uint8_t *path, size_t path_len);
uint32_t bsparkle_mac_getuid(void);
uint32_t bsparkle_mac_getgid(void);
uint32_t bsparkle_mac_geteuid(void);

// Non-blocking self-pipe helpers for event-loop wakeups (e.g. ui.Window.watch_fd).
int32_t bsparkle_mac_pipe_create(int32_t *out_rd, int32_t *out_wr);
void    bsparkle_mac_pipe_notify(int32_t wr_fd);
void    bsparkle_mac_pipe_drain(int32_t rd_fd);
void    bsparkle_mac_pipe_close(int32_t fd);

#endif
