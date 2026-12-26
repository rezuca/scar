#ifndef SCAR_MNEME_ADAPTER_H
#define SCAR_MNEME_ADAPTER_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Pluggable backend interface for binding Subtractive Intelligence
 * directly onto libmnemedb.so (or any encrypted disk-paged KV store).
 *
 * Wire these 6 callbacks to your MnemeDB C11 symbols to replace the
 * in-memory fallback with persistent, encrypted 4 KB LRU page storage.
 */
typedef struct {
    void *ctx;
    int (*put)(void *ctx, const char *key, const char *val);
    int (*get)(void *ctx, const char *key, char *out_buf, size_t out_cap);
    int (*snap_save)(void *ctx, const char *tag);
    int (*snap_restore)(void *ctx, const char *tag);
    int (*snap_diff_count)(void *ctx, const char *tag_a, const char *tag_b);
    int (*flush)(void *ctx);
} MnemeKVBackend;

/* Bind an external libmnemedb.so backend; NULL falls back to file ledger. */
void scar_adapter_bind(const MnemeKVBackend *backend);

/* Simple built-in disk ledger backend for standalone testing before libmnemedb.so link. */
int scar_adapter_open_file(const char *path);
int scar_adapter_put_scar(const char *state, const char *action,
                          int cause_code, int permanent, const char *note);
int scar_adapter_check_scar(const char *state, const char *action);
uint64_t scar_adapter_mask_get(const char *state);
int scar_adapter_snap_save(const char *tag);
int scar_adapter_snap_restore(const char *tag);
int scar_adapter_snap_diff(const char *tag_a, const char *tag_b);
void scar_adapter_close(void);

#ifdef __cplusplus
}
#endif

#endif /* SCAR_MNEME_ADAPTER_H */
