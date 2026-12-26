#ifndef SCAR_FILE_H
#define SCAR_FILE_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Pure DB-free persistence layer for Scar:
 *   1. Atomic self-describing .bin snapshot save/load (temp write + rename)
 *   2. Append-only WAL ledger for crash-safe incremental carving
 *   3. Shared mmap() file region for zero-copy multi-process void sharing
 */

/* Atomic binary snapshot save & verified load ("SCAR" magic + FNV-1a checksum). */
int scar_file_save(const char *path);
int scar_file_load(const char *path);

/* Append-only WAL ledger for fast crash-safe writes with zero DB engine. */
int scar_wal_append(const char *wal_path, const char *prev_action,
                    const char *state, const char *action,
                    int cause_code, int permanent, const char *note);
int scar_wal_replay(const char *wal_path);

/* Zero-copy shared memory file mapping (read/write). Returns mapped ptr or NULL. */
void *scar_shm_map(const char *path, size_t size);
int scar_shm_unmap(void *ptr, size_t size);

#ifdef __cplusplus
}
#endif

#endif /* SCAR_FILE_H */
