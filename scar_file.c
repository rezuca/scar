#ifndef _WIN32
#define _POSIX_C_SOURCE 200809L
#endif

#include "scar_file.h"
#include "scar_ffi.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#ifdef _WIN32
#define WIN32_LEAN_AND_MEAN
#include <io.h>
#include <windows.h>
static void scar_fd_sync(int fd) {
    if (fd >= 0) {
        _commit(fd);
    }
}
static int scar_atomic_replace(const char *tmp_path, const char *path) {
    return MoveFileExA(tmp_path, path, MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) ? 0 : -1;
}
#else
#include <fcntl.h>
#include <sys/mman.h>
#include <unistd.h>
static void scar_fd_sync(int fd) {
    if (fd >= 0) {
        fsync(fd);
    }
}
static int scar_atomic_replace(const char *tmp_path, const char *path) {
    return rename(tmp_path, path);
}
#endif

/* Sized to hold header + SCAR_MAX_ENTRIES records without heap growth */
#define SCAR_BIN_BUF_CAP (256 * 1024)

int scar_file_save(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return -1;
    }
    static uint8_t buf[SCAR_BIN_BUF_CAP];
    size_t bin_len = 0;
    int rc = mneme_scar_export_bin(buf, sizeof(buf), &bin_len);
    if (rc != 0) {
        return rc;
    }

    char tmp_path[512];
    int tn = snprintf(tmp_path, sizeof(tmp_path), "%s.tmp", path);
    if (tn <= 0 || (size_t)tn >= sizeof(tmp_path)) {
        return -2;
    }

    FILE *fp = fopen(tmp_path, "wb");
    if (fp == NULL) {
        return -3;
    }
    size_t written = fwrite(buf, 1, bin_len, fp);
    int ferr = fflush(fp);
#ifdef _WIN32
    int fd = _fileno(fp);
#else
    int fd = fileno(fp);
#endif
    scar_fd_sync(fd);
    fclose(fp);
    if (written != bin_len || ferr != 0) {
        remove(tmp_path);
        return -4;
    }
    if (scar_atomic_replace(tmp_path, path) != 0) {
        remove(tmp_path);
        return -5;
    }
    return 0;
}

int scar_file_load(const char *path) {
    if (path == NULL || path[0] == '\0') {
        return -1;
    }
    FILE *fp = fopen(path, "rb");
    if (fp == NULL) {
        return -2;
    }
    static uint8_t buf[SCAR_BIN_BUF_CAP];
    size_t nread = fread(buf, 1, sizeof(buf), fp);
    fclose(fp);
    if (nread == 0) {
        return -3;
    }
    return mneme_scar_import_bin(buf, nread);
}

int scar_wal_append(const char *wal_path, const char *prev_action,
                    const char *state, const char *action,
                    int cause_code, int permanent, const char *note) {
    if (wal_path == NULL || state == NULL || action == NULL) {
        return -1;
    }
    const char *pa = prev_action ? prev_action : "";
    const char *nt = note ? note : "";
    FILE *fp = fopen(wal_path, "a");
    if (fp == NULL) {
        return -2;
    }
    fprintf(fp, "%s\t%s\t%s\t%d\t%d\t%s\n", pa, state, action, cause_code, permanent ? 1 : 0, nt);
    fflush(fp);
#ifdef _WIN32
    int fd = _fileno(fp);
#else
    int fd = fileno(fp);
#endif
    scar_fd_sync(fd);
    fclose(fp);
    return 0;
}

int scar_wal_replay(const char *wal_path) {
    if (wal_path == NULL) {
        return -1;
    }
    FILE *fp = fopen(wal_path, "r");
    if (fp == NULL) {
        return 0; /* Missing WAL simply means empty ledger */
    }
    char line[512];
    int replayed = 0;
    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        char *f1 = line;
        char *f2 = strchr(f1, '\t'); if (!f2) continue; *f2++ = '\0';
        char *f3 = strchr(f2, '\t'); if (!f3) continue; *f3++ = '\0';
        char *f4 = strchr(f3, '\t'); if (!f4) continue; *f4++ = '\0';
        char *f5 = strchr(f4, '\t'); if (!f5) continue; *f5++ = '\0';
        char *f6 = strchr(f5, '\t'); if (!f6) continue; *f6++ = '\0';

        int cause = atoi(f4);
        int perm = atoi(f5);
        int rc = (f1[0] != '\0')
            ? mneme_scar_carve_seq(f1, f2, f3, cause, perm, f6)
            : mneme_scar_carve(f2, f3, cause, perm, f6);
        if (rc > 0) {
            replayed++;
        }
    }
    fclose(fp);
    return replayed;
}

#ifdef _WIN32
void *scar_shm_map(const char *path, size_t size) {
    if (path == NULL || size == 0) {
        return NULL;
    }
    HANDLE fh = CreateFileA(
        path, GENERIC_READ | GENERIC_WRITE,
        FILE_SHARE_READ | FILE_SHARE_WRITE,
        NULL, OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL
    );
    if (fh == INVALID_HANDLE_VALUE) {
        return NULL;
    }
    DWORD size_hi = (DWORD)(((unsigned long long)size) >> 32);
    DWORD size_lo = (DWORD)(size & 0xFFFFFFFFULL);
    HANDLE mh = CreateFileMappingA(fh, NULL, PAGE_READWRITE, size_hi, size_lo, NULL);
    CloseHandle(fh);
    if (mh == NULL) {
        return NULL;
    }
    void *ptr = MapViewOfFile(mh, FILE_MAP_ALL_ACCESS, 0, 0, size);
    CloseHandle(mh);
    return ptr;
}

int scar_shm_unmap(void *ptr, size_t size) {
    if (ptr == NULL || size == 0) {
        return -1;
    }
    FlushViewOfFile(ptr, size);
    return UnmapViewOfFile(ptr) ? 0 : -1;
}
#else
void *scar_shm_map(const char *path, size_t size) {
    if (path == NULL || size == 0) {
        return NULL;
    }
    int fd = open(path, O_RDWR | O_CREAT, 0600);
    if (fd < 0) {
        return NULL;
    }
    if (ftruncate(fd, (off_t)size) != 0) {
        close(fd);
        return NULL;
    }
    void *ptr = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
    close(fd);
    return (ptr == MAP_FAILED) ? NULL : ptr;
}

int scar_shm_unmap(void *ptr, size_t size) {
    if (ptr == NULL || size == 0) {
        return -1;
    }
    msync(ptr, size, MS_SYNC);
    return munmap(ptr, size);
}
#endif

#ifdef SCAR_FILE_SELFTEST
int main(void) {
    const char *td = getenv("TMPDIR");
#ifdef _WIN32
    if (td == NULL || td[0] == '\0') td = getenv("TEMP");
    if (td == NULL || td[0] == '\0') td = getenv("TMP");
#endif
    if (td == NULL || td[0] == '\0') {
        td = ".";
    }
    char bin_path[512], wal_path[512], shm_path[512];
    snprintf(bin_path, sizeof(bin_path), "%s/scar_test.bin", td);
    snprintf(wal_path, sizeof(wal_path), "%s/scar_test.wal", td);
    snprintf(shm_path, sizeof(shm_path), "%s/scar_test.shm", td);
    remove(bin_path);
    remove(wal_path);
    remove(shm_path);

    /* 1. Atomic .bin snapshot roundtrip */
    mneme_scar_reset();
    mneme_scar_carve("S0", "move_n", SCAR_CAUSE_PHYSICS, 1, "wall");
    mneme_scar_carve_seq("read_secret", "S1", "upload_ext", SCAR_CAUSE_POLICY, 1, "exfil");
    if (scar_file_save(bin_path) != 0) {
        fprintf(stderr, "FAIL: scar_file_save\n");
        return 1;
    }
    mneme_scar_reset();
    int loaded = scar_file_load(bin_path);
    if (loaded != 2 || mneme_scar_check("S0", "move_n") != 1 ||
        mneme_scar_check_seq("read_secret", "S1", "upload_ext") != 1) {
        fprintf(stderr, "FAIL: scar_file_load (loaded=%d)\n", loaded);
        return 1;
    }

    /* 2. Append-only WAL replay */
    mneme_scar_reset();
    scar_wal_append(wal_path, "", "S0", "open_port", SCAR_CAUSE_POLICY, 1, "blocked");
    scar_wal_append(wal_path, "", "S1", "open_port", SCAR_CAUSE_POLICY, 1, "blocked");
    scar_wal_append(wal_path, "", "S2", "open_port", SCAR_CAUSE_POLICY, 1, "blocked");
    int replayed = scar_wal_replay(wal_path);
    if (replayed < 3 || mneme_scar_check("S9", "open_port") != 1) {
        fprintf(stderr, "FAIL: scar_wal_replay (replayed=%d)\n", replayed);
        return 1;
    }

    /* 3. Zero-copy shared memory region */
    uint64_t *shared_mask = (uint64_t *)scar_shm_map(shm_path, 4096);
    if (shared_mask == NULL) {
        fprintf(stderr, "FAIL: scar_shm_map\n");
        return 1;
    }
    shared_mask[0] = (1ULL << 3) | (1ULL << 6);
    scar_shm_unmap(shared_mask, 4096);

    uint64_t *reopen_mask = (uint64_t *)scar_shm_map(shm_path, 4096);
    if (reopen_mask == NULL || reopen_mask[0] != ((1ULL << 3) | (1ULL << 6))) {
        fprintf(stderr, "FAIL: shm persistence mismatch\n");
        return 1;
    }
    scar_shm_unmap(reopen_mask, 4096);

    remove(bin_path);
    remove(wal_path);
    remove(shm_path);
    printf("PASS: scar_file DB-free test ok (bin_loaded=%d, wal_replayed=%d, mmap=ok)\n",
           loaded, replayed);
    return 0;
}
#endif
