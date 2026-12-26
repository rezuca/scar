#define _POSIX_C_SOURCE 200809L

#include "scar_ffi.h"
#include "scar_file.h"

#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static const char *get_tmp_dir(void) {
    const char *td = getenv("TMPDIR");
    if (td == NULL || td[0] == '\0') {
        return ".";
    }
    return td;
}

static size_t read_file_all(const char *path, uint8_t *buf, size_t cap) {
    FILE *fp = fopen(path, "rb");
    if (!fp) return 0;
    size_t n = fread(buf, 1, cap, fp);
    fclose(fp);
    return n;
}

static int write_file_all(const char *path, const uint8_t *buf, size_t len) {
    FILE *fp = fopen(path, "wb");
    if (!fp) return -1;
    size_t w = fwrite(buf, 1, len, fp);
    fclose(fp);
    return (w == len) ? 0 : -1;
}

int main(void) {
    const char *td = get_tmp_dir();
    char wal_path[512], wal_bad[512], bin_path[512], bin_tmp[512], bin_bad[512];
    snprintf(wal_path, sizeof(wal_path), "%s/scar_crash_test.wal", td);
    snprintf(wal_bad, sizeof(wal_bad), "%s/scar_crash_trunc.wal", td);
    snprintf(bin_path, sizeof(bin_path), "%s/scar_crash_test.bin", td);
    snprintf(bin_tmp, sizeof(bin_tmp), "%s/scar_crash_test.bin.tmp", td);
    snprintf(bin_bad, sizeof(bin_bad), "%s/scar_crash_corrupt.bin", td);

    remove(wal_path);
    remove(wal_bad);
    remove(bin_path);
    remove(bin_tmp);
    remove(bin_bad);

    /* 1. Build valid WAL with 4 records (including permanent + sequence) */
    mneme_scar_reset();
    if (scar_wal_append(wal_path, "", "S0", "act_a", SCAR_CAUSE_PHYSICS, 1, "wall") != 0 ||
        scar_wal_append(wal_path, "", "S1", "act_b", SCAR_CAUSE_POLICY, 1, "deny") != 0 ||
        scar_wal_append(wal_path, "read_secret", "S2", "upload_ext", SCAR_CAUSE_POLICY, 1, "exfil") != 0 ||
        scar_wal_append(wal_path, "", "S0", "act_a", SCAR_CAUSE_PHYSICS, 0, "downgrade_try") != 0) {
        fprintf(stderr, "FAIL: wal append setup\n");
        return 1;
    }

    uint8_t wal_buf[8192];
    size_t wal_len = read_file_all(wal_path, wal_buf, sizeof(wal_buf));
    if (wal_len == 0) {
        fprintf(stderr, "FAIL: wal read setup\n");
        return 1;
    }

    /* Truncate WAL at EVERY byte offset from 0..wal_len */
    int wal_trunc_ok = 0;
    for (size_t cut = 0; cut <= wal_len; cut++) {
        if (write_file_all(wal_bad, wal_buf, cut) != 0) {
            fprintf(stderr, "FAIL: wal trunc write\n");
            return 1;
        }
        mneme_scar_reset();
        int r = scar_wal_replay(wal_bad);
        if (r < 0 || r > 4) {
            fprintf(stderr, "FAIL: wal replay out of bounds at cut=%zu (r=%d)\n", cut, r);
            return 1;
        }
        wal_trunc_ok++;
    }

    /* Full replay with garbage lines interleaved must still recover valid rows */
    FILE *gf = fopen(wal_bad, "wb");
    if (!gf) return 1;
    fprintf(gf, "NOT_A_VALID_ROW_NO_TABS\n");
    fwrite(wal_buf, 1, wal_len, gf);
    fprintf(gf, "\t\tmissing_cols\n");
    fprintf(gf, "S9\tbad\tline\n");
    fclose(gf);

    mneme_scar_reset();
    int replayed = scar_wal_replay(wal_bad);
    if (replayed < 3 ||
        mneme_scar_check("S0", "act_a") != 1 ||
        mneme_scar_check("S1", "act_b") != 1 ||
        mneme_scar_check_seq("read_secret", "S2", "upload_ext") != 1) {
        fprintf(stderr, "FAIL: wal garbage recovery (replayed=%d)\n", replayed);
        return 1;
    }

    /* 2. Atomic .bin snapshot + orphan .tmp ignored */
    if (scar_file_save(bin_path) != 0) {
        fprintf(stderr, "FAIL: bin save setup\n");
        return 1;
    }
    const char *junk = "PARTIAL_CRASH_TEMP_FILE";
    if (write_file_all(bin_tmp, (const uint8_t *)junk, strlen(junk)) != 0) {
        fprintf(stderr, "FAIL: orphan tmp write\n");
        return 1;
    }
    mneme_scar_reset();
    int loaded = scar_file_load(bin_path);
    if (loaded < 3 || mneme_scar_check("S0", "act_a") != 1) {
        fprintf(stderr, "FAIL: bin load with orphan tmp (loaded=%d)\n", loaded);
        return 1;
    }

    /* 3. Truncated .bin rejection */
    static uint8_t bin_buf[65536];
    size_t bin_len = read_file_all(bin_path, bin_buf, sizeof(bin_buf));
    if (bin_len < 32) {
        fprintf(stderr, "FAIL: bin too small (%zu)\n", bin_len);
        return 1;
    }
    int bin_trunc_caught = 0;
    size_t cuts[] = { 1, 4, 8, 16, 24, bin_len / 4, bin_len / 2, bin_len - 1 };
    for (size_t i = 0; i < sizeof(cuts) / sizeof(cuts[0]); i++) {
        if (write_file_all(bin_bad, bin_buf, cuts[i]) != 0) return 1;
        mneme_scar_reset();
        if (scar_file_load(bin_bad) < 0) {
            bin_trunc_caught++;
        }
    }
    if (bin_trunc_caught != (int)(sizeof(cuts) / sizeof(cuts[0]))) {
        fprintf(stderr, "FAIL: truncated bin not fully rejected (%d)\n", bin_trunc_caught);
        return 1;
    }

    /* 4. Byte-flip corruption rejection across full snapshot */
    int bin_flip_caught = 0;
    for (size_t i = 0; i < 64; i++) {
        uint8_t mut[65536];
        memcpy(mut, bin_buf, bin_len);
        size_t pos = (i * 37) % bin_len;
        mut[pos] ^= (uint8_t)(0x5A ^ (i & 0xFF));
        if (mut[pos] == bin_buf[pos]) mut[pos] ^= 0x01;
        if (write_file_all(bin_bad, mut, bin_len) != 0) return 1;
        mneme_scar_reset();
        if (scar_file_load(bin_bad) < 0) {
            bin_flip_caught++;
        }
    }
    if (bin_flip_caught != 64) {
        fprintf(stderr, "FAIL: corrupted bin flips caught %d/64\n", bin_flip_caught);
        return 1;
    }

    /* 5. Cleanup */
    remove(wal_path);
    remove(wal_bad);
    remove(bin_path);
    remove(bin_tmp);
    remove(bin_bad);

    printf("PASS: scar_crash_test ok (wal_trunc=%d, garbage_recovered=%d, bin_trunc=%d/8, bin_flips=%d/64)\n",
           wal_trunc_ok, replayed, bin_trunc_caught, bin_flip_caught);
    return 0;
}
