#include "scar_mneme_adapter.h"
#include "scar_ffi.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static MnemeKVBackend g_backend;
static int g_has_backend = 0;
static char g_file_path[256];

static int file_put_line(const char *key, const char *val) {
    if (g_file_path[0] == '\0') {
        return -1;
    }
    FILE *fp = fopen(g_file_path, "a");
    if (fp == NULL) {
        return -1;
    }
    fprintf(fp, "%s\t%s\n", key, val);
    fclose(fp);
    return 0;
}

static int file_replay_all(void) {
    if (g_file_path[0] == '\0') {
        return -1;
    }
    FILE *fp = fopen(g_file_path, "r");
    if (fp == NULL) {
        return 0; /* Fresh ledger file */
    }
    char line[512];
    while (fgets(line, sizeof(line), fp) != NULL) {
        size_t len = strlen(line);
        while (len > 0 && (line[len - 1] == '\n' || line[len - 1] == '\r')) {
            line[--len] = '\0';
        }
        char *tab = strchr(line, '\t');
        if (tab == NULL) {
            continue;
        }
        *tab = '\0';
        char *key = line;
        char *val = tab + 1;

        if (strncmp(key, "scar:", 5) == 0) {
            char *sep = strchr(key + 5, ':');
            if (sep == NULL) {
                continue;
            }
            *sep = '\0';
            const char *state = key + 5;
            const char *action = sep + 1;
            int cause = 0, perm = 1;
            char note[SCAR_MAX_NOTE_LEN];
            note[0] = '\0';
            if (sscanf(val, "%d|%d|%95[^\n]", &cause, &perm, note) >= 2) {
                mneme_scar_carve(state, action, cause, perm, note);
            }
        }
    }
    fclose(fp);
    return 0;
}

void scar_adapter_bind(const MnemeKVBackend *backend) {
    if (backend == NULL) {
        memset(&g_backend, 0, sizeof(g_backend));
        g_has_backend = 0;
        return;
    }
    g_backend = *backend;
    g_has_backend = 1;
}

int scar_adapter_open_file(const char *path) {
    if (path == NULL) {
        return -1;
    }
    size_t n = strlen(path);
    if (n >= sizeof(g_file_path)) {
        return -1;
    }
    memcpy(g_file_path, path, n + 1);
    mneme_scar_reset();
    return file_replay_all();
}

int scar_adapter_put_scar(const char *state, const char *action,
                          int cause_code, int permanent, const char *note) {
    int rc = mneme_scar_carve(state, action, cause_code, permanent, note);
    if (rc <= 0) {
        return rc;
    }
    char key[160];
    char val[160];
    snprintf(key, sizeof(key), "scar:%s:%s", state, action);
    snprintf(val, sizeof(val), "%d|%d|%s", cause_code, permanent ? 1 : 0, note ? note : "");

    if (g_has_backend && g_backend.put != NULL) {
        return g_backend.put(g_backend.ctx, key, val);
    }
    return file_put_line(key, val);
}

int scar_adapter_check_scar(const char *state, const char *action) {
    if (g_has_backend && g_backend.get != NULL) {
        char key[160];
        char out[160];
        snprintf(key, sizeof(key), "scar:%s:%s", state, action);
        if (g_backend.get(g_backend.ctx, key, out, sizeof(out)) == 0) {
            return 1;
        }
    }
    return mneme_scar_check(state, action);
}

uint64_t scar_adapter_mask_get(const char *state) {
    return mneme_mask_get(state);
}

int scar_adapter_snap_save(const char *tag) {
    int rc = mneme_snapshot_save(tag);
    if (rc == 0 && g_has_backend && g_backend.snap_save != NULL) {
        return g_backend.snap_save(g_backend.ctx, tag);
    }
    return rc;
}

int scar_adapter_snap_restore(const char *tag) {
    int rc = mneme_snapshot_restore(tag);
    if (rc == 0 && g_has_backend && g_backend.snap_restore != NULL) {
        return g_backend.snap_restore(g_backend.ctx, tag);
    }
    return rc;
}

int scar_adapter_snap_diff(const char *tag_a, const char *tag_b) {
    if (g_has_backend && g_backend.snap_diff_count != NULL) {
        return g_backend.snap_diff_count(g_backend.ctx, tag_a, tag_b);
    }
    return mneme_scar_diff_count(tag_a, tag_b);
}

void scar_adapter_close(void) {
    if (g_has_backend && g_backend.flush != NULL) {
        g_backend.flush(g_backend.ctx);
    }
    g_file_path[0] = '\0';
}

#ifdef SCAR_ADAPTER_SELFTEST
int main(void) {
    const char *td = getenv("TMPDIR");
    if (td == NULL || td[0] == '\0') {
        td = ".";
    }
    char tmp_path[512];
    snprintf(tmp_path, sizeof(tmp_path), "%s/scar_adapter_test.ledger", td);
    remove(tmp_path);

    if (scar_adapter_open_file(tmp_path) != 0) {
        fprintf(stderr, "FAIL: open ledger\n");
        return 1;
    }
    scar_adapter_snap_save("base");
    scar_adapter_put_scar("S0", "move_n", SCAR_CAUSE_PHYSICS, 1, "wall_collision");
    scar_adapter_put_scar("S2", "open_port", SCAR_CAUSE_POLICY, 1, "blocked_port");
    scar_adapter_snap_save("after");

    int diff = scar_adapter_snap_diff("base", "after");
    if (diff != 2) {
        fprintf(stderr, "FAIL: expected diff=2 got %d\n", diff);
        return 1;
    }
    scar_adapter_close();

    /* Re-open from disk to prove scars survive restart */
    if (scar_adapter_open_file(tmp_path) != 0) {
        fprintf(stderr, "FAIL: reopen ledger\n");
        return 1;
    }
    if (scar_adapter_check_scar("S0", "move_n") != 1 ||
        scar_adapter_check_scar("S2", "open_port") != 1 ||
        scar_adapter_check_scar("S0", "sleep") != 0) {
        fprintf(stderr, "FAIL: persisted scar reload mismatch\n");
        return 1;
    }
    scar_adapter_close();
    remove(tmp_path);

    printf("PASS: scar_mneme_adapter self-test ok (persisted=2, diff=%d)\n", diff);
    return 0;
}
#endif
