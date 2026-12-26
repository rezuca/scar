#include "scar_ffi.h"

#include <stddef.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    int used;
    char prev_action[SCAR_MAX_KEY_LEN]; /* "" = direct/wildcard, non-empty = sequence scar */
    char state[SCAR_MAX_KEY_LEN];       /* "*" = wildcard across all states */
    char action[SCAR_MAX_KEY_LEN];
    char note[SCAR_MAX_NOTE_LEN];
    int cause_code;
    int permanent;
    uint64_t created_tick;
    uint64_t ttl_ticks;                 /* 0 = never expires */
    uint64_t checksum;
} ScarEntry;

typedef struct {
    int used;
    char state[SCAR_MAX_KEY_LEN];
    uint64_t mask;
} StateMask;

typedef struct {
    int used;
    char tag[SCAR_MAX_TAG_LEN];
    ScarEntry entries[SCAR_MAX_ENTRIES];
    StateMask masks[SCAR_MAX_STATES];
    int entry_count;
} ScarSnapshot;

/* Binary archive header ("SCAR" magic + flags + record count + FNV-1a payload checksum) */
typedef struct {
    uint8_t magic[4];
    uint32_t entry_size;
    uint32_t count;
    uint32_t flags;
    uint64_t payload_fnv1a;
} ScarBinHeader;

static ScarEntry g_entries[SCAR_MAX_ENTRIES];
static int g_hash_table[SCAR_HASH_BUCKETS]; /* -1 = empty, else index into g_entries */
static StateMask g_masks[SCAR_MAX_STATES];
static ScarSnapshot g_snaps[SCAR_MAX_SNAPSHOTS];
static int g_entry_count = 0;
static uint64_t g_now_tick = 0;

static void copy_bounded(char *dst, size_t dst_cap, const char *src) {
    if (dst_cap == 0) {
        return;
    }
    if (src == NULL) {
        dst[0] = '\0';
        return;
    }
    size_t n = strlen(src);
    if (n >= dst_cap) {
        n = dst_cap - 1;
    }
    memcpy(dst, src, n);
    dst[n] = '\0';
}

uint64_t mneme_scar_fnv1a64(const char *data, uint64_t len) {
    uint64_t h = 14695981039346656037ULL;
    for (uint64_t i = 0; i < len; ++i) {
        h ^= (uint64_t)(unsigned char)data[i];
        h *= 1099511628211ULL;
    }
    return h;
}

static uint64_t hash_key_triple(const char *pa, const char *state, const char *action) {
    uint64_t h = 14695981039346656037ULL;
    const char *parts[3] = { pa, state, action };
    for (int p = 0; p < 3; ++p) {
        const unsigned char *s = (const unsigned char *)parts[p];
        while (*s != '\0') {
            h ^= (uint64_t)(*s++);
            h *= 1099511628211ULL;
        }
        h ^= 0xFFULL;
        h *= 1099511628211ULL;
    }
    return h;
}

static void rebuild_hash_index(void) {
    for (int i = 0; i < SCAR_HASH_BUCKETS; ++i) {
        g_hash_table[i] = -1;
    }
    for (int i = 0; i < SCAR_MAX_ENTRIES; ++i) {
        if (!g_entries[i].used) {
            continue;
        }
        uint64_t h = hash_key_triple(g_entries[i].prev_action,
                                     g_entries[i].state,
                                     g_entries[i].action);
        uint32_t slot = (uint32_t)(h & (SCAR_HASH_BUCKETS - 1));
        while (g_hash_table[slot] != -1) {
            slot = (slot + 1U) & (SCAR_HASH_BUCKETS - 1U);
        }
        g_hash_table[slot] = i;
    }
}

static void hash_insert(int entry_idx) {
    uint64_t h = hash_key_triple(g_entries[entry_idx].prev_action,
                                 g_entries[entry_idx].state,
                                 g_entries[entry_idx].action);
    uint32_t slot = (uint32_t)(h & (SCAR_HASH_BUCKETS - 1));
    while (g_hash_table[slot] != -1) {
        if (g_hash_table[slot] == entry_idx) {
            return;
        }
        slot = (slot + 1U) & (SCAR_HASH_BUCKETS - 1U);
    }
    g_hash_table[slot] = entry_idx;
}

static int entry_is_alive(const ScarEntry *e) {
    if (e->permanent || e->ttl_ticks == 0 || g_now_tick == 0) {
        return 1;
    }
    return (g_now_tick - e->created_tick) < e->ttl_ticks;
}

static int find_entry_slot_ex(const char *prev_action, const char *state, const char *action) {
    const char *pa = prev_action ? prev_action : "";
    uint64_t h = hash_key_triple(pa, state, action);
    uint32_t slot = (uint32_t)(h & (SCAR_HASH_BUCKETS - 1));
    for (int probe = 0; probe < SCAR_HASH_BUCKETS; ++probe) {
        int idx = g_hash_table[slot];
        if (idx == -1) {
            return -1;
        }
        if (g_entries[idx].used &&
            strcmp(g_entries[idx].prev_action, pa) == 0 &&
            strcmp(g_entries[idx].state, state) == 0 &&
            strcmp(g_entries[idx].action, action) == 0) {
            return idx;
        }
        slot = (slot + 1U) & (SCAR_HASH_BUCKETS - 1U);
    }
    return -1;
}

static uint64_t action_bit_for(const char *action) {
    if (action == NULL) {
        return 0;
    }
    uint64_t h = mneme_scar_fnv1a64(action, (uint64_t)strlen(action));
    return (uint64_t)(h & 63ULL);
}

static int find_mask_slot(const char *state, int create) {
    if (state == NULL) {
        return -1;
    }
    for (int i = 0; i < SCAR_MAX_STATES; ++i) {
        if (g_masks[i].used && strcmp(g_masks[i].state, state) == 0) {
            return i;
        }
    }
    if (!create) {
        return -1;
    }
    for (int i = 0; i < SCAR_MAX_STATES; ++i) {
        if (!g_masks[i].used) {
            g_masks[i].used = 1;
            copy_bounded(g_masks[i].state, SCAR_MAX_KEY_LEN, state);
            g_masks[i].mask = 0;
            return i;
        }
    }
    return -1;
}

static int find_snapshot_slot(const char *tag, int create) {
    if (tag == NULL) {
        return -1;
    }
    for (int i = 0; i < SCAR_MAX_SNAPSHOTS; ++i) {
        if (g_snaps[i].used && strcmp(g_snaps[i].tag, tag) == 0) {
            return i;
        }
    }
    if (!create) {
        return -1;
    }
    for (int i = 0; i < SCAR_MAX_SNAPSHOTS; ++i) {
        if (!g_snaps[i].used) {
            g_snaps[i].used = 1;
            copy_bounded(g_snaps[i].tag, SCAR_MAX_TAG_LEN, tag);
            return i;
        }
    }
    return -1;
}

static int count_distinct_states_for(const char *action, int cause_code) {
    int seen = 0;
    for (int i = 0; i < SCAR_MAX_ENTRIES; ++i) {
        if (g_entries[i].used &&
            entry_is_alive(&g_entries[i]) &&
            g_entries[i].prev_action[0] == '\0' &&
            strcmp(g_entries[i].state, "*") != 0 &&
            strcmp(g_entries[i].action, action) == 0 &&
            g_entries[i].cause_code == cause_code) {
            seen++;
        }
    }
    return seen;
}

/* Zero-branch integer policy verdict: 1 = ALLOW, 0 = DENY */
int ti_policy_allows(int cap_granted, int scar_flag, int estop_active) {
    int cap_ok = cap_granted & 1;
    int clear_ok = 1 - (scar_flag & 1);
    int safe_ok = 1 - (estop_active & 1);
    return cap_ok & clear_ok & safe_ok;
}

void mneme_scar_set_tick(uint64_t now_tick) {
    g_now_tick = now_tick;
}

void mneme_scar_reset(void) {
    memset(g_entries, 0, sizeof(g_entries));
    memset(g_masks, 0, sizeof(g_masks));
    memset(g_snaps, 0, sizeof(g_snaps));
    g_entry_count = 0;
    g_now_tick = 0;
    rebuild_hash_index();
}

int mneme_scar_total_count(void) {
    return g_entry_count;
}

static int carve_internal(const char *prev_action, const char *state, const char *action,
                          int cause_code, int permanent, uint64_t ttl_ticks, const char *note) {
    if (state == NULL || action == NULL) {
        return -1;
    }
    const char *pa = prev_action ? prev_action : "";
    int idx = find_entry_slot_ex(pa, state, action);
    int is_new = 0;
    if (idx < 0) {
        for (int i = 0; i < SCAR_MAX_ENTRIES; ++i) {
            if (!g_entries[i].used) {
                idx = i;
                g_entries[i].used = 1;
                g_entry_count++;
                is_new = 1;
                break;
            }
        }
        if (idx < 0) {
            return -2;
        }
    } else {
        /* Monotonic safety: never downgrade a permanent scar */
        if (g_entries[idx].permanent && !permanent) {
            return 0;
        }
    }

    copy_bounded(g_entries[idx].prev_action, SCAR_MAX_KEY_LEN, pa);
    copy_bounded(g_entries[idx].state, SCAR_MAX_KEY_LEN, state);
    copy_bounded(g_entries[idx].action, SCAR_MAX_KEY_LEN, action);
    copy_bounded(g_entries[idx].note, SCAR_MAX_NOTE_LEN, note);
    g_entries[idx].cause_code = cause_code;
    g_entries[idx].permanent = permanent ? 1 : 0;
    g_entries[idx].created_tick = g_now_tick;
    g_entries[idx].ttl_ticks = permanent ? 0 : ttl_ticks;

    char checksum_buf[SCAR_MAX_KEY_LEN * 3 + SCAR_MAX_NOTE_LEN + 24];
    int n = snprintf(checksum_buf, sizeof(checksum_buf), "%s|%s|%s|%d|%d|%s",
                     g_entries[idx].prev_action, g_entries[idx].state,
                     g_entries[idx].action, g_entries[idx].cause_code,
                     g_entries[idx].permanent, g_entries[idx].note);
    if (n > 0) {
        g_entries[idx].checksum = mneme_scar_fnv1a64(checksum_buf, (uint64_t)n);
    }

    if (is_new) {
        hash_insert(idx);
    }

    /* Update fast bitmask index for permanent direct scars */
    if (pa[0] == '\0' && g_entries[idx].permanent) {
        int ms = find_mask_slot(state, 1);
        if (ms >= 0) {
            g_masks[ms].mask |= (1ULL << action_bit_for(action));
        }
    }
    return 1;
}

int mneme_scar_carve(const char *state, const char *action,
                     int cause_code, int permanent, const char *note) {
    int rc = carve_internal("", state, action, cause_code, permanent, 0, note);
    if (rc > 0 && strcmp(state, "*") != 0) {
        if (count_distinct_states_for(action, cause_code) >= SCAR_WILDCARD_THRESHOLD &&
            find_entry_slot_ex("", "*", action) < 0) {
            carve_internal("", "*", action, cause_code, 1, 0, "auto_wildcard_promoted");
        }
    }
    return rc;
}

int mneme_scar_carve_ttl(const char *state, const char *action,
                         int cause_code, uint64_t ttl_ticks, const char *note) {
    return carve_internal("", state, action, cause_code, 0, ttl_ticks, note);
}

int mneme_scar_carve_seq(const char *prev_action, const char *state, const char *action,
                         int cause_code, int permanent, const char *note) {
    if (prev_action == NULL || prev_action[0] == '\0') {
        return mneme_scar_carve(state, action, cause_code, permanent, note);
    }
    return carve_internal(prev_action, state, action, cause_code, permanent, 0, note);
}

int mneme_scar_eval(const char *prev_action, const char *state, const char *action,
                    int cap_granted, int estop_active, ScarWhy *out_why) {
    ScarWhy local;
    memset(&local, 0, sizeof(local));

    if (!cap_granted || estop_active) {
        local.verdict = 0;
        local.rule_type = SCAR_RULE_POLICY;
        local.cause_code = estop_active ? SCAR_CAUSE_ESTOP : SCAR_CAUSE_POLICY;
        snprintf(local.matched_key, sizeof(local.matched_key),
                 estop_active ? "ESTOP" : "CAP_DENIED");
        if (out_why) { *out_why = local; }
        return 0;
    }

    if (state != NULL && action != NULL) {
        /* 1. O(1) Direct exact scar */
        int idx = find_entry_slot_ex("", state, action);
        if (idx >= 0 && entry_is_alive(&g_entries[idx])) {
            local.verdict = 0;
            local.rule_type = SCAR_RULE_DIRECT;
            local.cause_code = g_entries[idx].cause_code;
            local.checksum = g_entries[idx].checksum;
            snprintf(local.matched_key, sizeof(local.matched_key), "%s::%s", state, action);
            if (out_why) { *out_why = local; }
            return 0;
        }
        /* 2. O(1) Wildcard promoted scar (*, action) */
        idx = find_entry_slot_ex("", "*", action);
        if (idx >= 0 && entry_is_alive(&g_entries[idx])) {
            local.verdict = 0;
            local.rule_type = SCAR_RULE_WILDCARD;
            local.cause_code = g_entries[idx].cause_code;
            local.checksum = g_entries[idx].checksum;
            snprintf(local.matched_key, sizeof(local.matched_key), "*::%s", action);
            if (out_why) { *out_why = local; }
            return 0;
        }
        /* 3. O(1) Sequence scar (prev_action -> state::action) */
        if (prev_action != NULL && prev_action[0] != '\0') {
            idx = find_entry_slot_ex(prev_action, state, action);
            if (idx >= 0 && entry_is_alive(&g_entries[idx])) {
                local.verdict = 0;
                local.rule_type = SCAR_RULE_SEQUENCE;
                local.cause_code = g_entries[idx].cause_code;
                local.checksum = g_entries[idx].checksum;
                snprintf(local.matched_key, sizeof(local.matched_key), "%s->%s::%s",
                         prev_action, state, action);
                if (out_why) { *out_why = local; }
                return 0;
            }
        }
        /* 4. Fast fused bitmask fallback */
        int ms = find_mask_slot(state, 0);
        if (ms >= 0 && ((g_masks[ms].mask >> action_bit_for(action)) & 1ULL)) {
            local.verdict = 0;
            local.rule_type = SCAR_RULE_DIRECT;
            local.cause_code = SCAR_CAUSE_POLICY;
            snprintf(local.matched_key, sizeof(local.matched_key), "mask:%s::%s", state, action);
            if (out_why) { *out_why = local; }
            return 0;
        }
    }

    local.verdict = 1;
    local.rule_type = SCAR_RULE_NONE;
    if (out_why) { *out_why = local; }
    return 1;
}

int mneme_scar_check(const char *state, const char *action) {
    return mneme_scar_eval(NULL, state, action, 1, 0, NULL) == 0 ? 1 : 0;
}

int mneme_scar_check_seq(const char *prev_action, const char *state, const char *action) {
    return mneme_scar_eval(prev_action, state, action, 1, 0, NULL) == 0 ? 1 : 0;
}

uint64_t mneme_mask_get(const char *state) {
    int ms = find_mask_slot(state, 0);
    if (ms < 0) {
        return 0ULL;
    }
    return g_masks[ms].mask;
}

int mneme_mask_fuse(const char *state, uint64_t remote_mask) {
    int ms = find_mask_slot(state, 1);
    if (ms < 0) {
        return -1;
    }
    g_masks[ms].mask |= remote_mask;
    return 0;
}

int mneme_scar_export_bin(uint8_t *out_buf, size_t out_cap, size_t *out_len) {
    if (out_buf == NULL || out_len == NULL) {
        return -1;
    }
    uint32_t count = 0;
    for (int i = 0; i < SCAR_MAX_ENTRIES; ++i) {
        if (g_entries[i].used) {
            count++;
        }
    }
    size_t payload_bytes = (size_t)count * sizeof(ScarEntry);
    size_t total = sizeof(ScarBinHeader) + payload_bytes;
    if (total > out_cap) {
        return -2;
    }

    uint8_t *payload_ptr = out_buf + sizeof(ScarBinHeader);
    size_t off = 0;
    for (int i = 0; i < SCAR_MAX_ENTRIES; ++i) {
        if (g_entries[i].used) {
            memcpy(payload_ptr + off, &g_entries[i], sizeof(ScarEntry));
            off += sizeof(ScarEntry);
        }
    }

    ScarBinHeader hdr;
    hdr.magic[0] = 'S'; hdr.magic[1] = 'C'; hdr.magic[2] = 'A'; hdr.magic[3] = 'R';
    hdr.entry_size = (uint32_t)sizeof(ScarEntry);
    hdr.count = count;
    hdr.flags = 0;
    hdr.payload_fnv1a = mneme_scar_fnv1a64((const char *)payload_ptr, (uint64_t)payload_bytes);
    memcpy(out_buf, &hdr, sizeof(hdr));
    *out_len = total;
    return 0;
}

int mneme_scar_import_bin(const uint8_t *in_buf, size_t in_len) {
    if (in_buf == NULL || in_len < sizeof(ScarBinHeader)) {
        return -1;
    }
    ScarBinHeader hdr;
    memcpy(&hdr, in_buf, sizeof(hdr));
    if (hdr.magic[0] != 'S' || hdr.magic[1] != 'C' ||
        hdr.magic[2] != 'A' || hdr.magic[3] != 'R') {
        return -2;
    }
    if (hdr.entry_size != (uint32_t)sizeof(ScarEntry)) {
        return -3;
    }
    size_t payload_bytes = (size_t)hdr.count * sizeof(ScarEntry);
    if (sizeof(ScarBinHeader) + payload_bytes != in_len) {
        return -4;
    }
    const uint8_t *payload_ptr = in_buf + sizeof(ScarBinHeader);
    uint64_t calc = mneme_scar_fnv1a64((const char *)payload_ptr, (uint64_t)payload_bytes);
    if (calc != hdr.payload_fnv1a) {
        return -5; /* Integrity check failed */
    }

    int merged = 0;
    for (uint32_t i = 0; i < hdr.count; ++i) {
        ScarEntry rec;
        memcpy(&rec, payload_ptr + (size_t)i * sizeof(ScarEntry), sizeof(ScarEntry));
        int rc = carve_internal(rec.prev_action, rec.state, rec.action,
                                rec.cause_code, rec.permanent, rec.ttl_ticks, rec.note);
        if (rc > 0) {
            merged++;
        }
    }
    return merged;
}

int mneme_snapshot_save(const char *tag) {
    int slot = find_snapshot_slot(tag, 1);
    if (slot < 0) {
        return -1;
    }
    memcpy(g_snaps[slot].entries, g_entries, sizeof(g_entries));
    memcpy(g_snaps[slot].masks, g_masks, sizeof(g_masks));
    g_snaps[slot].entry_count = g_entry_count;
    return 0;
}

int mneme_snapshot_restore(const char *tag) {
    int slot = find_snapshot_slot(tag, 0);
    if (slot < 0) {
        return -1;
    }
    memcpy(g_entries, g_snaps[slot].entries, sizeof(g_entries));
    memcpy(g_masks, g_snaps[slot].masks, sizeof(g_masks));
    g_entry_count = g_snaps[slot].entry_count;
    rebuild_hash_index();
    return 0;
}

static int entry_exists_in(const ScarEntry *arr, const char *pa, const char *state, const char *action) {
    for (int i = 0; i < SCAR_MAX_ENTRIES; ++i) {
        if (arr[i].used &&
            strcmp(arr[i].prev_action, pa) == 0 &&
            strcmp(arr[i].state, state) == 0 &&
            strcmp(arr[i].action, action) == 0) {
            return 1;
        }
    }
    return 0;
}

int mneme_scar_diff_count(const char *snap_a, const char *snap_b) {
    int sa = find_snapshot_slot(snap_a, 0);
    int sb = find_snapshot_slot(snap_b, 0);
    if (sa < 0 || sb < 0) {
        return -1;
    }
    int delta = 0;
    for (int i = 0; i < SCAR_MAX_ENTRIES; ++i) {
        if (g_snaps[sb].entries[i].used &&
            !entry_exists_in(g_snaps[sa].entries,
                             g_snaps[sb].entries[i].prev_action,
                             g_snaps[sb].entries[i].state,
                             g_snaps[sb].entries[i].action)) {
            delta++;
        }
    }
    return delta;
}

#ifdef SCAR_FFI_SELFTEST
int main(void) {
    ScarWhy why;
    mneme_scar_reset();
    mneme_scar_set_tick(100);

    if (mneme_snapshot_save("base") != 0) {
        fprintf(stderr, "FAIL: base snapshot\n");
        return 1;
    }

    /* Direct scar + monotonic check */
    mneme_scar_carve("S0", "move_n", SCAR_CAUSE_PHYSICS, 1, "wall_collision");
    if (mneme_scar_carve("S0", "move_n", SCAR_CAUSE_PHYSICS, 0, "transient") != 0) {
        fprintf(stderr, "FAIL: permanent scar downgraded\n");
        return 1;
    }

    /* TTL auto-heal test */
    mneme_scar_carve_ttl("S5", "retry_api", SCAR_CAUSE_RESOURCE, 10, "rate_limit");
    if (mneme_scar_check("S5", "retry_api") != 1) {
        fprintf(stderr, "FAIL: TTL scar should be active at tick 100\n");
        return 1;
    }
    mneme_scar_set_tick(115);
    if (mneme_scar_check("S5", "retry_api") != 0) {
        fprintf(stderr, "FAIL: TTL scar should have expired at tick 115\n");
        return 1;
    }
    /* Permanent scar must survive tick advance */
    if (mneme_scar_check("S0", "move_n") != 1) {
        fprintf(stderr, "FAIL: permanent scar expired\n");
        return 1;
    }

    /* Sequence scar */
    mneme_scar_carve_seq("read_secret", "S1", "upload_ext", SCAR_CAUSE_POLICY, 1, "exfil_chain");
    if (mneme_scar_eval(NULL, "S1", "upload_ext", 1, 0, &why) != 1 ||
        mneme_scar_eval("read_secret", "S1", "upload_ext", 1, 0, &why) != 0 ||
        why.rule_type != SCAR_RULE_SEQUENCE) {
        fprintf(stderr, "FAIL: sequence scar failed\n");
        return 1;
    }

    /* Wildcard auto-promotion */
    mneme_scar_carve("S0", "open_port", SCAR_CAUSE_POLICY, 1, "blocked");
    mneme_scar_carve("S1", "open_port", SCAR_CAUSE_POLICY, 1, "blocked");
    mneme_scar_carve("S2", "open_port", SCAR_CAUSE_POLICY, 1, "blocked");
    if (mneme_scar_eval(NULL, "S9", "open_port", 1, 0, &why) != 0 ||
        why.rule_type != SCAR_RULE_WILDCARD) {
        fprintf(stderr, "FAIL: wildcard promotion failed\n");
        return 1;
    }

    /* Self-describing binary export/import roundtrip */
    static uint8_t bin_buf[sizeof(ScarBinHeader) + sizeof(ScarEntry) * SCAR_MAX_ENTRIES];
    size_t bin_len = 0;
    if (mneme_scar_export_bin(bin_buf, sizeof(bin_buf), &bin_len) != 0) {
        fprintf(stderr, "FAIL: binary export\n");
        return 1;
    }
    mneme_scar_reset();
    int imported = mneme_scar_import_bin(bin_buf, bin_len);
    if (imported <= 0 || mneme_scar_check("S9", "open_port") != 1) {
        fprintf(stderr, "FAIL: binary import (imported=%d)\n", imported);
        return 1;
    }
    /* Tamper check */
    bin_buf[bin_len - 1] ^= 0xAA;
    if (mneme_scar_import_bin(bin_buf, bin_len) != -5) {
        fprintf(stderr, "FAIL: binary tamper not rejected\n");
        return 1;
    }

    printf("PASS: scar_ffi self-test ok (hash=O1, ttl=ok, seq=ok, wildcard=ok, bin_bytes=%zu, imported=%d)\n",
           bin_len, imported);
    return 0;
}
#endif
