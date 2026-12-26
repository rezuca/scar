#define _POSIX_C_SOURCE 199309L

#include "scar_sec_fast.h"

#include <stdio.h>
#include <string.h>
#include <time.h>

#define ROTL64(x, b) (uint64_t)(((x) << (b)) | ((x) >> (64 - (b))))

#define SIPROUND()            \
    do {                      \
        v0 += v1;             \
        v1 = ROTL64(v1, 13);  \
        v1 ^= v0;             \
        v0 = ROTL64(v0, 32);  \
        v2 += v3;             \
        v3 = ROTL64(v3, 16);  \
        v3 ^= v2;             \
        v0 += v3;             \
        v3 = ROTL64(v3, 21);  \
        v3 ^= v0;             \
        v2 += v1;             \
        v1 = ROTL64(v1, 17);  \
        v1 ^= v2;             \
        v2 = ROTL64(v2, 32);  \
    } while (0)

uint64_t scar_siphash24(const uint8_t *data, size_t len, uint64_t k0, uint64_t k1) {
    uint64_t v0 = 0x736f6d6570736575ULL ^ k0;
    uint64_t v1 = 0x646f72616e646f6dULL ^ k1;
    uint64_t v2 = 0x6c7967656e657261ULL ^ k0;
    uint64_t v3 = 0x7465646279746573ULL ^ k1;
    uint64_t b = ((uint64_t)len) << 56;

    size_t blocks = len / 8;
    for (size_t i = 0; i < blocks; ++i) {
        uint64_t m = 0;
        memcpy(&m, data + i * 8, 8);
        v3 ^= m;
        SIPROUND();
        SIPROUND();
        v0 ^= m;
    }

    size_t rem = len & 7;
    const uint8_t *tail = data + blocks * 8;
    switch (rem) {
        case 7: b |= ((uint64_t)tail[6]) << 48; /* fallthrough */
        case 6: b |= ((uint64_t)tail[5]) << 40; /* fallthrough */
        case 5: b |= ((uint64_t)tail[4]) << 32; /* fallthrough */
        case 4: b |= ((uint64_t)tail[3]) << 24; /* fallthrough */
        case 3: b |= ((uint64_t)tail[2]) << 16; /* fallthrough */
        case 2: b |= ((uint64_t)tail[1]) << 8;  /* fallthrough */
        case 1: b |= ((uint64_t)tail[0]);       /* fallthrough */
        default: break;
    }
    v3 ^= b;
    SIPROUND();
    SIPROUND();
    v0 ^= b;

    v2 ^= 0xff;
    SIPROUND();
    SIPROUND();
    SIPROUND();
    SIPROUND();
    return v0 ^ v1 ^ v2 ^ v3;
}

int scar_ct_eq_u64(uint64_t a, uint64_t b) {
    uint64_t diff = a ^ b;
    /* Collapse all 64 bits to 0 (equal) or 1 (not equal) branchlessly */
    diff |= diff >> 32;
    diff |= diff >> 16;
    diff |= diff >> 8;
    diff |= diff >> 4;
    diff |= diff >> 2;
    diff |= diff >> 1;
    return (int)(1ULL - (diff & 1ULL));
}

static inline uint64_t mix_pair(uint64_t state_id, uint64_t action_id) {
    uint64_t x = state_id * 0x9e3779b97f4a7c15ULL ^ (action_id + 0xbf58476d1ce4e5b9ULL);
    x ^= x >> 30;
    x *= 0xbf58476d1ce4e5b9ULL;
    x ^= x >> 27;
    x *= 0x94d049bb133111ebULL;
    x ^= x >> 31;
    return x == 0 ? 1ULL : x;
}

static inline void bloom_set(uint64_t bloom[4], uint64_t h) {
    uint32_t b1 = (uint32_t)(h & 255U);
    uint32_t b2 = (uint32_t)((h >> 8) & 255U);
    bloom[b1 >> 6] |= (1ULL << (b1 & 63U));
    bloom[b2 >> 6] |= (1ULL << (b2 & 63U));
}

static inline int bloom_maybe_has(const uint64_t bloom[4], uint64_t h) {
    uint32_t b1 = (uint32_t)(h & 255U);
    uint32_t b2 = (uint32_t)((h >> 8) & 255U);
    return (int)(((bloom[b1 >> 6] >> (b1 & 63U)) & 1ULL) &
                 ((bloom[b2 >> 6] >> (b2 & 63U)) & 1ULL));
}

void scar_sf_init(ScarSecFast *sf, uint64_t k0, uint64_t k1, uint64_t initial_epoch) {
    if (sf == NULL) {
        return;
    }
    memset(sf, 0, sizeof(*sf));
    sf->key0 = k0;
    sf->key1 = k1;
    sf->owner_epoch = initial_epoch;
}

uint64_t scar_sf_bump_epoch(ScarSecFast *sf) {
    sf->owner_epoch++;
    return sf->owner_epoch;
}

static uint64_t compute_audit_tag(const ScarSecFast *sf, const ScarAuditRec *r) {
    uint64_t payload[5];
    payload[0] = r->prev_tag;
    payload[1] = r->tick;
    payload[2] = r->state_id;
    payload[3] = r->action_id;
    payload[4] = ((uint64_t)r->verdict << 32) | (uint64_t)r->reason;
    return scar_siphash24((const uint8_t *)payload, sizeof(payload), sf->key0, sf->key1);
}

uint64_t scar_sf_audit_log(ScarSecFast *sf, uint64_t tick, uint64_t state_id,
                           uint64_t action_id, uint32_t verdict, uint32_t reason) {
    if (sf->audit_len >= SCAR_AUDIT_CAP) {
        return 0;
    }
    ScarAuditRec *r = &sf->audit[sf->audit_len];
    r->prev_tag = sf->audit_tip_tag;
    r->tick = tick;
    r->state_id = state_id;
    r->action_id = action_id;
    r->verdict = verdict;
    r->reason = reason;
    r->tag = compute_audit_tag(sf, r);
    sf->audit_tip_tag = r->tag;
    sf->audit_len++;
    return r->tag;
}

int scar_sf_audit_verify(const ScarSecFast *sf) {
    uint64_t expected_prev = 0;
    for (uint32_t i = 0; i < sf->audit_len; ++i) {
        const ScarAuditRec *r = &sf->audit[i];
        if (!scar_ct_eq_u64(r->prev_tag, expected_prev)) {
            return 0;
        }
        uint64_t tag = compute_audit_tag(sf, r);
        if (!scar_ct_eq_u64(r->tag, tag)) {
            return 0;
        }
        expected_prev = r->tag;
    }
    return scar_ct_eq_u64(expected_prev, sf->audit_tip_tag);
}

int scar_sf_carve_u64(ScarSecFast *sf, uint64_t state_id, uint64_t action_id) {
    uint64_t key = mix_pair(state_id, action_id);
    bloom_set(sf->bloom, key);
    uint32_t slot = (uint32_t)(key & (SCAR_FAST_BUCKETS - 1U));
    for (uint32_t i = 0; i < SCAR_FAST_BUCKETS; ++i) {
        if (sf->table[slot] == 0) {
            sf->table[slot] = key;
            return 1;
        }
        if (sf->table[slot] == key) {
            return 0;
        }
        slot = (slot + 1U) & (SCAR_FAST_BUCKETS - 1U);
    }
    return -1;
}

int scar_sf_eval_u64(const ScarSecFast *sf, uint64_t state_id, uint64_t action_id,
                     uint64_t cap_epoch, uint32_t estop_active) {
    if (estop_active != 0 || cap_epoch != sf->owner_epoch) {
        return 0;
    }
    uint64_t key = mix_pair(state_id, action_id);
    if (!bloom_maybe_has(sf->bloom, key)) {
        return 1; /* L1 Bloom fast-pass ALLOW */
    }
    uint32_t slot = (uint32_t)(key & (SCAR_FAST_BUCKETS - 1U));
    for (uint32_t i = 0; i < SCAR_FAST_BUCKETS; ++i) {
        uint64_t cur = sf->table[slot];
        if (cur == 0) {
            return 1;
        }
        if (cur == key) {
            return 0; /* DENY */
        }
        slot = (slot + 1U) & (SCAR_FAST_BUCKETS - 1U);
    }
    return 1;
}

size_t scar_sf_eval_batch(const ScarSecFast *sf, uint64_t state_id,
                          const uint64_t *actions, size_t count,
                          uint64_t cap_epoch, uint32_t estop_active,
                          uint64_t *out_allowed) {
    if (estop_active != 0 || cap_epoch != sf->owner_epoch) {
        return 0;
    }
    size_t kept = 0;
    for (size_t i = 0; i < count; ++i) {
        if (scar_sf_eval_u64(sf, state_id, actions[i], cap_epoch, 0) == 1) {
            out_allowed[kept++] = actions[i];
        }
    }
    return kept;
}

int scar_sf_record_deny_burst(ScarSecFast *sf, uint64_t agent_id, uint64_t tick,
                              uint64_t window_ticks, uint64_t threshold,
                              uint64_t cooldown_ticks) {
    uint32_t idx = (uint32_t)(agent_id & (SCAR_QUAR_SLOTS - 1U));
    if (tick < sf->quarantine_until[idx]) {
        return 1;
    }
    if (sf->deny_counts[idx] == 0 || (tick - sf->deny_window_start[idx]) > window_ticks) {
        sf->deny_window_start[idx] = tick;
        sf->deny_counts[idx] = 1;
    } else {
        sf->deny_counts[idx]++;
    }
    if (sf->deny_counts[idx] >= threshold) {
        sf->quarantine_until[idx] = tick + cooldown_ticks;
        sf->deny_counts[idx] = 0;
        return 1;
    }
    return 0;
}

int scar_sf_is_quarantined(const ScarSecFast *sf, uint64_t agent_id, uint64_t tick) {
    uint32_t idx = (uint32_t)(agent_id & (SCAR_QUAR_SLOTS - 1U));
    return tick < sf->quarantine_until[idx] ? 1 : 0;
}

#ifdef SCAR_SEC_FAST_SELFTEST
static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(void) {
    static ScarSecFast sf;
    scar_sf_init(&sf, 0x0706050403020100ULL, 0x0f0e0d0c0b0a0908ULL, 1);

    /* 1. Fast carve & owner epoch revocation */
    scar_sf_carve_u64(&sf, 10, 42);
    scar_sf_carve_u64(&sf, 11, 99);
    if (scar_sf_eval_u64(&sf, 10, 42, 1, 0) != 0 ||
        scar_sf_eval_u64(&sf, 10, 7, 1, 0) != 1) {
        fprintf(stderr, "FAIL: u64 fast eval\n");
        return 1;
    }
    uint64_t new_epoch = scar_sf_bump_epoch(&sf);
    if (scar_sf_eval_u64(&sf, 10, 7, 1, 0) != 0 ||
        scar_sf_eval_u64(&sf, 10, 7, new_epoch, 0) != 1) {
        fprintf(stderr, "FAIL: epoch revocation\n");
        return 1;
    }

    /* 2. Hash-chained audit log + tamper detection */
    scar_sf_audit_log(&sf, 10, 10, 42, 0, 1);
    scar_sf_audit_log(&sf, 11, 10, 7, 1, 0);
    if (!scar_sf_audit_verify(&sf)) {
        fprintf(stderr, "FAIL: valid audit rejected\n");
        return 1;
    }
    sf.audit[0].action_id ^= 1;
    if (scar_sf_audit_verify(&sf)) {
        fprintf(stderr, "FAIL: tampered audit not caught\n");
        return 1;
    }
    sf.audit[0].action_id ^= 1;

    /* 3. Burst auto-quarantine */
    if (scar_sf_record_deny_burst(&sf, 7, 100, 10, 3, 50) != 0 ||
        scar_sf_record_deny_burst(&sf, 7, 102, 10, 3, 50) != 0 ||
        scar_sf_record_deny_burst(&sf, 7, 105, 10, 3, 50) != 1 ||
        scar_sf_is_quarantined(&sf, 7, 120) != 1 ||
        scar_sf_is_quarantined(&sf, 7, 160) != 0) {
        fprintf(stderr, "FAIL: quarantine guard\n");
        return 1;
    }

    /* 4. Batch filter */
    const uint64_t cands[4] = { 1, 42, 7, 99 };
    uint64_t allowed_out[4];
    size_t kept = scar_sf_eval_batch(&sf, 10, cands, 4, new_epoch, 0, allowed_out);
    if (kept != 3) {
        fprintf(stderr, "FAIL: batch filter expected 3 got %zu\n", kept);
        return 1;
    }

    /* 5. Live 10,000,000-eval speed benchmark */
    const int iters = 2500000;
    uint64_t acc = 0;
    uint64_t t0 = now_ns();
    for (int i = 0; i < iters; ++i) {
        acc += (uint64_t)scar_sf_eval_u64(&sf, 10, 42, new_epoch, 0);
        acc += (uint64_t)scar_sf_eval_u64(&sf, 10, 7, new_epoch, 0);
        acc += (uint64_t)scar_sf_eval_u64(&sf, 12, 8, new_epoch, 0);
        acc += (uint64_t)scar_sf_eval_u64(&sf, 11, 99, new_epoch, 0);
    }
    uint64_t elapsed_ns = now_ns() - t0;
    int total = iters * 4;
    double ns_per = (double)elapsed_ns / (double)total;
    double eps = (double)total / ((double)elapsed_ns / 1e9);

    printf("PASS: scar_sec_fast ok (audit_tamper=caught, epoch=ok, quar=ok, batch=%zu)\n", kept);
    printf("SCAR_FAST_BENCH: evals=%d acc=%llu elapsed_ms=%.2f ns_per_eval=%.2f evals_per_sec=%.0f\n",
           total, (unsigned long long)acc, (double)elapsed_ns / 1e6, ns_per, eps);
    return 0;
}
#endif
