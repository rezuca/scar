#include "scar_ffi.h"
#include "scar_sec_fast.h"

#include <stdio.h>
#include <stdlib.h>

static uint64_t xorshift64(uint64_t *state) {
    uint64_t x = *state;
    x ^= x << 13;
    x ^= x >> 7;
    x ^= x << 17;
    *state = x;
    return x;
}

int main(void) {
    static const char *STATES[8] = { "S0", "S1", "S2", "S3", "S4", "S5", "S6", "S7" };
    static const char *ACTIONS[8] = { "a0", "a1", "a2", "a3", "a4", "a5", "a6", "a7" };
    static uint8_t bin_buf[256 * 1024];

    uint64_t rng = 0x5CA8F00DCAFEBEEFULL;
    mneme_scar_reset();

    /* 1. Fuzz scar_ffi: carve, monotonic downgrade guard, TTL, and eval invariants */
    int ops = 2000;
    int permanent_hits = 0;
    for (int i = 0; i < ops; ++i) {
        mneme_scar_set_tick((uint64_t)(i + 1));
        const char *st = STATES[xorshift64(&rng) & 7];
        const char *ac = ACTIONS[xorshift64(&rng) & 7];
        int perm = (int)(xorshift64(&rng) & 1);
        int cause = (int)(1 + (xorshift64(&rng) % 3));

        if (perm) {
            mneme_scar_carve(st, ac, cause, 1, "fuzz_perm");
            /* Invariant: permanent scar MUST immediately deny */
            if (mneme_scar_check(st, ac) != 1) {
                fprintf(stderr, "FAIL: false allow after permanent carve %s::%s\n", st, ac);
                return 1;
            }
            /* Invariant: attempting transient downgrade MUST return 0 */
            if (mneme_scar_carve(st, ac, cause, 0, "fuzz_downgrade") != 0) {
                fprintf(stderr, "FAIL: permanent scar downgraded on %s::%s\n", st, ac);
                return 1;
            }
            permanent_hits++;
        } else {
            mneme_scar_carve_ttl(st, ac, cause, 5, "fuzz_ttl");
        }
    }

    /* 2. Fuzz binary corruption rejection (flip 100 random bytes in payload) */
    size_t bin_len = 0;
    if (mneme_scar_export_bin(bin_buf, sizeof(bin_buf), &bin_len) != 0 || bin_len < 32) {
        fprintf(stderr, "FAIL: export_bin during fuzz\n");
        return 1;
    }
    int corrupt_caught = 0;
    for (int t = 0; t < 100; ++t) {
        size_t pos = 24 + (size_t)(xorshift64(&rng) % (bin_len - 24));
        bin_buf[pos] ^= 0x55;
        if (mneme_scar_import_bin(bin_buf, bin_len) < 0) {
            corrupt_caught++;
        }
        bin_buf[pos] ^= 0x55; /* restore */
    }
    if (corrupt_caught != 100) {
        fprintf(stderr, "FAIL: corruption missed (%d/100)\n", corrupt_caught);
        return 1;
    }

    /* 3. Fuzz SipHash-2-4 hash-chained audit tamper rejection */
    static ScarSecFast sf;
    scar_sf_init(&sf, 0x1122334455667788ULL, 0x99AABBCCDDEEFF00ULL, 1);
    for (int i = 0; i < 64; ++i) {
        scar_sf_audit_log(&sf, (uint64_t)i, xorshift64(&rng), xorshift64(&rng), (uint32_t)(i & 1), 1);
    }
    int audit_caught = 0;
    for (int i = 0; i < 64; ++i) {
        sf.audit[i].state_id ^= 1ULL;
        if (!scar_sf_audit_verify(&sf)) {
            audit_caught++;
        }
        sf.audit[i].state_id ^= 1ULL;
    }
    if (audit_caught != 64 || !scar_sf_audit_verify(&sf)) {
        fprintf(stderr, "FAIL: audit tamper missed (%d/64)\n", audit_caught);
        return 1;
    }

    printf("PASS: scar_fuzz ok (ops=%d, perm_checked=%d, corrupt_caught=100/100, audit_caught=64/64)\n",
           ops, permanent_hits);
    return 0;
}
