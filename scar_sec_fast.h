#ifndef SCAR_SEC_FAST_H
#define SCAR_SEC_FAST_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Scar Security & Fast-Path Core (Zero External Libs, Zero DB, Zero Heap)
 *
 * Security:
 *   - SipHash-2-4 keyed 64-bit MAC + constant-time tag verification
 *   - Hash-chained tamper-evident audit log
 *   - O(1) Owner Epoch revocation
 *   - Runaway-agent burst auto-quarantine
 *
 * Speed:
 *   - Pre-hashed uint64_t ID fast path (zero strlen/strcmp)
 *   - L1-resident 256-bit Bloom fast-pass filter
 *   - Tight batch candidate filter (scar_fast_eval_batch)
 */

#define SCAR_FAST_BUCKETS   1024 /* Power of 2, open-addressed */
#define SCAR_AUDIT_CAP      256
#define SCAR_QUAR_SLOTS     32

typedef struct {
    uint64_t prev_tag;
    uint64_t tick;
    uint64_t state_id;
    uint64_t action_id;
    uint32_t verdict;
    uint32_t reason;
    uint64_t tag;
} ScarAuditRec;

typedef struct {
    uint64_t key0;
    uint64_t key1;
    uint64_t owner_epoch;
    uint64_t bloom[4];               /* 256-bit L1-resident Bloom filter */
    uint64_t table[SCAR_FAST_BUCKETS]; /* 0 = empty, else mixed (state_id, action_id) */
    uint64_t deny_counts[SCAR_QUAR_SLOTS];
    uint64_t deny_window_start[SCAR_QUAR_SLOTS];
    uint64_t quarantine_until[SCAR_QUAR_SLOTS];
    ScarAuditRec audit[SCAR_AUDIT_CAP];
    uint32_t audit_len;
    uint64_t audit_tip_tag;
} ScarSecFast;

/* SipHash-2-4 keyed MAC & constant-time compare */
uint64_t scar_siphash24(const uint8_t *data, size_t len, uint64_t k0, uint64_t k1);
int scar_ct_eq_u64(uint64_t a, uint64_t b);

/* Init & owner epoch revocation */
void scar_sf_init(ScarSecFast *sf, uint64_t k0, uint64_t k1, uint64_t initial_epoch);
uint64_t scar_sf_bump_epoch(ScarSecFast *sf);

/* Hash-chained tamper-evident audit log */
uint64_t scar_sf_audit_log(ScarSecFast *sf, uint64_t tick, uint64_t state_id,
                           uint64_t action_id, uint32_t verdict, uint32_t reason);
int scar_sf_audit_verify(const ScarSecFast *sf);

/* Pre-hashed uint64_t fast path (zero string work) */
int scar_sf_carve_u64(ScarSecFast *sf, uint64_t state_id, uint64_t action_id);
int scar_sf_eval_u64(const ScarSecFast *sf, uint64_t state_id, uint64_t action_id,
                     uint64_t cap_epoch, uint32_t estop_active);
size_t scar_sf_eval_batch(const ScarSecFast *sf, uint64_t state_id,
                          const uint64_t *actions, size_t count,
                          uint64_t cap_epoch, uint32_t estop_active,
                          uint64_t *out_allowed);

/* Burst auto-quarantine guard (returns 1 if quarantined, 0 if allowed) */
int scar_sf_record_deny_burst(ScarSecFast *sf, uint64_t agent_id, uint64_t tick,
                              uint64_t window_ticks, uint64_t threshold,
                              uint64_t cooldown_ticks);
int scar_sf_is_quarantined(const ScarSecFast *sf, uint64_t agent_id, uint64_t tick);

#ifdef __cplusplus
}
#endif

#endif /* SCAR_SEC_FAST_H */
