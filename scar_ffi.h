#ifndef SCAR_FFI_H
#define SCAR_FFI_H

#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Cause codes matching scar_policy.ti */
#define SCAR_CAUSE_NONE     0
#define SCAR_CAUSE_PHYSICS  1
#define SCAR_CAUSE_RESOURCE 2
#define SCAR_CAUSE_POLICY   3
#define SCAR_CAUSE_ESTOP    4

/* Rule match types returned by structured why-trail */
#define SCAR_RULE_NONE      0
#define SCAR_RULE_DIRECT    1
#define SCAR_RULE_SEQUENCE  2
#define SCAR_RULE_WILDCARD  3
#define SCAR_RULE_POLICY    4

/* Wildcard auto-promotion threshold (distinct states with same action+cause) */
#define SCAR_WILDCARD_THRESHOLD 3

/* Fixed-capacity limits for zero-allocation / bare-metal friendliness */
#define SCAR_MAX_ENTRIES    512
#define SCAR_HASH_BUCKETS   1024 /* Power of 2, load factor <= 0.5 */
#define SCAR_MAX_STATES     128
#define SCAR_MAX_KEY_LEN    64
#define SCAR_MAX_NOTE_LEN   96
#define SCAR_MAX_SNAPSHOTS  8
#define SCAR_MAX_TAG_LEN    32

/* Structured why-trail returned on policy evaluation */
typedef struct {
    int verdict;            /* 1 = ALLOW, 0 = DENY */
    int rule_type;          /* SCAR_RULE_* */
    int cause_code;         /* SCAR_CAUSE_* */
    uint64_t checksum;      /* FNV-1a checksum of blocking scar */
    char matched_key[SCAR_MAX_KEY_LEN * 2 + 8];
} ScarWhy;

/* Deterministic Titanium-compatible integer gate (1 = ALLOW, 0 = DENY) */
int ti_policy_allows(int cap_granted, int scar_flag, int estop_active);

/* Time / TTL tick control (0 = ignore TTL expiry) */
void mneme_scar_set_tick(uint64_t now_tick);

/* Core FFI symbols exposed to Titanium and libmnemedb.so */
int mneme_scar_check(const char *state, const char *action);
int mneme_scar_check_seq(const char *prev_action, const char *state, const char *action);
int mneme_scar_carve(const char *state, const char *action,
                     int cause_code, int permanent, const char *note);
int mneme_scar_carve_ttl(const char *state, const char *action,
                         int cause_code, uint64_t ttl_ticks, const char *note);
int mneme_scar_carve_seq(const char *prev_action, const char *state, const char *action,
                         int cause_code, int permanent, const char *note);
int mneme_scar_eval(const char *prev_action, const char *state, const char *action,
                    int cap_granted, int estop_active, ScarWhy *out_why);
uint64_t mneme_mask_get(const char *state);
int mneme_mask_fuse(const char *state, uint64_t remote_mask);
int mneme_scar_diff_count(const char *snap_a, const char *snap_b);

/* Self-describing binary wire format ("SCAR" magic + FNV-1a integrity check) */
int mneme_scar_export_bin(uint8_t *out_buf, size_t out_cap, size_t *out_len);
int mneme_scar_import_bin(const uint8_t *in_buf, size_t in_len);

/* Supporting snapshot & lifecycle controls */
void mneme_scar_reset(void);
int mneme_snapshot_save(const char *tag);
int mneme_snapshot_restore(const char *tag);
uint64_t mneme_scar_fnv1a64(const char *data, uint64_t len);
int mneme_scar_total_count(void);

#ifdef __cplusplus
}
#endif

#endif /* SCAR_FFI_H */
