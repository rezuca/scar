#ifndef SCAR_LOCK_H
#define SCAR_LOCK_H

#include <stdatomic.h>

#ifdef __cplusplus
extern "C" {
#endif

/*
 * Zero-dependency C11 atomic spinlock (no pthread required).
 * Safe for multi-thread workers and shared mmap() void arenas.
 */
typedef struct {
    atomic_flag flag;
} ScarSpinLock;

#define SCAR_SPINLOCK_INIT { ATOMIC_FLAG_INIT }

static inline void scar_lock_init(ScarSpinLock *lk) {
    atomic_flag_clear_explicit(&lk->flag, memory_order_release);
}

static inline void scar_lock_acquire(ScarSpinLock *lk) {
    while (atomic_flag_test_and_set_explicit(&lk->flag, memory_order_acquire)) {
        /* Busy-wait spin; keep critical sections tiny */
    }
}

static inline void scar_lock_release(ScarSpinLock *lk) {
    atomic_flag_clear_explicit(&lk->flag, memory_order_release);
}

static inline int scar_lock_try_acquire(ScarSpinLock *lk) {
    return atomic_flag_test_and_set_explicit(&lk->flag, memory_order_acquire) ? 0 : 1;
}

#ifdef __cplusplus
}
#endif

#endif /* SCAR_LOCK_H */
