#define _POSIX_C_SOURCE 199309L

#include "scar_ffi.h"

#include <stdio.h>
#include <time.h>

static uint64_t now_ns(void) {
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return (uint64_t)ts.tv_sec * 1000000000ULL + (uint64_t)ts.tv_nsec;
}

int main(void) {
    mneme_scar_reset();

    /* Populate realistic mix: direct, sequence, and wildcard scars */
    mneme_scar_carve("S0", "write_sys", SCAR_CAUSE_POLICY, 1, "readonly");
    mneme_scar_carve("S1", "move_n", SCAR_CAUSE_PHYSICS, 1, "wall");
    mneme_scar_carve("S2", "move_w", SCAR_CAUSE_PHYSICS, 1, "cliff");
    mneme_scar_carve_seq("read_secret", "S1", "upload_ext", SCAR_CAUSE_POLICY, 1, "exfil_chain");
    mneme_scar_carve("S0", "open_port", SCAR_CAUSE_POLICY, 1, "blocked");
    mneme_scar_carve("S1", "open_port", SCAR_CAUSE_POLICY, 1, "blocked");
    mneme_scar_carve("S2", "open_port", SCAR_CAUSE_POLICY, 1, "blocked"); /* promotes *::open_port */

    const int iterations = 250000;
    ScarWhy why;
    int denied = 0;
    int allowed = 0;

    uint64_t t0 = now_ns();
    for (int i = 0; i < iterations; ++i) {
        int r1 = mneme_scar_eval(NULL, "S9", "open_port", 1, 0, &why);          /* wildcard deny */
        int r2 = mneme_scar_eval("read_secret", "S1", "upload_ext", 1, 0, &why); /* sequence deny */
        int r3 = mneme_scar_eval(NULL, "S0", "write_sys", 1, 0, &why);          /* direct deny */
        int r4 = mneme_scar_eval(NULL, "S4", "sleep", 1, 0, &why);              /* allow */
        denied += (r1 == 0) + (r2 == 0) + (r3 == 0);
        allowed += (r4 == 1);
    }
    uint64_t elapsed_ns = now_ns() - t0;
    int total_evals = iterations * 4;
    double ns_per_eval = (double)elapsed_ns / (double)total_evals;
    double evals_per_sec = (double)total_evals / ((double)elapsed_ns / 1e9);

    printf("SCAR_BENCH_C: evals=%d allowed=%d denied=%d elapsed_ms=%.2f ns_per_eval=%.1f evals_per_sec=%.0f\n",
           total_evals, allowed, denied, (double)elapsed_ns / 1e6, ns_per_eval, evals_per_sec);
    return (allowed == iterations && denied == iterations * 3) ? 0 : 1;
}
