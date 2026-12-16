/* Hook instrumentasi GCC -finstrument-functions.
 * Mencatat enter/exit tiap fungsi + timestamp monotonic ke
 * /evidence/events.log. Hook sendiri no_instrument_function agar
 * tidak rekursi. Hanya untuk sampel yang dibangun sendiri.
 */
#include <stdio.h>
#include <time.h>

static FILE *ef;
#define NI __attribute__((no_instrument_function))

NI __attribute__((constructor)) static void hooks_init(void) {
    ef = fopen("/evidence/events.log", "w");
}

NI static void log_event(const char *kind, void *fn) {
    if (!ef) return;
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    fprintf(ef, "%s %p %ld.%09ld\n", kind, fn, ts.tv_sec, ts.tv_nsec);
    fflush(ef);
}

NI void __cyg_profile_func_enter(void *fn, void *caller) {
    (void)caller; log_event("enter", fn);
}
NI void __cyg_profile_func_exit(void *fn, void *caller) {
    (void)caller; log_event("exit", fn);
}
