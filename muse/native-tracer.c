/* native-tracer.c — observasi binary native TANPA instrumentasi target.
 *
 * Tracer ptrace buatan sendiri (alat kita, bukan bagian target):
 * breakpoint int3 sementara di alamat fungsi (simbol symtab) dan/atau
 * stub PLT (impor dinamis, tetap ada pada binary stripped). Target tidak
 * diubah di disk, tidak di-recompile, tidak di-inject library.
 * Setiap hit: catat fungsi + return address di stack (untuk edge caller
 * yang diselesaikan host), pulihkan byte asli, single-step, pasang lagi.
 *
 * Pakai: native-tracer <bpfile> <target> [args...]
 * bpfile: baris "<offset_hex> <kind> <name>"; offset = vaddr simbol
 * dikurangi bias load minimum (dihitung host). Untuk PIE tracer menambah
 * base mapping target dari /proc/<pid>/maps; non-PIE offset = vaddr.
 * Output stdout: SEQ/COUNT/EDGE/EXIT baris teks untuk host (native.py).
 * Batas: hanya proses utama (fork/clone tidak diikuti), x86_64 saja.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <time.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <elf.h>
#include <fcntl.h>

#define MAX_BP 200000
#define MAX_SEQ 10000
#define MAX_EDGE 200000

typedef struct { uint64_t off, addr; long orig; char *name; char *kind;
                 unsigned long count; } Bp;
typedef struct { int bp; uint64_t ret; unsigned long count; } Edge;

static Bp bps[MAX_BP]; static int nbp;
static Edge edges[MAX_EDGE]; static int nedge;
static int seq[MAX_SEQ]; static int nseq;
static pid_t child = -1;

static void on_term(int sig) { (void)sig; if (child > 0) kill(child, SIGKILL); _exit(124); }

static int cmp_bp(const void *a, const void *b) {
    uint64_t x = ((const Bp *)a)->addr, y = ((const Bp *)b)->addr;
    return (x > y) - (x < y);
}
static Bp *find_bp(uint64_t addr) {
    int lo = 0, hi = nbp - 1;
    while (lo <= hi) { int mid = (lo + hi) / 2;
        if (bps[mid].addr == addr) return &bps[mid];
        if (bps[mid].addr < addr) lo = mid + 1; else hi = mid - 1; }
    return NULL;
}
static void add_edge(int bpidx, uint64_t ret) {
    for (int i = 0; i < nedge; i++)
        if (edges[i].bp == bpidx && edges[i].ret == ret) { edges[i].count++; return; }
    if (nedge < MAX_EDGE) { edges[nedge].bp = bpidx; edges[nedge].ret = ret;
                            edges[nedge].count = 1; nedge++; }
}
static int is_pie(const char *path) {
    int fd = open(path, O_RDONLY); if (fd < 0) return 0;
    Elf64_Ehdr h; ssize_t r = read(fd, &h, sizeof h); close(fd);
    return r == (ssize_t)sizeof h && h.e_type == ET_DYN;
}
/* Base PIE dari auxv di stack awal (AT_PHDR), tanpa /proc: sandbox
 * sengaja tidak memasang /proc agar target tidak melihat proses host.
 * Stack saat exec-stop: argc, argv..., NULL, envp..., NULL, auxv... */
static uint64_t load_base(pid_t pid, const char *path) {
    int fd = open(path, O_RDONLY); if (fd < 0) return 0;
    Elf64_Ehdr h; ssize_t r = read(fd, &h, sizeof h); close(fd);
    if (r != (ssize_t)sizeof h) return 0;
    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) < 0) return 0;
    uint64_t sp = regs.rsp;
    long argc = ptrace(PTRACE_PEEKDATA, pid, sp, NULL);
    if (argc < 0 || argc > 4096) return 0;
    uint64_t p = sp + 8 * (1 + argc + 1); /* lewati argc+argv+NULL */
    for (int i = 0; i < 4096; i++, p += 8) /* envp sampai NULL */
        if (ptrace(PTRACE_PEEKDATA, pid, p, NULL) == 0) { p += 8; break; }
    for (int i = 0; i < 128; i++, p += 16) {
        long type = ptrace(PTRACE_PEEKDATA, pid, p, NULL);
        long val = ptrace(PTRACE_PEEKDATA, pid, p + 8, NULL);
        if (type == 0) break;                 /* AT_NULL */
        if (type == 3)                        /* AT_PHDR */
            return (uint64_t)val - h.e_phoff; /* phdr vaddr = e_phoff
                                                 bila LOAD pertama vaddr 0 */
    }
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: native-tracer bpfile target [args]\n"); return 2; }
    const char *bpfile = argv[1], *target = argv[2];
    FILE *f = fopen(bpfile, "r");
    if (!f) { perror("bpfile"); return 2; }
    char line[512];
    while (fgets(line, sizeof line, f) && nbp < MAX_BP) {
        char off[32], kind[32], name[256];
        if (sscanf(line, "%31s %31s %255s", off, kind, name) != 3) continue;
        bps[nbp].off = strtoull(off, NULL, 16);
        bps[nbp].kind = strdup(kind); bps[nbp].name = strdup(name);
        nbp++;
    }
    fclose(f);

    signal(SIGTERM, on_term); signal(SIGINT, on_term);
    child = fork();
    if (child == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        execv(target, &argv[2]);
        _exit(127);
    }
    int status;
    if (waitpid(child, &status, 0) < 0) { perror("waitpid"); return 1; }
    if (WIFEXITED(status)) { printf("EXIT %d\n", WEXITSTATUS(status)); return 0; }
    uint64_t base = is_pie(target) ? load_base(child, target) : 0;
    printf("BASE %llx PIE %d BP %d\n", (unsigned long long)base,
           is_pie(target), nbp);
    for (int i = 0; i < nbp; i++) bps[i].addr = base + bps[i].off;
    qsort(bps, nbp, sizeof(Bp), cmp_bp);
    /* dedupe alamat sama: pertahankan yang pertama */
    int w = 0;
    for (int i = 0; i < nbp; i++) {
        if (w && bps[i].addr == bps[w - 1].addr) continue;
        bps[w++] = bps[i];
    }
    nbp = w;
    for (int i = 0; i < nbp; i++) {
        errno = 0;
        long data = ptrace(PTRACE_PEEKTEXT, child, bps[i].addr, NULL);
        if (errno) { bps[i].orig = -1; continue; }
        bps[i].orig = data;
        long patched = (data & ~0xffL) | 0xcc;
        ptrace(PTRACE_POKETEXT, child, bps[i].addr, patched);
    }
    ptrace(PTRACE_CONT, child, NULL, NULL);
    int exit_code = -1;
    for (;;) {
        if (waitpid(child, &status, 0) < 0) break;
        if (WIFEXITED(status)) { exit_code = WEXITSTATUS(status); break; }
        if (WIFSIGNALED(status)) { exit_code = 128 + WTERMSIG(status); break; }
        int sig = WSTOPSIG(status);
        if (sig != SIGTRAP) { ptrace(PTRACE_CONT, child, NULL, sig); continue; }
        struct user_regs_struct regs;
        ptrace(PTRACE_GETREGS, child, NULL, &regs);
        uint64_t hit = regs.rip - 1;
        Bp *bp = find_bp(hit);
        if (!bp || bp->orig == -1) { ptrace(PTRACE_CONT, child, NULL, NULL); continue; }
        bp->count++;
        if (nseq < MAX_SEQ) seq[nseq++] = (int)(bp - bps);
        errno = 0;
        long ret = ptrace(PTRACE_PEEKDATA, child, regs.rsp, NULL);
        if (!errno) add_edge((int)(bp - bps), (uint64_t)ret);
        /* pulihkan, mundur RIP, single-step, pasang lagi */
        ptrace(PTRACE_POKETEXT, child, bp->addr, bp->orig);
        regs.rip = hit;
        ptrace(PTRACE_SETREGS, child, NULL, &regs);
        ptrace(PTRACE_SINGLESTEP, child, NULL, NULL);
        if (waitpid(child, &status, 0) < 0) break;
        if (WIFEXITED(status)) { exit_code = WEXITSTATUS(status); break; }
        if (WIFSIGNALED(status)) { exit_code = 128 + WTERMSIG(status); break; }
        long patched = (bp->orig & ~0xffL) | 0xcc;
        ptrace(PTRACE_POKETEXT, child, bp->addr, patched);
        ptrace(PTRACE_CONT, child, NULL, NULL);
    }
    for (int i = 0; i < nseq; i++) printf("SEQ %s\n", bps[seq[i]].name);
    for (int i = 0; i < nbp; i++)
        if (bps[i].count) printf("COUNT %s %s %lu\n", bps[i].kind, bps[i].name, bps[i].count);
    for (int i = 0; i < nedge; i++)
        printf("EDGE %s %llx %lu\n", bps[edges[i].bp].name,
               (unsigned long long)edges[i].ret, edges[i].count);
    printf("EXIT %d\n", exit_code);
    return 0;
}
