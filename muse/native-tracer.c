/* native-tracer.c — observasi binary native TANPA instrumentasi target.
 *
 * Tracer ptrace buatan sendiri (alat kita, bukan bagian target):
 * breakpoint int3 sementara di alamat fungsi (simbol symtab / fungsi
 * internal stripped dari .eh_frame+call-target / stub PLT). Target tidak
 * diubah di disk, tidak di-recompile, tidak di-inject library.
 * Phase 4: mengikuti fork/vfork/clone/exec (PTRACE_O_TRACE*) — semua
 * tracee dilacak, hit dicatat per pid, parent-child dicatat sebagai
 * event PROC. Anak fork mewarisi breakpoint (memori copy-on-write);
 * thread clone berbagi memori (restore byte saat single-step bisa
 * melewatkan hit thread lain sesaat — keterbatasan tercatat);
 * exec citra yang sama diverifikasi byte aslinya lalu di-patch ulang,
 * exec program asing TIDAK di-patch (hanya event-nya dicatat).
 * Setiap hit: catat pid+fungsi+return address, pulihkan byte asli,
 * single-step, pasang lagi.
 *
 * Pakai: native-tracer <bpfile> <target> [args...]
 * bpfile: baris "<offset_hex> <kind> <name>"; offset = vaddr simbol
 * dikurangi bias load minimum (dihitung host). Base PIE dari auxv
 * AT_PHDR (sandbox tanpa /proc). Output stdout baris teks untuk host:
 * BASE / PROC / SEQ / COUNT / EDGE / EXIT (semua ber-pid kecuali BASE).
 * Batas: x86_64 saja.
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <unistd.h>
#include <errno.h>
#include <signal.h>
#include <sys/ptrace.h>
#include <sys/wait.h>
#include <sys/user.h>
#include <elf.h>
#include <fcntl.h>

#define MAX_BP 200000
#define MAX_SEQ 20000
#define MAX_COUNT 200000
#define MAX_EDGE 200000
#define MAX_TRACEE 4096
#define TRACE_OPTS (PTRACE_O_TRACEFORK | PTRACE_O_TRACEVFORK | \
                    PTRACE_O_TRACECLONE | PTRACE_O_TRACEEXEC)

typedef struct { uint64_t off; long orig; char *name; char *kind;
                 unsigned long hits; int disabled; } Bp;
static unsigned long max_hits = 100; /* cap per bp: bukti executed + batas overhead */
typedef struct { pid_t pid; int bp; unsigned long count; } Count;
typedef struct { pid_t pid; int bp; uint64_t ret; unsigned long count; } Edge;
typedef struct { pid_t pid; int bp; } Seq;
typedef struct { pid_t pid, ppid; uint64_t base; int pending; /* bp idx / -1 */
                 int first_stop; int foreign; int alive; } Tracee;

static Bp bps[MAX_BP]; static int nbp;
static Count counts[MAX_COUNT]; static int ncount;
static Edge edges[MAX_EDGE]; static int nedge;
static Seq seqs[MAX_SEQ]; static int nseq;
static Tracee tracees[MAX_TRACEE]; static int ntracee;
static pid_t main_pid = -1;
static const char *target_path;

static void on_term(int sig) {
    (void)sig;
    for (int i = 0; i < ntracee; i++)
        if (tracees[i].alive) kill(tracees[i].pid, SIGKILL);
    _exit(124);
}
static int cmp_bp(const void *a, const void *b) {
    uint64_t x = ((const Bp *)a)->off, y = ((const Bp *)b)->off;
    return (x > y) - (x < y);
}
static Bp *find_bp_off(uint64_t off) {
    int lo = 0, hi = nbp - 1;
    while (lo <= hi) { int mid = (lo + hi) / 2;
        if (bps[mid].off == off) return &bps[mid];
        if (bps[mid].off < off) lo = mid + 1; else hi = mid - 1; }
    return NULL;
}
static Tracee *find_tracee(pid_t pid) {
    for (int i = 0; i < ntracee; i++)
        if (tracees[i].pid == pid && tracees[i].alive) return &tracees[i];
    return NULL;
}
static Tracee *add_tracee(pid_t pid, pid_t ppid, uint64_t base) {
    Tracee *t = find_tracee(pid);
    if (t) return t;
    if (ntracee >= MAX_TRACEE) return NULL;
    t = &tracees[ntracee++];
    t->pid = pid; t->ppid = ppid; t->base = base; t->pending = -1;
    t->first_stop = 1; t->foreign = 0; t->alive = 1;
    return t;
}
static void add_count(pid_t pid, int bp) {
    for (int i = 0; i < ncount; i++)
        if (counts[i].pid == pid && counts[i].bp == bp) { counts[i].count++; return; }
    if (ncount < MAX_COUNT) { counts[ncount].pid = pid; counts[ncount].bp = bp;
                              counts[ncount].count = 1; ncount++; }
}
static void add_edge(pid_t pid, int bp, uint64_t ret) {
    for (int i = 0; i < nedge; i++)
        if (edges[i].pid == pid && edges[i].bp == bp && edges[i].ret == ret) {
            edges[i].count++; return; }
    if (nedge < MAX_EDGE) { edges[nedge].pid = pid; edges[nedge].bp = bp;
                            edges[nedge].ret = ret; edges[nedge].count = 1; nedge++; }
}
static int is_pie(const char *path) {
    int fd = open(path, O_RDONLY); if (fd < 0) return 0;
    Elf64_Ehdr h; ssize_t r = read(fd, &h, sizeof h); close(fd);
    return r == (ssize_t)sizeof h && h.e_type == ET_DYN;
}
/* Base PIE dari auxv di stack awal (AT_PHDR), tanpa /proc: sandbox
 * sengaja tidak memasang /proc agar target tidak melihat proses host.
 * Hanya valid tepat sesudah exec (stack awal). */
static uint64_t load_base(pid_t pid, const char *path) {
    int fd = open(path, O_RDONLY); if (fd < 0) return 0;
    Elf64_Ehdr h; ssize_t r = read(fd, &h, sizeof h); close(fd);
    if (r != (ssize_t)sizeof h) return 0;
    struct user_regs_struct regs;
    if (ptrace(PTRACE_GETREGS, pid, NULL, &regs) < 0) return 0;
    uint64_t sp = regs.rsp;
    long argc = ptrace(PTRACE_PEEKDATA, pid, sp, NULL);
    if (argc < 0 || argc > 4096) return 0;
    uint64_t p = sp + 8 * (1 + argc + 1);
    for (int i = 0; i < 4096; i++, p += 8)
        if (ptrace(PTRACE_PEEKDATA, pid, p, NULL) == 0) { p += 8; break; }
    for (int i = 0; i < 128; i++, p += 16) {
        long type = ptrace(PTRACE_PEEKDATA, pid, p, NULL);
        long val = ptrace(PTRACE_PEEKDATA, pid, p + 8, NULL);
        if (type == 0) break;
        if (type == 3) return (uint64_t)val - h.e_phoff;
    }
    return 0;
}
/* Patch semua bp di pid. verify=1 (sesudah exec): hanya patch bila byte
 * di alamat cocok byte asli bp — program asing tidak dirusak.
 * Return jumlah bp ter-patch. */
static int patch_all(pid_t pid, uint64_t base, int verify, int learn_orig) {
    int patched = 0;
    for (int i = 0; i < nbp; i++) {
        uint64_t addr = base + bps[i].off;
        errno = 0;
        long data = ptrace(PTRACE_PEEKTEXT, pid, addr, NULL);
        if (errno) continue;
        if (learn_orig) bps[i].orig = data;
        else if (verify && (data & 0xffL) != (bps[i].orig & 0xffL)) continue;
        long patched_word = (data & ~0xffL) | 0xcc;
        if (ptrace(PTRACE_POKETEXT, pid, addr, patched_word) == 0) patched++;
    }
    return patched;
}
static void patch_one(pid_t pid, uint64_t base, int bpidx) {
    uint64_t addr = base + bps[bpidx].off;
    errno = 0;
    long data = ptrace(PTRACE_PEEKTEXT, pid, addr, NULL);
    if (errno) return;
    ptrace(PTRACE_POKETEXT, pid, addr, (data & ~0xffL) | 0xcc);
}

int main(int argc, char **argv) {
    if (argc < 3) { fprintf(stderr, "usage: native-tracer bpfile target [args]\n"); return 2; }
    const char *bpfile = argv[1];
    target_path = argv[2];
    FILE *f = fopen(bpfile, "r");
    if (!f) { perror("bpfile"); return 2; }
    char line[512];
    while (fgets(line, sizeof line, f) && nbp < MAX_BP) {
        if (line[0] == '#') { sscanf(line, "# max_hits %lu", &max_hits); continue; }
        char off[32], kind[32], name[256];
        if (sscanf(line, "%31s %31s %255s", off, kind, name) != 3) continue;
        bps[nbp].off = strtoull(off, NULL, 16);
        bps[nbp].kind = strdup(kind); bps[nbp].name = strdup(name);
        bps[nbp].orig = -1;
        nbp++;
    }
    fclose(f);
    qsort(bps, nbp, sizeof(Bp), cmp_bp);
    int w = 0;
    for (int i = 0; i < nbp; i++) {
        if (w && bps[i].off == bps[w - 1].off) continue;
        bps[w++] = bps[i];
    }
    nbp = w;

    signal(SIGTERM, on_term); signal(SIGINT, on_term);
    main_pid = fork();
    if (main_pid == 0) {
        ptrace(PTRACE_TRACEME, 0, NULL, NULL);
        execv(target_path, &argv[2]);
        _exit(127);
    }
    int status;
    if (waitpid(main_pid, &status, 0) < 0) { perror("waitpid"); return 1; }
    if (WIFEXITED(status)) {
        printf("EXIT %d %d\n", main_pid, WEXITSTATUS(status));
        return 0;
    }
    uint64_t base = is_pie(target_path) ? load_base(main_pid, target_path) : 0;
    printf("BASE %llx PIE %d BP %d MAINPID %d\n", (unsigned long long)base,
           is_pie(target_path), nbp, main_pid);
    fflush(stdout);
    Tracee *mt = add_tracee(main_pid, getpid(), base);
    mt->first_stop = 0;
    ptrace(PTRACE_SETOPTIONS, main_pid, NULL, TRACE_OPTS);
    patch_all(main_pid, base, 0, 1);
    ptrace(PTRACE_CONT, main_pid, NULL, NULL);

    int main_exit = -1;
    for (;;) {
        int any_alive = 0;
        for (int i = 0; i < ntracee; i++) any_alive += tracees[i].alive;
        if (!any_alive) break;
        pid_t pid = waitpid(-1, &status, __WALL);
        if (pid < 0) { if (errno == EINTR) continue; break; }
        Tracee *t = find_tracee(pid);
        if (!t) t = add_tracee(pid, -1, base); /* anak terdeteksi via stop dulu */
        if (!t) { ptrace(PTRACE_CONT, pid, NULL, NULL); continue; }

        if (WIFEXITED(status) || WIFSIGNALED(status)) {
            int code = WIFEXITED(status) ? WEXITSTATUS(status)
                                          : 128 + WTERMSIG(status);
            printf("EXIT %d %d\n", pid, code); fflush(stdout);
            if (pid == main_pid) main_exit = code;
            if (t->pending >= 0) {
                /* byte bp sedang ter-restore; pasang lagi di tracee hidup
                 * lain (berbagi memori thread / idempoten untuk fork) */
                for (int i = 0; i < ntracee; i++)
                    if (tracees[i].alive && tracees[i].pid != pid &&
                        !tracees[i].foreign) {
                        patch_one(tracees[i].pid, tracees[i].base, t->pending);
                        break;
                    }
            }
            t->alive = 0;
            continue;
        }
        if (!WIFSTOPPED(status)) continue;
        int sig = WSTOPSIG(status);
        int event = (status >> 16) & 0xffff;
        if (event == PTRACE_EVENT_FORK || event == PTRACE_EVENT_VFORK ||
            event == PTRACE_EVENT_CLONE) {
            unsigned long newpid = 0;
            ptrace(PTRACE_GETEVENTMSG, pid, NULL, &newpid);
            const char *ev = event == PTRACE_EVENT_FORK ? "fork" :
                             event == PTRACE_EVENT_VFORK ? "vfork" : "clone";
            printf("PROC %s %d %lu\n", ev, pid, newpid); fflush(stdout);
            if (newpid) {
                Tracee *c = add_tracee((pid_t)newpid, pid, t->base);
                if (c && c->ppid == -1) { c->ppid = pid; c->base = t->base; }
            }
            ptrace(PTRACE_CONT, pid, NULL, NULL);
            continue;
        }
        if (event == PTRACE_EVENT_EXEC) {
            printf("PROC exec %d %d\n", pid, pid); fflush(stdout);
            uint64_t nb = is_pie(target_path) ? load_base(pid, target_path) : 0;
            int patched = nbp ? patch_all(pid, nb, 1, 0) : 0;
            /* citra sama: SEMUA bp cocok byte asli. Asing: jangan patch
             * (kecocokan parsial kebetulan di program lain pernah teramati) */
            if (nbp && patched == nbp) { t->base = nb; t->foreign = 0; }
            else {
                /* batalkan patch parsial yang terlanjur cocok kebetulan */
                for (int i = 0; i < nbp; i++) {
                    uint64_t addr = nb + bps[i].off;
                    errno = 0;
                    long data = ptrace(PTRACE_PEEKTEXT, pid, addr, NULL);
                    if (!errno && (data & 0xffL) == 0xcc &&
                        (bps[i].orig & 0xffL) != 0xcc)
                        ptrace(PTRACE_POKETEXT, pid, addr,
                               (data & ~0xffL) | (bps[i].orig & 0xffL));
                }
                t->foreign = 1;
                printf("PROC exec_foreign %d %d patched_reverted %d\n",
                       pid, pid, patched);
                fflush(stdout);
            }
            t->pending = -1;
            ptrace(PTRACE_CONT, pid, NULL, NULL);
            continue;
        }
        if (sig == SIGSTOP && t->first_stop) {
            t->first_stop = 0;
            ptrace(PTRACE_SETOPTIONS, pid, NULL, TRACE_OPTS);
            ptrace(PTRACE_CONT, pid, NULL, NULL);
            continue;
        }
        if (sig != SIGTRAP) {
            ptrace(PTRACE_CONT, pid, NULL, sig);
            continue;
        }
        /* SIGTRAP: selesai single-step, atau hit breakpoint */
        if (t->pending >= 0) {
            if (!bps[t->pending].disabled)
                patch_one(pid, t->base, t->pending);
            t->pending = -1;
            ptrace(PTRACE_CONT, pid, NULL, NULL);
            continue;
        }
        struct user_regs_struct regs;
        ptrace(PTRACE_GETREGS, pid, NULL, &regs);
        uint64_t hit_off = regs.rip - 1 - t->base;
        Bp *bp = t->foreign ? NULL : find_bp_off(hit_off);
        if (!bp || bp->orig == -1) {
            ptrace(PTRACE_CONT, pid, NULL, NULL);
            continue;
        }
        int bpidx = (int)(bp - bps);
        if (++bp->hits >= max_hits) bp->disabled = 1;
        add_count(pid, bpidx);
        if (nseq < MAX_SEQ) { seqs[nseq].pid = pid; seqs[nseq].bp = bpidx; nseq++; }
        errno = 0;
        long ret = ptrace(PTRACE_PEEKDATA, pid, regs.rsp, NULL);
        if (!errno) add_edge(pid, bpidx, (uint64_t)ret);
        uint64_t addr = t->base + bp->off;
        errno = 0;
        long data = ptrace(PTRACE_PEEKTEXT, pid, addr, NULL);
        if (!errno)
            ptrace(PTRACE_POKETEXT, pid, addr,
                   (data & ~0xffL) | (bp->orig & 0xffL));
        regs.rip = addr;
        ptrace(PTRACE_SETREGS, pid, NULL, &regs);
        t->pending = bpidx;
        ptrace(PTRACE_SINGLESTEP, pid, NULL, NULL);
    }
    for (int i = 0; i < nseq; i++)
        printf("SEQ %d %s\n", seqs[i].pid, bps[seqs[i].bp].name);
    for (int i = 0; i < ncount; i++)
        printf("COUNT %d %s %s %lu\n", counts[i].pid, bps[counts[i].bp].kind,
               bps[counts[i].bp].name, counts[i].count);
    for (int i = 0; i < nedge; i++)
        printf("EDGE %d %s %llx %lu\n", edges[i].pid, bps[edges[i].bp].name,
               (unsigned long long)edges[i].ret, edges[i].count);
    printf("MAXHITS %lu\n", max_hits);
    printf("MAINEXIT %d\n", main_exit);
    return 0;
}
