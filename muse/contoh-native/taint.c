/* Sampel C taint antar-fungsi buatan sendiri (ground truth diketahui).
 * Tainted WAJIB terdeteksi:
 *   argv -> pass() -> run_cmd() -> system()          (antar-fungsi)
 *   fgets(buf) -> strcpy(dst, buf)                   (buffer sink)
 * TIDAK boleh terdeteksi (decoy):
 *   sanitize(input) -> system()                      (sanitizer)
 *   atoi(input) -> sprintf("%d") -> system()         (konversi numerik)
 *   system("echo hi")                                (konstanta)
 * Binary TIDAK dijalankan untuk uji taint (analisis statis saja).
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

char *pass(char *s) { return s; }
char *sanitize(char *s) { (void)s; return "echo safe"; }
void run_cmd(char *cmd) { system(cmd); }

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    char *input = argv[1];
    char *mid = pass(input);
    run_cmd(mid);

    char buf[64];
    char dst[64];
    if (fgets(buf, sizeof buf, stdin)) strcpy(dst, buf);

    char *safe = sanitize(input);
    system(safe);

    int n = atoi(input);
    char cmd2[64];
    sprintf(cmd2, "echo %d", n);
    system(cmd2);

    system("echo hi");
    return 0;
}
