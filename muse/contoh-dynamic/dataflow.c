/* Sampel dynamic + data flow buatan sendiri (ground truth diketahui).
 * Alur: argv -> read_input -> process_data -> transform_data -> write_output
 * transform: x*3+1, process: +100. Input 7 -> output 122.
 * unused_dead TIDAK pernah dipanggil (uji dead-code / FP runtime).
 * Build instrumentasi:
 *   gcc -O0 -fno-inline -finstrument-functions -o dataflow dataflow.c hooks.c
 */
#include <stdio.h>
#include <stdlib.h>

int read_input(const char *s) { return atoi(s); }
int transform_data(int x) { return x * 3 + 1; }
int process_data(int x) { return transform_data(x) + 100; }
int unused_dead(int x) { return x - 999; }

int write_output(int v) {
    FILE *f = fopen("/evidence/out.txt", "w");
    if (!f) return 1;
    fprintf(f, "%d\n", v);
    fclose(f);
    printf("result=%d\n", v);
    return 0;
}

int main(int argc, char **argv) {
    if (argc < 2) return 2;
    int v = read_input(argv[1]);
    int r = process_data(v);
    return write_output(r);
}
