/* Smoke test REA + Ghidra — binary kecil, isi diketahui.
 * Fungsi + konstanta pembeda: 7, 3, 90, 70, 50; string EXCELLENT/GOOD/PASS/FAIL.
 * Output runtime yang diharapkan: add=42 magic=45 grade=GOOD
 */
#include <stdio.h>

int add_numbers(int a, int b) { return a + b; }

int multiply_by_magic(int x) { return x * 7 + 3; }

const char *classify_score(int n) {
    if (n >= 90) return "EXCELLENT";
    if (n >= 70) return "GOOD";
    if (n >= 50) return "PASS";
    return "FAIL";
}

int main(void) {
    printf("add=%d magic=%d grade=%s\n",
           add_numbers(40, 2), multiply_by_magic(6), classify_score(85));
    return 0;
}
