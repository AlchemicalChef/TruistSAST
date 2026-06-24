/* INTENTIONALLY VULNERABLE — SAST self-test fixture. Not real code.
 * Excluded from real scans by sast/config.yml `exclude_paths`. Remove that
 * exclusion to confirm cppcheck / clang-tidy / flawfinder + the memory-safety
 * agent flag and triage these. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* CWE-120/787: unbounded copy of attacker-controlled argv into a fixed buffer. */
void copy_arg(const char *input) {
    char buffer[64];
    strcpy(buffer, input);          /* overflow if strlen(input) >= 64 */
    printf("%s\n", buffer);
}

/* CWE-401: allocation with an early-return path that never frees. */
int process(int n) {
    char *buf = malloc(256);
    if (buf == NULL)                /* unchecked elsewhere; here it's the only check */
        return -1;
    if (n < 0) {
        return -1;                  /* leaks buf */
    }
    sprintf(buf, "value=%d", n);    /* CWE-120: sprintf into heap buffer, no bound */
    free(buf);
    return 0;
}

/* CWE-416: use-after-free. */
void uaf(void) {
    char *p = malloc(32);
    free(p);
    strcpy(p, "after free");        /* writes through a freed pointer */
}

int main(int argc, char **argv) {
    if (argc > 1) copy_arg(argv[1]);
    process(argc);
    uaf();
    return 0;
}
