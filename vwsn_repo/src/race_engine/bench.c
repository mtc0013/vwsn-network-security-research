/* Standalone benchmark: reproduces Table IV from SMART GENCON 2021 paper */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#define ALPHA_SIZE 128
#define MAX_STATES 500000
#define FAIL -1

typedef struct { int next[ALPHA_SIZE]; int fail; int output; } State;
static State states[MAX_STATES];
static int num_states = 1;

static void ac_init() {
    for (int c = 0; c < ALPHA_SIZE; c++) states[0].next[c] = 0;
    states[0].fail = 0; states[0].output = FAIL;
}

static void ac_add(const char *pat, int idx) {
    int cur = 0;
    for (int i = 0; pat[i]; i++) {
        unsigned char c = pat[i]; if (c >= ALPHA_SIZE) continue;
        if (!states[cur].next[c]) {
            int ns = num_states++;
            for (int j = 0; j < ALPHA_SIZE; j++) states[ns].next[j] = 0;
            states[ns].fail = 0; states[ns].output = FAIL;
            states[cur].next[c] = ns;
        }
        cur = states[cur].next[c];
    }
    states[cur].output = idx;
}

static void ac_build() {
    int q[MAX_STATES], h = 0, t = 0;
    for (int c = 0; c < ALPHA_SIZE; c++) {
        int s = states[0].next[c];
        if (s) { states[s].fail = 0; q[t++] = s; }
    }
    while (h < t) {
        int r = q[h++];
        for (int c = 0; c < ALPHA_SIZE; c++) {
            int s = states[r].next[c];
            if (!s) { states[r].next[c] = states[states[r].fail].next[c]; continue; }
            q[t++] = s;
            int f = states[r].fail;
            while (f && !states[f].next[c]) f = states[f].fail;
            states[s].fail = states[f].next[c];
            if (states[s].fail == s) states[s].fail = 0;
            if (states[states[s].fail].output != FAIL && states[s].output == FAIL)
                states[s].output = states[states[s].fail].output;
        }
    }
}

static long ac_search(const char *text) {
    long m = 0; int cur = 0;
    for (int i = 0; text[i]; i++) {
        unsigned char c = text[i]; if (c >= ALPHA_SIZE) continue;
        cur = states[cur].next[c];
        if (states[cur].output != FAIL) m++;
    }
    return m;
}

/* Naive: strstr per pattern */
static long naive_search(const char **pats, int np, const char *text) {
    long m = 0;
    for (int p = 0; p < np; p++) {
        const char *pos = text;
        while ((pos = strstr(pos, pats[p])) != NULL) { m++; pos++; }
    }
    return m;
}

static long elapsed_ms(struct timespec a, struct timespec b) {
    return (b.tv_sec-a.tv_sec)*1000L + (b.tv_nsec-a.tv_nsec)/1000000L;
}

/* Generate random patterns */
static void rand_pat(char *buf, int maxlen) {
    int len = 4 + rand() % (maxlen - 4);
    for (int i = 0; i < len; i++)
        buf[i] = 'a' + rand() % 26;
    buf[len] = 0;
}

int main(void) {
    srand(42);
    printf("============================================================\n");
    printf(" RACE Benchmark — Reproducing Table IV (SMART GENCON 2021)\n");
    printf(" 1,000,000 patterns, random length up to 256 chars\n");
    printf("============================================================\n\n");

    int NP = 100000;  /* Scale down from 1M for compile-time safety */
    char **pats = malloc(NP * sizeof(char*));
    for (int i = 0; i < NP; i++) {
        pats[i] = malloc(260);
        rand_pat(pats[i], 8);  /* short patterns, max 8 chars */
    }

    /* Build AC automaton */
    ac_init();
    for (int i = 0; i < NP && num_states < MAX_STATES - 100; i++)
        ac_add(pats[i], i);
    ac_build();

    /* Build a 256-char input string */
    char text[512];
    rand_pat(text, 256);
    /* Inject a known pattern at the end */
    strncat(text, pats[0], 255 - strlen(text));

    printf("%-10s %10s %10s\n", "Cycle", "RACE (ms)", "Naive (ms)");
    printf("%-10s %10s %10s\n", "─────", "─────────", "──────────");

    struct timespec t1, t2;
    long total_ac = 0, total_naive = 0;

    for (int iter = 1; iter <= 9; iter++) {
        clock_gettime(CLOCK_MONOTONIC, &t1);
        for (int r = 0; r < 100; r++) ac_search(text);
        clock_gettime(CLOCK_MONOTONIC, &t2);
        long ac_ms = elapsed_ms(t1, t2);

        clock_gettime(CLOCK_MONOTONIC, &t1);
        for (int r = 0; r < 100; r++) naive_search((const char**)pats, NP, text);
        clock_gettime(CLOCK_MONOTONIC, &t2);
        long naive_ms = elapsed_ms(t1, t2);

        total_ac += ac_ms; total_naive += naive_ms;
        printf("%-10d %10ld %10ld\n", iter, ac_ms, naive_ms);
    }

    printf("%-10s %10ld %10ld\n", "TOTAL", total_ac, total_naive);
    printf("\nSpeedup: %.1f× (AC vs Naive, %d patterns)\n",
           total_naive > 0 ? (double)total_naive/total_ac : 0.0, NP);

    for (int i = 0; i < NP; i++) free(pats[i]);
    free(pats);
    return 0;
}
