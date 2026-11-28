// Local check of the GPU hash code without a GPU. Built and driven by
// test_local.py, which also writes the generated sha1_ed25519_gen.h.
//
//   test_core block    lines of 128 hex chars (a padded 64 byte block)
//   test_core ed25519  lines of 72 hex chars (words 5..13) + 8 hex chars (x)
//
// Prints h0 and h1 as 16 hex chars per line.

#include <stdio.h>
#include <string.h>

#include "sha1_core.h"
#include "sha1_ed25519_gen.h"

static int read_words(const char *s, u32 *w, int n)
{
    for (int i = 0; i < n; i++) {
        u32 v = 0;
        for (int k = 0; k < 8; k++) {
            char c = s[i * 8 + k];
            int h = (c >= '0' && c <= '9') ? c - '0'
                  : (c >= 'a' && c <= 'f') ? c - 'a' + 10
                  : (c >= 'A' && c <= 'F') ? c - 'A' + 10 : -1;
            if (h < 0)
                return -1;
            v = (v << 4) | (u32)h;
        }
        w[i] = v;
    }
    return 0;
}

int main(int argc, char **argv)
{
    int ed = argc > 1 && strcmp(argv[1], "ed25519") == 0;
    char line[256];
    while (fgets(line, sizeof line, stdin)) {
        u32 h0, h1;
        if (ed) {
            u32 in[10], C[64];
            if (strlen(line) < 80 || read_words(line, in, 10))
                return 1;
            sha1_ed25519_schedule(in, C); // in[0..8] = v, in[9] = x
            sha1_ed25519_h01(in, C, in[9], &h0, &h1);
        } else {
            u32 w[16];
            if (strlen(line) < 128 || read_words(line, w, 16))
                return 1;
            sha1_block_h01(w, &h0, &h1);
        }
        printf("%08x%08x\n", h0, h1);
    }
    return 0;
}
