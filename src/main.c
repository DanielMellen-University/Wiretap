#include <stdio.h>
#include <string.h>

static void usage(FILE *out)
{
    fputs("Usage: wiretap [--help | --version]\n", out);
}

int main(int argc, char *argv[])
{
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        puts("Wiretap 0.1.0");
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        usage(stdout);
        return 0;
    }
    usage(stderr);
    return 2;
}
