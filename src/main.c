#include "capture.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

static void usage(FILE *out)
{
    fputs("Usage: wiretap <file.pcap>\nUsage: wiretap [--help | --version]\n", out);
}

static int preview(const char *path)
{
    Capture capture;
    Record record;
    CaptureNext next;
    uint64_t count = 0;
    const char *error = capture_open(&capture, path);

    if (error != NULL) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    printf("Classic PCAP 2.4 | %s-endian | %s timestamps | snapshot %" PRIu32
        " bytes | link type %" PRIu32 "\n",
        capture.little_endian ? "little" : "big",
        capture.nanoseconds ? "nanosecond" : "microsecond",
        capture.snaplen, capture.linktype);
    while ((next = capture_next(&capture, &record, &error)) == CAPTURE_NEXT_OK) {
        ++count;
        printf("%" PRIu64 " | %" PRIu32 ".%0*" PRIu32 " s | captured %" PRIu32
            " / original %" PRIu32 " bytes\n", count, record.seconds,
            capture.nanoseconds ? 9 : 6, record.fraction, record.captured, record.original);
    }
    capture_close(&capture);
    if (next == CAPTURE_NEXT_ERROR) {
        fprintf(stderr, "Wiretap: Packet %" PRIu64 ": %s\n", count + 1, error);
        return 1;
    }
    printf("Packets read: %" PRIu64 "\n", count);
    return 0;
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
    if (argc == 2 && argv[1][0] != '-') {
        return preview(argv[1]);
    }
    usage(stderr);
    return 2;
}
