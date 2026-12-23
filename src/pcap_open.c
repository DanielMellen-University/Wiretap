#include "pcap_open.h"
#include "capture.h"
#include "packet.h"
#include "pcap_local.h"
#include "pcap_scan.h"
#include "summary.h"

#include <inttypes.h>
#include <string.h>

bool pcap_parse_limit(const char *arg, uint64_t *limit)
{
    uint64_t value = 0;

    if (*arg == '\0') {
        return false;
    }
    for (; *arg != '\0'; ++arg) {
        uint64_t digit;
        if (*arg < '0' || *arg > '9') {
            return false;
        }
        digit = (uint64_t)(*arg - '0');
        if (value > (UINT64_MAX - digit) / 10u) {
            return false;
        }
        value = value * 10u + digit;
    }
    *limit = value;
    return value > 0;
}

static int render_preview(Capture *capture, uint64_t limit, bool summary_only, bool bounded)
{
    PcapScan scan;
    Record record;
    Summary summary = {0};
    CaptureNext next;
    uint64_t count = 0;
    const char *error = NULL;

    pcap_scan_start(&scan);
    printf("Classic PCAP 2.4 | %s-endian | %s timestamps | snapshot %" PRIu32
        " bytes | link type %" PRIu32 "\n",
        capture->little_endian ? "little" : "big",
        capture->nanoseconds ? "nanosecond" : "microsecond",
        capture->snaplen, capture->linktype);
    while ((next = bounded ? pcap_scan_next(&scan, capture, &record, &error) :
            capture_next(capture, &record, &error)) == CAPTURE_NEXT_OK) {
        Packet packet = packet_decode(record.data, record.captured, capture->linktype);
        ++count;
        summary_add(&summary, &packet, record.captured, record.original);
        if (summary_only || count > limit) {
            continue;
        }
        printf("%" PRIu64 " | %" PRIu32 ".%0*" PRIu32 " s | captured %" PRIu32
            " / original %" PRIu32 " bytes", count, record.seconds,
            capture->nanoseconds ? 9 : 6, record.fraction, record.captured, record.original);
        packet_print(stdout, &packet);
        putchar('\n');
    }
    capture_close(capture);
    if (next == CAPTURE_NEXT_ERROR) {
        fprintf(stderr, "Wiretap: Packet %" PRIu64 ": %s\n", count + 1, error);
        return 1;
    }
    if (next == CAPTURE_NEXT_LIMIT) {
        puts("Saved scan limit reached (4,096 records or 64 MiB); more packets may follow.");
    }
    printf("Packets read: %" PRIu64 "\n", count);
    summary_print(stdout, &summary);
    if (!summary_only && count > limit) {
        printf("Showing first %" PRIu64 " of %" PRIu64
            " packets. Use --limit to show more.\n", limit, count);
    }
    return 0;
}

static int read_error(const char *error)
{
    fprintf(stderr, "Wiretap: %s\n", error);
    return 1;
}

int pcap_preview(const char *path, uint64_t limit, bool summary_only)
{
    Capture capture;
    const char *error = capture_open(&capture, path);
    return error == NULL ? render_preview(&capture, limit, summary_only, false) : read_error(error);
}

int pcap_open_command(int argc, char **argv)
{
    Capture capture;
    FILE *file = NULL;
    const char *error;
    bool separated = argc == 2 && strcmp(argv[0], "--") == 0;
    const char *path = argc == 1 || separated ? argv[separated ? 1 : 0] : NULL;
    if (path == NULL || *path == '\0' || strcmp(path, "-") == 0 || (!separated && *path == '-')) {
        fputs("Usage: wiretap open [--] <owned-file.pcap>\n", stderr);
        return 2;
    }
    error = pcap_local_read(path, &file);
    if (error == NULL) {
        error = capture_open_stream(&capture, file);
    }
    return error == NULL ? render_preview(&capture, 25, false, true) : read_error(error);
}
