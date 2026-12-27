#include "pcap_cli.h"
#include "capture.h"
#include "packet.h"
#include "summary.h"

#include <inttypes.h>
#include <stdio.h>
#include <string.h>

int pcap_cli_preview(const char *path, uint64_t limit, bool summary_only)
{
    Capture capture;
    Record record;
    Summary summary = {0};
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
        Packet packet = packet_decode(record.data, record.captured, capture.linktype);
        ++count;
        summary_add(&summary, &packet, record.captured, record.original);
        if (summary_only || count > limit) {
            continue;
        }
        printf("%" PRIu64 " | %" PRIu32 ".%0*" PRIu32 " s | captured %" PRIu32
            " / original %" PRIu32 " bytes", count, record.seconds,
            capture.nanoseconds ? 9 : 6, record.fraction, record.captured, record.original);
        packet_print(stdout, &packet);
        putchar('\n');
    }
    capture_close(&capture);
    if (next == CAPTURE_NEXT_ERROR) {
        fprintf(stderr, "Wiretap: Packet %" PRIu64 ": %s\n", count + 1, error);
        return 1;
    }
    printf("Packets read: %" PRIu64 "\n", count);
    summary_print(stdout, &summary);
    if (!summary_only && count > limit) {
        printf("Showing first %" PRIu64 " of %" PRIu64
            " packets. Use --limit to show more.\n", limit, count);
    }
    return 0;
}

