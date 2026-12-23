#include "bandwidth_file.h"
#include "bandwidth_scope.h"
#include "bandwidth_view.h"
#include "capture.h"

#include <string.h>

#define BANDWIDTH_SCAN_BYTES (64u * 1024u * 1024u)

static int summarize(const char *path, BandwidthOrder order, const BandwidthLocals *locals)
{
    Capture file;
    Bandwidth summary;
    BandwidthLabels labels = {0};
    Record record;
    uint32_t bytes = 0;
    bool limited = false;
    const char *error = capture_open_saved(&file, path);
    if (error != NULL) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    if (!bandwidth_open(&summary, BANDWIDTH_MAX_RECORDS, locals)) {
        fputs("Wiretap: Not enough memory to rank saved totals.\n", stderr);
        capture_close(&file);
        return 1;
    }
    while (summary.observed < BANDWIDTH_MAX_RECORDS && bytes < BANDWIDTH_SCAN_BYTES) {
        CaptureNext next = capture_next_bounded(&file, &record, &error, BANDWIDTH_SCAN_BYTES - bytes);
        Packet packet;
        if (next == CAPTURE_NEXT_END) {
            break;
        }
        if (next == CAPTURE_NEXT_LIMIT) {
            limited = true;
            break;
        }
        if (next == CAPTURE_NEXT_ERROR) {
            fprintf(stderr, "Wiretap: Packet %zu: %s\n", summary.observed + 1u, error);
            bandwidth_close(&summary);
            capture_close(&file);
            return 1;
        }
        bytes += record.captured;
        packet = packet_decode(record.data, record.captured, file.linktype);
        if (bandwidth_observe(&summary, &packet, record.original) && record.captured == record.original) {
            bandwidth_labels_observe(&labels, &packet);
        }
    }
    capture_close(&file);
    if (summary.observed == BANDWIDTH_MAX_RECORDS || bytes == BANDWIDTH_SCAN_BYTES) {
        limited = true;
    }
    printf("Saved capture totals | %zu eligible of %zu records%s\n", summary.eligible, summary.observed,
           limited ? " (scan limit)" : "");
    bandwidth_render(stdout, &summary, order, BANDWIDTH_RANK_LIMIT, &labels);
    bandwidth_close(&summary);
    return fflush(stdout) == 0 && !ferror(stdout) ? 0 : 1;
}

int bandwidth_file(int argc, char **argv)
{
    BandwidthLocals locals = {0};
    BandwidthOrder order = BANDWIDTH_BYTES;
    const char *path = NULL;
    bool options = true;
    for (int i = 0; i < argc; ++i) {
        if (options && strcmp(argv[i], "--") == 0) {
            options = false;
        } else if (options && strcmp(argv[i], "--packets") == 0) {
            order = BANDWIDTH_PACKETS;
        } else if (options && strcmp(argv[i], "--local") == 0) {
            BandwidthAddress address;
            if (++i == argc || !bandwidth_parse_address(&address, argv[i]) ||
                !bandwidth_add_local(&locals, &address)) {
                fputs("Wiretap: --local needs a numeric IPv4 or IPv6 unicast address (up to 32).\n", stderr);
                return 2;
            }
        } else if (path == NULL && (!options || argv[i][0] != '-')) {
            path = argv[i];
        } else {
            path = NULL;
            break;
        }
    }
    if (path == NULL) {
        fputs("Usage: wiretap --bandwidth [--packets] [--local <IP>] [--] <file.pcap>\n", stderr);
        return 2;
    }
    return summarize(path, order, locals.count != 0 ? &locals : NULL);
}
