#include "pcap_open.h"
#include "capture.h"
#include "filter.h"
#include "packet.h"
#include "pcap_local.h"
#include "pcap_scan.h"
#include "summary.h"
#include "view.h"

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

typedef struct {
    uint64_t limit;
    bool summary_only;
    bool bounded;
    bool filtered;
    bool recorded;
    PacketFilter filter;
} Preview;

static int render_preview(Capture *capture, const Preview *options)
{
    PcapScan scan;
    Record record;
    Summary summary = {0};
    CaptureNext next;
    uint64_t count = 0;
    uint64_t matched = 0;
    const char *error = NULL;

    pcap_scan_start(&scan);
    printf("Classic PCAP 2.4 | %s-endian | %s timestamps | snapshot %" PRIu32
        " bytes | link type %" PRIu32 "\n",
        capture->little_endian ? "little" : "big",
        capture->nanoseconds ? "nanosecond" : "microsecond",
        capture->snaplen, capture->linktype);
    if (options->recorded) {
        view_heading(stdout);
    }
    while ((next = options->bounded ? pcap_scan_next(&scan, capture, &record, &error) :
            capture_next(capture, &record, &error)) == CAPTURE_NEXT_OK) {
        Packet packet = packet_decode(record.data, record.captured, capture->linktype);
        ++count;
        if (options->filtered && !filter_matches(&options->filter, &packet)) {
            continue;
        }
        ++matched;
        summary_add(&summary, &packet, record.captured, record.original);
        if (options->summary_only || matched > options->limit) {
            continue;
        }
        if (options->recorded) {
            uint64_t millis = (uint64_t)record.seconds * 1000u +
                record.fraction / (capture->nanoseconds ? 1000000u : 1000u);
            view_recorded_row(stdout, millis, &packet, record.captured, record.original);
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
    if (options->filtered) {
        printf("Packets matching filter: %" PRIu64 "\n", matched);
    }
    summary_print(stdout, &summary);
    if (!options->summary_only && matched > options->limit) {
        printf("Showing first %" PRIu64 " of %" PRIu64 "%s packets. Use --limit to show more.\n",
            options->limit, matched, options->filtered ? " matching" : "");
    }
    return fflush(stdout) == 0 && !ferror(stdout) ? 0 : 1;
}

static int read_error(const char *error)
{
    fprintf(stderr, "Wiretap: %s\n", error);
    return 1;
}

int pcap_preview(const char *path, uint64_t limit, bool summary_only)
{
    Capture capture;
    const Preview options = {.limit = limit, .summary_only = summary_only};
    const char *error = capture_open(&capture, path);
    return error == NULL ? render_preview(&capture, &options) : read_error(error);
}

int pcap_open_command(int argc, char **argv)
{
    Capture capture;
    FILE *file = NULL;
    const char *error;
    const char *path = NULL;
    bool allow_options = true;
    bool custom_limit = false;
    Preview options = {.limit = 25, .bounded = true};
    for (int i = 0; i < argc; ++i) {
        const char *arg = argv[i];
        if (allow_options && strcmp(arg, "--") == 0) {
            allow_options = false;
        } else if (allow_options && strcmp(arg, "--filter") == 0 && !options.filtered) {
            if (++i >= argc) {
                fputs("Wiretap: --filter needs a filter expression (try \"tcp port 443\").\n", stderr);
                return 2;
            }
            error = filter_parse(&options.filter, argv[i]);
            if (error != NULL) {
                fprintf(stderr, "Wiretap: %s\n", error);
                return 2;
            }
            options.filtered = true;
        } else if (allow_options && strcmp(arg, "--limit") == 0 && !custom_limit) {
            if (++i >= argc || !pcap_parse_limit(argv[i], &options.limit)) {
                fputs("Wiretap: --limit must be a positive whole number.\n", stderr);
                return 2;
            }
            custom_limit = true;
        } else if (allow_options && strcmp(arg, "--summary") == 0 && !options.summary_only) {
            options.summary_only = true;
        } else if (allow_options && strcmp(arg, "--view-recorded") == 0 && !options.recorded) {
            options.recorded = true;
        } else if (path == NULL && *arg != '\0' && strcmp(arg, "-") != 0 &&
            (!allow_options || *arg != '-')) {
            path = arg;
        } else {
            path = NULL;
            break;
        }
    }
    if (path == NULL || (options.summary_only && (custom_limit || options.recorded))) {
        fputs("Usage: wiretap open [--filter <terms>] [--summary | [--view-recorded] [--limit N]] [--] <owned-file.pcap>\n",
            stderr);
        return 2;
    }
    error = pcap_local_read(path, &file);
    if (error == NULL) {
        error = capture_open_stream(&capture, file);
    }
    return error == NULL ? render_preview(&capture, &options) : read_error(error);
}
