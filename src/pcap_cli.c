#include "pcap_cli.h"
#include "capture.h"
#include "live.h"
#include "packet.h"
#include "pcap_io.h"
#include "pcap_session.h"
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

static void keep_frame(void *state, const uint8_t *bytes, uint32_t captured,
                       uint32_t original, uint32_t linktype)
{
    session_add_now(state, bytes, captured, original, linktype);
}

int pcap_cli_record(int argc, char **argv)
{
    const char *selector = NULL;
    const char *save_path = NULL;
    bool authorized = false;
    PcapSession session;
    LiveHooks hooks;
    const char *error;

    for (int index = 1; index < argc; ++index) {
        const char *arg = argv[index];
        if (strcmp(arg, "--authorized") == 0 && !authorized) {
            authorized = true;
        } else if (strcmp(arg, "--save") == 0 && save_path == NULL && index + 1 < argc) {
            save_path = argv[++index];
        } else if (selector == NULL && arg[0] != '-' && arg[0] != '\0') {
            selector = arg;
        } else {
            selector = NULL;
            break;
        }
    }
    if (selector == NULL || save_path == NULL || save_path[0] == '\0' || !authorized) {
        fputs("Usage: wiretap record <interface> --authorized --save <file.pcap>\n"
              "Record needs one local interface, --authorized, and a new file for --save.\n", stderr);
        return 2;
    }
#if defined(_WIN32)
    session_init(&session, PCAP_LINKTYPE_IPV4);
#else
    session_init(&session, PCAP_LINKTYPE_ETHERNET);
#endif
    memset(&hooks, 0, sizeof hooks);
    hooks.state = &session;
    hooks.frame = keep_frame;
    error = live_platform_capture_to(selector, NULL, &hooks);
    if (error != NULL) {
        session_free(&session);
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    error = session_save(&session, save_path);
    if (error != NULL) {
        session_free(&session);
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    printf("Saved %zu packets from the capture session to %s.\n", session.count, save_path);
    if (session.dropped != 0) {
        printf("Packets not kept for saving: %zu\n", session.dropped);
    }
    session_free(&session);
    return 0;
}
