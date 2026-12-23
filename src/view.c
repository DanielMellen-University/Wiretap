#include "view.h"
#include "capture.h"

#include <inttypes.h>

void view_heading(FILE *out)
{
    fputs("Time (s) | From | To | Protocol | Length | Summary\n", out);
}

static void row_summary(FILE *out, const Packet *packet)
{
    if (packet->note != NULL) {
        fputs(packet->note, out);
    } else if (packet->fragmented) {
        fputs("Packet fragment", out);
    } else if (packet->has_icmp &&
               ((packet->family == 4 && packet->icmp_type == 8) ||
                (packet->family == 6 && packet->icmp_type == 128))) {
        fputs("Ping request", out);
    } else if (packet->has_icmp &&
               ((packet->family == 4 && packet->icmp_type == 0) ||
                (packet->family == 6 && packet->icmp_type == 129))) {
        fputs("Ping reply", out);
    } else if (packet->has_ports) {
        const char *description = "Datagram";
        if (packet->ip_protocol == 6) {
            if ((packet->tcp_flags & 0x04u) != 0) {
                description = "Connection reset";
            } else if ((packet->tcp_flags & 0x12u) == 0x12u) {
                description = "Connection start reply";
            } else if ((packet->tcp_flags & 0x02u) != 0) {
                description = "Connection start";
            } else if ((packet->tcp_flags & 0x01u) != 0) {
                description = "Connection closing";
            } else {
                description = "Segment";
            }
        }
        fprintf(out, "%s, port %u to %u", description,
                (unsigned)packet->source_port, (unsigned)packet->destination_port);
    } else {
        fputs("Packet header only", out);
    }
}

void view_row(FILE *out, uint64_t millis, const Packet *packet,
              uint32_t captured, uint32_t original)
{
    const char *protocol = packet->transport_name;
    if (protocol == NULL) {
        protocol = packet->family == 4 ? "IPv4" : packet->family == 6 ? "IPv6" :
            packet->source_mac != NULL ? "Ethernet" : "Unknown";
    }
    fprintf(out, "%" PRIu64 ".%03" PRIu64 " | ", millis / 1000u, millis % 1000u);
    packet_print_endpoint(out, packet, true);
    fputs(" | ", out);
    packet_print_endpoint(out, packet, false);
    fprintf(out, " | %s | %" PRIu32 " B | ", protocol, original);
    row_summary(out, packet);
    if (captured < original) {
        fprintf(out, " (%" PRIu32 " B captured)", captured);
    }
    fputc('\n', out);
}

int view_recorded(const char *path)
{
    Capture capture;
    Record record;
    CaptureNext next;
    const char *error = capture_open(&capture, path);
    if (error != NULL) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    view_heading(stdout);
    while ((next = capture_next(&capture, &record, &error)) == CAPTURE_NEXT_OK) {
        Packet packet = packet_decode(record.data, record.captured, capture.linktype);
        uint64_t millis = (uint64_t)record.seconds * 1000u +
            record.fraction / (capture.nanoseconds ? 1000000u : 1000u);
        view_row(stdout, millis, &packet, record.captured, record.original);
    }
    capture_close(&capture);
    if (next == CAPTURE_NEXT_ERROR) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    return 0;
}
