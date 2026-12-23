#include "view.h"
#include "capture.h"
#include "app_summary.h"

#include <inttypes.h>

void view_heading(FILE *out)
{
    fputs("Time (s) | From | To | Protocol | Length | Summary\n", out);
}

static void row_summary(FILE *out, const Packet *packet)
{
    if (packet->note != NULL) {
        fputs("This packet is incomplete or could not be interpreted.", out);
    } else if (packet->fragmented) {
        fputs("This packet is one piece of a larger packet.", out);
    } else if (packet->has_icmp && packet->icmp_code == 0 &&
               ((packet->family == 4 && packet->icmp_type == 8) ||
                (packet->family == 6 && packet->icmp_type == 128))) {
        fputs("The sender asked whether the other device can be reached (ping request).", out);
    } else if (packet->has_icmp && packet->icmp_code == 0 &&
               ((packet->family == 4 && packet->icmp_type == 0) ||
                (packet->family == 6 && packet->icmp_type == 129))) {
        fputs("The sender replied that it can be reached (ping reply).", out);
    } else if (packet->has_ports) {
        if (packet->ip_protocol == 6) {
            const char *action = "sent data on a";
            if ((packet->tcp_flags & 0x04u) != 0) {
                action = "reset a";
            } else if ((packet->tcp_flags & 0x12u) == 0x12u) {
                action = "answered a request to start a";
            } else if ((packet->tcp_flags & 0x02u) != 0) {
                action = "asked to start a";
            } else if ((packet->tcp_flags & 0x01u) != 0) {
                action = "asked to close a";
            } else if ((packet->tcp_flags & 0x10u) != 0) {
                action = "sent an update on a";
            }
            fprintf(out, "The sender %s TCP connection from port %u to port %u.", action,
                    (unsigned)packet->source_port, (unsigned)packet->destination_port);
        } else {
            fprintf(out, "The sender sent a UDP message from port %u to port %u.",
                    (unsigned)packet->source_port, (unsigned)packet->destination_port);
        }
    } else {
        fputs("No further details were identified for this packet.", out);
    }
}

static void print_row(FILE *out, uint64_t millis, const Packet *packet,
                      uint32_t captured, uint32_t original, bool recorded)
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
    fprintf(out, " | %s | %" PRIu32 " B", protocol, original);
    if (captured < original) {
        fprintf(out, " (%" PRIu32 " B captured)", captured);
    }
    fputs(" | ", out);
    if (!recorded || packet->note != NULL || packet->fragmented || !app_print_summary(out, packet)) {
        row_summary(out, packet);
    }
    fputc('\n', out);
}

void view_row(FILE *out, uint64_t millis, const Packet *packet,
              uint32_t captured, uint32_t original)
{
    print_row(out, millis, packet, captured, original, false);
}

void view_recorded_row(FILE *out, uint64_t millis, const Packet *packet,
                       uint32_t captured, uint32_t original)
{
    print_row(out, millis, packet, captured, original, true);
}

bool view_stream_key(ViewStream *stream, TerminalKey key)
{
    if (key == KEY_QUIT || ferror(stream->output)) {
        stream->stopped = true;
    }
    if (!stream->stopped && key == KEY_SPACE) {
        stream->paused = !stream->paused;
        fputs(stream->paused ? "[Paused] Space resumes; Q stops.\n" : "[Resumed]\n",
              stream->output);
        if (fflush(stream->output) != 0) {
            stream->stopped = true;
        }
    }
    return !stream->stopped;
}

void view_stream_row(void *state, uint64_t millis, const Packet *packet,
                     uint32_t captured, uint32_t original)
{
    ViewStream *stream = state;
    if (stream->stopped) {
        return;
    }
    if (stream->paused) {
        ++stream->hidden;
        return;
    }
    view_row(stream->output, millis, packet, captured, original);
    ++stream->shown;
    if (stream->interactive && fflush(stream->output) != 0) {
        stream->stopped = true;
    }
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
        view_recorded_row(stdout, millis, &packet, record.captured, record.original);
    }
    capture_close(&capture);
    if (next == CAPTURE_NEXT_ERROR) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    return 0;
}
