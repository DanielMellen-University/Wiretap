#include "summary.h"
#include <inttypes.h>

SummaryKind summary_classify(const Packet *packet)
{
    if (packet->transport_name != NULL) {
        if (packet->ip_protocol == 6) {
            return SUMMARY_TCP;
        }
        if (packet->ip_protocol == 17) {
            return SUMMARY_UDP;
        }
        if (packet->family == 4 && packet->ip_protocol == 1) {
            return SUMMARY_ICMP;
        }
        if (packet->family == 6 && packet->ip_protocol == 58) {
            return SUMMARY_ICMP6;
        }
    }
    if (packet->family == 4) {
        return SUMMARY_IPV4;
    }
    if (packet->family == 6) {
        return SUMMARY_IPV6;
    }
    if (packet->source_mac != NULL) {
        return SUMMARY_ETHERNET;
    }
    return SUMMARY_OTHER;
}

void summary_add_kind(Summary *summary, SummaryKind kind, uint32_t captured,
                      uint32_t original)
{
    SummaryRow *row = &summary->rows[kind];

    ++row->packets;
    row->captured_bytes += captured;
    if (captured < original) {
        ++summary->snapshot_truncated;
    }
}

void summary_add(Summary *summary, const Packet *packet, uint32_t captured,
                 uint32_t original)
{
    summary_add_kind(summary, summary_classify(packet), captured, original);
}

void summary_print(FILE *out, const Summary *summary)
{
    static const char *const names[SUMMARY_KINDS] = {
        "TCP", "UDP", "ICMP", "ICMPv6", "Other IPv4", "Other IPv6",
        "Other Ethernet", "Unclassified",
    };

    for (size_t kind = 0; kind < SUMMARY_KINDS; ++kind) {
        const SummaryRow *row = &summary->rows[kind];
        if (row->packets != 0) {
            fprintf(out, "  %s: %" PRIu64 " packet%s, %" PRIu64 " captured bytes\n",
                names[kind], row->packets, row->packets == 1 ? "" : "s", row->captured_bytes);
        }
    }
    if (summary->snapshot_truncated != 0) {
        fprintf(out, "Partially captured: %" PRIu64 " packet%s\n",
            summary->snapshot_truncated, summary->snapshot_truncated == 1 ? "" : "s");
    }
}
