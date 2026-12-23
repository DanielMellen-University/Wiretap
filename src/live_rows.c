#include "live_rows.h"
#include "view.h"

#include <string.h>

static const char *transport_label(const Packet *packet)
{
    if (packet->transport_name != NULL) {
        switch (packet->ip_protocol) {
        case 6: return "TCP";
        case 17: return "UDP";
        case 1: return "ICMP";
        case 58: return "ICMPv6";
        default: break;
        }
    }
    return NULL;
}

void live_row_copy(LiveRow *row, const Packet *packet, uint64_t time_ms,
                   uint32_t captured, uint32_t original)
{
    size_t width = packet->family == 4 ? 4u : packet->family == 6 ? 16u : 0u;
    *row = (LiveRow){0};
    if (width != 0 && packet->source_ip != NULL && packet->destination_ip != NULL) {
        row->metadata.family = packet->family;
        memcpy(row->source_ip, packet->source_ip, width);
        memcpy(row->destination_ip, packet->destination_ip, width);
    }
    if (row->metadata.family == 0 && packet->source_mac != NULL && packet->destination_mac != NULL) {
        row->mac_endpoints = true;
        memcpy(row->source_mac, packet->source_mac, sizeof row->source_mac);
        memcpy(row->destination_mac, packet->destination_mac, sizeof row->destination_mac);
    }
    row->metadata.note = packet->note == NULL ? NULL : "packet incomplete";
    row->metadata.ip_protocol = packet->ip_protocol;
    row->metadata.fragmented = packet->fragmented;
    row->metadata.later_fragment = packet->later_fragment;
    row->metadata.transport_name = transport_label(packet);
    row->metadata.has_ports = packet->has_ports;
    row->metadata.source_port = packet->source_port;
    row->metadata.destination_port = packet->destination_port;
    row->metadata.tcp_flags = packet->tcp_flags;
    row->metadata.has_icmp = packet->has_icmp;
    row->metadata.icmp_type = packet->icmp_type;
    row->metadata.icmp_code = packet->icmp_code;
    row->time_ms = time_ms;
    row->captured = captured;
    row->original = original;
}

Packet live_row_packet(const LiveRow *row)
{
    Packet packet = row->metadata;
    if (packet.family != 0) {
        packet.source_ip = row->source_ip;
        packet.destination_ip = row->destination_ip;
    }
    if (row->mac_endpoints) {
        packet.source_mac = row->source_mac;
        packet.destination_mac = row->destination_mac;
    }
    return packet;
}

void live_rows_push(LiveRows *list, const Packet *packet, uint64_t time_ms,
                    uint32_t captured, uint32_t original)
{
    live_row_copy(&list->slots[list->next], packet, time_ms, captured, original);
    list->next = (list->next + 1) % LIVE_ROW_LIMIT;
    if (list->count < LIVE_ROW_LIMIT) {
        ++list->count;
    }
}

const LiveRow *live_rows_at(const LiveRows *list, size_t age)
{
    if (age >= list->count) {
        return NULL;
    }
    return &list->slots[(list->next + LIVE_ROW_LIMIT - list->count + age) % LIVE_ROW_LIMIT];
}

size_t live_rows_render(FILE *out, const LiveRows *list, const PacketFilter *filter, size_t limit)
{
    size_t matched = 0;
    size_t skip;
    bool visible[LIVE_ROW_LIMIT] = {0};
    for (size_t i = 0; i < list->count; ++i) {
        const LiveRow *row = live_rows_at(list, i);
        Packet packet = live_row_packet(row);
        visible[i] = filter_matches(filter, &packet);
        if (visible[i]) {
            ++matched;
        }
    }
    skip = matched > limit ? matched - limit : 0;
    for (size_t i = 0; i < list->count; ++i) {
        if (visible[i]) {
            if (skip != 0) {
                --skip;
            } else {
                const LiveRow *row = live_rows_at(list, i);
                Packet packet = live_row_packet(row);
                view_row(out, row->time_ms, &packet, row->captured, row->original);
            }
        }
    }
    return matched;
}

size_t live_rows_view_limit(unsigned rows, unsigned columns)
{
    /* Leave room for the filter, notices, and long IPv6 rows that may wrap. */
    unsigned reserved = columns >= 80u ? 8u : 12u;
    unsigned wrapped;
    unsigned fits;
    if (columns == 0 || rows <= reserved) {
        return 0;
    }
    wrapped = 1u + 223u / columns;
    fits = (rows - reserved) / wrapped;
    return fits < LIVE_ROW_LIMIT ? fits : LIVE_ROW_LIMIT;
}
