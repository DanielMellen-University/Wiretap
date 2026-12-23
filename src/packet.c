#include "packet.h"

static uint16_t big16(const uint8_t *bytes)
{
    return (uint16_t)((uint16_t)(bytes[0] << 8) | (uint16_t)bytes[1]);
}

Packet packet_decode(const uint8_t *data, size_t length, uint32_t linktype)
{
    Packet packet = {0};
    size_t offset = 14;

    if ((linktype & 0xffffu) != 1u) {
        packet.note = "unsupported link type; no packet decode";
        return packet;
    }
    if (length < 14) {
        packet.note = "truncated Ethernet header";
        return packet;
    }

    packet.destination_mac = data;
    packet.source_mac = data + 6;
    packet.ether_type = big16(data + 12);
    while (packet.ether_type == 0x8100u || packet.ether_type == 0x88a8u) {
        if (packet.vlan_count == sizeof packet.vlan_ids / sizeof packet.vlan_ids[0]) {
            packet.note = "more than two VLAN tags; inner packet not decoded";
            return packet;
        }
        if (length - offset < 4) {
            packet.note = "truncated VLAN tag";
            return packet;
        }
        packet.vlan_ids[packet.vlan_count++] = (uint16_t)(big16(data + offset) & 0x0fffu);
        packet.ether_type = big16(data + offset + 2);
        offset += 4;
    }
    return packet;
}

static void print_mac(FILE *out, const uint8_t *mac)
{
    fprintf(out, "%02x:%02x:%02x:%02x:%02x:%02x", (unsigned)mac[0],
        (unsigned)mac[1], (unsigned)mac[2], (unsigned)mac[3],
        (unsigned)mac[4], (unsigned)mac[5]);
}

void packet_print(FILE *out, const Packet *packet)
{
    if (packet->source_mac != NULL) {
        fputs(" | Ethernet ", out);
        print_mac(out, packet->source_mac);
        fputs(" -> ", out);
        print_mac(out, packet->destination_mac);
        for (unsigned i = 0; i < packet->vlan_count; ++i) {
            fprintf(out, " | VLAN %u", (unsigned)packet->vlan_ids[i]);
        }
        fprintf(out, " | type 0x%04x", (unsigned)packet->ether_type);
    }
    if (packet->note != NULL) {
        fprintf(out, " | %s", packet->note);
    }
}
