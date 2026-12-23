#ifndef WIRETAP_PACKET_H
#define WIRETAP_PACKET_H

#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    const char *note;
    const uint8_t *source_mac;
    const uint8_t *destination_mac;
    uint16_t ether_type;
    unsigned vlan_count;
    uint16_t vlan_ids[2];
} Packet;

Packet packet_decode(const uint8_t *data, size_t length, uint32_t linktype);
void packet_print(FILE *out, const Packet *packet);

#endif
