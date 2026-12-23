#ifndef WIRETAP_PACKET_H
#define WIRETAP_PACKET_H

#include <stdbool.h>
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
    unsigned family;
    const uint8_t *source_ip;
    const uint8_t *destination_ip;
    uint8_t ip_protocol;
    bool fragmented;
    bool later_fragment;
    const char *transport_name;
    bool has_ports;
    uint16_t source_port;
    uint16_t destination_port;
    uint8_t tcp_flags;
    /* Borrowed within the input frame; nonzero only for complete transport data. */
    const uint8_t *application;
    size_t application_length;
    bool has_icmp;
    uint8_t icmp_type;
    uint8_t icmp_code;
    bool has_echo_id;
    uint16_t echo_id;
} Packet;

Packet packet_decode(const uint8_t *data, size_t length, uint32_t linktype);
void packet_print_endpoint(FILE *out, const Packet *packet, bool source);
void packet_print(FILE *out, const Packet *packet);

#endif
