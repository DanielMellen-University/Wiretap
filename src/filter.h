#ifndef WIRETAP_FILTER_H
#define WIRETAP_FILTER_H

#include "packet.h"

enum { FILTER_TERM_LIMIT = 8, FILTER_TEXT_LIMIT = 96 };

typedef enum {
    FILTER_TCP, FILTER_UDP, FILTER_DNS, FILTER_ICMP, FILTER_ICMPV6, FILTER_IPV4, FILTER_IPV6,
    FILTER_IPV4_ADDRESS, FILTER_IPV6_ADDRESS, FILTER_PORT
} FilterKind;

typedef struct {
    FilterKind kind;
    uint8_t address[16];
    uint16_t port;
} FilterTerm;

typedef struct {
    FilterTerm terms[FILTER_TERM_LIMIT];
    size_t count;
} PacketFilter;

/* A failed parse leaves the previous filter unchanged. Empty text clears it. */
const char *filter_parse(PacketFilter *filter, const char *text);
bool filter_matches(const PacketFilter *filter, const Packet *packet);

#endif
