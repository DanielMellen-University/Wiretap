#ifndef WIRETAP_FILTER_H
#define WIRETAP_FILTER_H

#include "packet.h"

enum { FILTER_TERM_LIMIT = 8, FILTER_TEXT_LIMIT = 96 };

typedef enum { FILTER_TCP, FILTER_UDP } FilterKind;

typedef struct {
    FilterKind kind;
} FilterTerm;

typedef struct {
    FilterTerm terms[FILTER_TERM_LIMIT];
    size_t count;
} PacketFilter;

/* A failed parse leaves the previous filter unchanged. Empty text clears it. */
const char *filter_parse(PacketFilter *filter, const char *text);
bool filter_matches(const PacketFilter *filter, const Packet *packet);

#endif
