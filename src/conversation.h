#ifndef WIRETAP_CONVERSATION_H
#define WIRETAP_CONVERSATION_H

#include "packet.h"

typedef struct {
    uint8_t address[16];
    uint16_t port;
} ConversationEndpoint;

typedef struct {
    ConversationEndpoint a;
    ConversationEndpoint b;
    unsigned family;
    uint8_t protocol;
    uint16_t echo_id;
    unsigned vlan_count;
    uint16_t vlan_ids[2];
} ConversationKey;

/* The key owns all bytes; it survives reuse of the input capture buffer. */
bool conversation_key(const Packet *packet, ConversationKey *key, bool *from_a);
bool conversation_equal(const ConversationKey *a, const ConversationKey *b);

#endif
