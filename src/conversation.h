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
typedef struct {
    ConversationKey key;
    uint32_t ordinal;
    uint32_t seconds;
    uint32_t fraction;
    uint32_t original;
    uint8_t tcp_flags;
    uint8_t icmp_type;
    bool from_a;
} ConversationEvent;

bool conversation_event(const Packet *packet, ConversationEvent *event,
                        uint32_t ordinal, uint32_t seconds, uint32_t fraction, uint32_t original);
/* Sort a selected key's events by exact capture time, then file order. */
size_t conversation_group(const ConversationEvent *events, size_t count,
                          const ConversationKey *key, const ConversationEvent **matches, size_t capacity);
bool conversation_equal(const ConversationKey *a, const ConversationKey *b);

#endif
