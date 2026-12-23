#include "conversation.h"

#include <string.h>

static int endpoint_order(const ConversationEndpoint *a, const ConversationEndpoint *b)
{
    int addresses = memcmp(a->address, b->address, sizeof a->address);
    if (addresses != 0) {
        return addresses;
    }
    return (a->port > b->port) - (a->port < b->port);
}

bool conversation_key(const Packet *packet, ConversationKey *key, bool *from_a)
{
    ConversationEndpoint source = {{0}, 0};
    ConversationEndpoint destination = {{0}, 0};
    size_t address_size;
    bool ports = packet->has_ports && (packet->ip_protocol == 6 || packet->ip_protocol == 17);
    bool echo = packet->has_echo_id && ((packet->family == 4 && packet->ip_protocol == 1) ||
                                       (packet->family == 6 && packet->ip_protocol == 58));
    if ((packet->family != 4 && packet->family != 6) || packet->source_ip == NULL ||
        packet->destination_ip == NULL || packet->note != NULL || packet->fragmented ||
        packet->vlan_count > 2u || (!ports && !echo)) {
        return false;
    }
    address_size = packet->family == 4 ? 4u : 16u;
    memcpy(source.address, packet->source_ip, address_size);
    memcpy(destination.address, packet->destination_ip, address_size);
    if (ports) {
        source.port = packet->source_port;
        destination.port = packet->destination_port;
    }
    *from_a = endpoint_order(&source, &destination) <= 0;
    key->a = *from_a ? source : destination;
    key->b = *from_a ? destination : source;
    key->family = packet->family;
    key->protocol = packet->ip_protocol;
    key->echo_id = echo ? packet->echo_id : 0;
    key->vlan_count = packet->vlan_count;
    for (unsigned i = 0; i < 2u; ++i) {
        key->vlan_ids[i] = i < packet->vlan_count ? packet->vlan_ids[i] : 0;
    }
    return true;
}

bool conversation_equal(const ConversationKey *a, const ConversationKey *b)
{
    return a->family == b->family && a->protocol == b->protocol && a->echo_id == b->echo_id &&
        a->vlan_count == b->vlan_count && a->vlan_ids[0] == b->vlan_ids[0] &&
        a->vlan_ids[1] == b->vlan_ids[1] &&
        endpoint_order(&a->a, &b->a) == 0 && endpoint_order(&a->b, &b->b) == 0;
}

bool conversation_event(const Packet *packet, ConversationEvent *event,
                        uint32_t ordinal, uint32_t seconds, uint32_t fraction, uint32_t original)
{
    if (!conversation_key(packet, &event->key, &event->from_a)) {
        return false;
    }
    event->ordinal = ordinal;
    event->seconds = seconds;
    event->fraction = fraction;
    event->original = original;
    event->tcp_flags = packet->tcp_flags;
    event->icmp_type = packet->icmp_type;
    return true;
}
