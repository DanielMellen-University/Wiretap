#include "conversation_render.h"

#include <inttypes.h>
#include <string.h>

static bool has_ports(const ConversationKey *key)
{
    return key->protocol == 6 || key->protocol == 17;
}

static void endpoint(FILE *out, const ConversationKey *key, bool a)
{
    Packet projected = {0};
    const ConversationEndpoint *ep = a ? &key->a : &key->b;
    bool brackets = key->family == 6 && has_ports(key);
    projected.family = key->family;
    projected.source_ip = ep->address;
    if (brackets) {
        fputc('[', out);
    }
    packet_print_endpoint(out, &projected, true);
    if (brackets) {
        fputc(']', out);
    }
    if (has_ports(key)) {
        fprintf(out, ":%u", (unsigned)ep->port);
    }
}

void conversation_endpoints(FILE *out, const ConversationKey *key)
{
    const char *protocol = key->protocol == 6 ? "TCP" : key->protocol == 17 ? "UDP" :
        key->protocol == 58 ? "ICMPv6" : "ICMP";
    fprintf(out, "%s | A: ", protocol);
    endpoint(out, key, true);
    fputs(" | B: ", out);
    endpoint(out, key, false);
    if (!has_ports(key)) {
        fprintf(out, " | Echo ID %u", (unsigned)key->echo_id);
    }
    for (unsigned i = 0; i < key->vlan_count; ++i) {
        fprintf(out, " | VLAN %u", (unsigned)key->vlan_ids[i]);
    }
    fputc('\n', out);
}

static const char *direction(const ConversationEvent *event)
{
    const ConversationKey *key = &event->key;
    if (key->a.port == key->b.port &&
        memcmp(key->a.address, key->b.address, sizeof key->a.address) == 0) {
        return "Same endpoint";
    }
    return event->from_a ? "A -> B" : "B -> A";
}

static const char *description(const ConversationEvent *event)
{
    uint8_t flags = event->tcp_flags;
    if (event->key.protocol == 17) {
        return "Sent a UDP message";
    }
    if (event->key.protocol == 1 || event->key.protocol == 58) {
        return event->icmp_type == 8 || event->icmp_type == 128 ?
            "Sent a ping request" : "Sent a ping reply";
    }
    if ((flags & 0x04u) != 0) {
        return "Reset the TCP connection";
    }
    if ((flags & 0x12u) == 0x12u) {
        return "Answered a TCP connection request";
    }
    if ((flags & 0x02u) != 0) {
        return "Requested a TCP connection";
    }
    if ((flags & 0x01u) != 0) {
        return "Asked to close the TCP connection";
    }
    return "Sent a TCP packet";
}

void conversation_row(FILE *out, const ConversationEvent *event, bool nanoseconds)
{
    fprintf(out, "#%" PRIu32 " | %" PRIu32 ".%0*" PRIu32 " s | %s | %" PRIu32 " B | %s\n",
            event->ordinal, event->seconds, nanoseconds ? 9 : 6, event->fraction,
            direction(event), event->original, description(event));
}
