#include "bandwidth.h"

#include <stdlib.h>
#include <string.h>

bool bandwidth_address(BandwidthAddress *out, unsigned family, const uint8_t *bytes)
{
    size_t width = family == 4 ? 4u : family == 6 ? 16u : 0u;
    if (width == 0 || bytes == NULL) {
        return false;
    }
    *out = (BandwidthAddress){0};
    out->family = family;
    memcpy(out->bytes, bytes, width);
    return true;
}

bool bandwidth_address_equal(const BandwidthAddress *left, const BandwidthAddress *right)
{
    return left->family == right->family && memcmp(left->bytes, right->bytes, sizeof left->bytes) == 0;
}

static bool unicast(const BandwidthAddress *address);

bool bandwidth_add_local(BandwidthLocals *locals, const BandwidthAddress *address)
{
    if (!unicast(address)) {
        return false;
    }
    if (bandwidth_is_local(locals, address)) {
        return true;
    }
    if (locals->count >= BANDWIDTH_LOCAL_LIMIT) {
        return false;
    }
    locals->addresses[locals->count++] = *address;
    return true;
}

bool bandwidth_is_local(const BandwidthLocals *locals, const BandwidthAddress *address)
{
    for (size_t i = 0; i < locals->count; ++i) {
        if (bandwidth_address_equal(&locals->addresses[i], address)) {
            return true;
        }
    }
    return false;
}

bool bandwidth_open(Bandwidth *summary, size_t limit, const BandwidthLocals *locals)
{
    *summary = (Bandwidth){0};
    if (limit == 0 || limit > BANDWIDTH_MAX_RECORDS ||
        (locals != NULL && (locals->count == 0 || locals->count > BANDWIDTH_LOCAL_LIMIT))) {
        return false;
    }
    summary->hosts = calloc(limit * 2u, sizeof summary->hosts[0]);
    summary->conversations = calloc(limit, sizeof summary->conversations[0]);
    if (summary->hosts == NULL || summary->conversations == NULL) {
        bandwidth_close(summary);
        return false;
    }
    summary->record_limit = limit;
    if (locals != NULL) {
        summary->locals = *locals;
        summary->remote_only = true;
    }
    return true;
}

void bandwidth_close(Bandwidth *summary)
{
    free(summary->hosts);
    free(summary->conversations);
    *summary = (Bandwidth){0};
}

static bool unicast(const BandwidthAddress *address)
{
    static const uint8_t empty[16] = {0};
    if (address->family == 4) {
        return address->bytes[0] > 0 && address->bytes[0] < 224;
    }
    return address->family == 6 && address->bytes[0] != 255u &&
        memcmp(address->bytes, empty, sizeof empty) != 0;
}

static bool loopback(const BandwidthAddress *address)
{
    static const uint8_t v6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    return address->family == 4 ? address->bytes[0] == 127u :
        memcmp(address->bytes, v6, sizeof v6) == 0;
}

static void count_host(Bandwidth *summary, const BandwidthAddress *address, uint32_t bytes)
{
    size_t i = 0;
    while (i < summary->host_count && !bandwidth_address_equal(&summary->hosts[i].address, address)) {
        ++i;
    }
    if (i == summary->host_count) {
        summary->hosts[i].address = *address;
        ++summary->host_count;
    }
    summary->hosts[i].total.bytes += bytes;
    ++summary->hosts[i].total.packets;
}

static void count_conversation(Bandwidth *summary, const Packet *packet, uint32_t bytes)
{
    ConversationKey key;
    bool from_a;
    size_t i = 0;
    if (!conversation_key(packet, &key, &from_a)) {
        return;
    }
    while (i < summary->conversation_count && !conversation_equal(&summary->conversations[i].key, &key)) {
        ++i;
    }
    if (i == summary->conversation_count) {
        summary->conversations[i].key = key;
        ++summary->conversation_count;
    }
    summary->conversations[i].total.bytes += bytes;
    ++summary->conversations[i].total.packets;
}

bool bandwidth_observe(Bandwidth *summary, const Packet *packet, uint32_t original)
{
    BandwidthAddress source, destination;
    bool local_source, local_destination;
    if (summary->observed >= summary->record_limit) {
        return false;
    }
    ++summary->observed;
    if (!bandwidth_address(&source, packet->family, packet->source_ip) ||
        !bandwidth_address(&destination, packet->family, packet->destination_ip) ||
        !unicast(&source) || !unicast(&destination) ||
        (packet->destination_mac != NULL && (packet->destination_mac[0] & 1u) != 0)) {
        return false;
    }
    local_source = bandwidth_is_local(&summary->locals, &source);
    local_destination = bandwidth_is_local(&summary->locals, &destination);
    if (summary->remote_only) {
        const BandwidthAddress *peer = local_source ? &destination : &source;
        if (local_source == local_destination || loopback(peer)) {
            return false;
        }
        count_host(summary, peer, original);
    } else {
        count_host(summary, &source, original);
        if (!bandwidth_address_equal(&source, &destination)) {
            count_host(summary, &destination, original);
        }
    }
    count_conversation(summary, packet, original);
    ++summary->eligible;
    return true;
}

static int compare_totals(const BandwidthTotals *a, const BandwidthTotals *b, BandwidthOrder order)
{
    if (order == BANDWIDTH_PACKETS && a->packets != b->packets) {
        return a->packets > b->packets ? -1 : 1;
    }
    if (a->bytes != b->bytes) {
        return a->bytes > b->bytes ? -1 : 1;
    }
    if (a->packets != b->packets) {
        return a->packets > b->packets ? -1 : 1;
    }
    return 0;
}

static int compare_addresses(const BandwidthAddress *a, const BandwidthAddress *b)
{
    if (a->family != b->family) {
        return a->family < b->family ? -1 : 1;
    }
    return memcmp(a->bytes, b->bytes, sizeof a->bytes);
}

static int compare_hosts(const BandwidthHost *a, const BandwidthHost *b, BandwidthOrder order)
{
    int totals = compare_totals(&a->total, &b->total, order);
    return totals != 0 ? totals : compare_addresses(&a->address, &b->address);
}

size_t bandwidth_top_hosts(const Bandwidth *summary, BandwidthOrder order,
                           const BandwidthHost **out, size_t limit)
{
    size_t count = 0;
    if (limit > BANDWIDTH_RANK_LIMIT) {
        limit = BANDWIDTH_RANK_LIMIT;
    }
    for (size_t i = 0; i < summary->host_count; ++i) {
        const BandwidthHost *candidate = &summary->hosts[i];
        size_t position = 0;
        while (position < count && compare_hosts(candidate, out[position], order) >= 0) {
            ++position;
        }
        if (position >= limit) {
            continue;
        }
        if (count < limit) {
            ++count;
        }
        for (size_t j = count - 1u; j > position; --j) {
            out[j] = out[j - 1u];
        }
        out[position] = candidate;
    }
    return count;
}

static int compare_numbers(unsigned a, unsigned b)
{
    return (a > b) - (a < b);
}

static int compare_endpoints(const ConversationEndpoint *a, const ConversationEndpoint *b)
{
    int address = memcmp(a->address, b->address, sizeof a->address);
    return address != 0 ? address : compare_numbers(a->port, b->port);
}

static int compare_conversations(const BandwidthConversation *a, const BandwidthConversation *b,
                                 BandwidthOrder order)
{
    int compared = compare_totals(&a->total, &b->total, order);
    if (compared == 0) compared = compare_numbers(a->key.family, b->key.family);
    if (compared == 0) compared = compare_endpoints(&a->key.a, &b->key.a);
    if (compared == 0) compared = compare_endpoints(&a->key.b, &b->key.b);
    if (compared == 0) compared = compare_numbers(a->key.protocol, b->key.protocol);
    if (compared == 0) compared = compare_numbers(a->key.echo_id, b->key.echo_id);
    if (compared == 0) compared = compare_numbers(a->key.vlan_count, b->key.vlan_count);
    if (compared == 0) compared = compare_numbers(a->key.vlan_ids[0], b->key.vlan_ids[0]);
    if (compared == 0) compared = compare_numbers(a->key.vlan_ids[1], b->key.vlan_ids[1]);
    return compared;
}

size_t bandwidth_top_conversations(const Bandwidth *summary, BandwidthOrder order,
                                   const BandwidthConversation **out, size_t limit)
{
    size_t count = 0;
    if (limit > BANDWIDTH_RANK_LIMIT) {
        limit = BANDWIDTH_RANK_LIMIT;
    }
    for (size_t i = 0; i < summary->conversation_count; ++i) {
        const BandwidthConversation *candidate = &summary->conversations[i];
        size_t position = 0;
        while (position < count && compare_conversations(candidate, out[position], order) >= 0) {
            ++position;
        }
        if (position >= limit) {
            continue;
        }
        if (count < limit) {
            ++count;
        }
        for (size_t j = count - 1u; j > position; --j) {
            out[j] = out[j - 1u];
        }
        out[position] = candidate;
    }
    return count;
}
