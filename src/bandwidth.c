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

bool bandwidth_add_local(BandwidthLocals *locals, const BandwidthAddress *address)
{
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
    if (summary->hosts == NULL) {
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
    *summary = (Bandwidth){0};
}

static bool unicast(const BandwidthAddress *address)
{
    static const uint8_t empty[16] = {0};
    if (address->family == 4) {
        return address->bytes[0] > 0 && address->bytes[0] < 224;
    }
    return address->bytes[0] != 255u && memcmp(address->bytes, empty, sizeof empty) != 0;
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
        if (local_source == local_destination || (peer->family == 4 && peer->bytes[0] == 127u)) {
            return false;
        }
        count_host(summary, peer, original);
    } else {
        count_host(summary, &source, original);
        if (!bandwidth_address_equal(&source, &destination)) {
            count_host(summary, &destination, original);
        }
    }
    ++summary->eligible;
    return true;
}
