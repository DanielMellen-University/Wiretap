#include "bandwidth.h"

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

static int host_counts(void)
{
    static const uint8_t mine[4] = {192, 0, 2, 1};
    static const uint8_t other[4] = {198, 51, 100, 10};
    static const uint8_t unknown[4] = {203, 0, 113, 5};
    BandwidthAddress local;
    BandwidthLocals locals = {0};
    Bandwidth summary;
    Packet packet = {0};
    packet.family = 4;
    packet.source_ip = mine;
    packet.destination_ip = other;
    CHECK(bandwidth_address(&local, 4, mine) && bandwidth_add_local(&locals, &local));
    CHECK(bandwidth_open(&summary, 4, &locals));
    CHECK(bandwidth_observe(&summary, &packet, 100));
    packet.source_ip = other;
    packet.destination_ip = mine;
    CHECK(bandwidth_observe(&summary, &packet, 200));
    packet.destination_ip = unknown;
    CHECK(!bandwidth_observe(&summary, &packet, 400));
    packet.source_ip = mine;
    packet.destination_ip = mine;
    CHECK(!bandwidth_observe(&summary, &packet, 400));
    packet.destination_ip = other;
    CHECK(!bandwidth_observe(&summary, &packet, 800));
    CHECK(summary.host_count == 1 && summary.observed == 4 && summary.eligible == 2);
    CHECK(summary.hosts[0].total.bytes == 300 && summary.hosts[0].total.packets == 2);
    bandwidth_close(&summary);
    CHECK(bandwidth_open(&summary, 2, NULL));
    CHECK(bandwidth_observe(&summary, &packet, 10));
    packet.destination_ip = mine;
    CHECK(bandwidth_observe(&summary, &packet, 5));
    CHECK(summary.host_count == 2 && summary.hosts[0].total.packets == 2);
    CHECK(summary.hosts[0].total.bytes == 15 && summary.hosts[1].total.bytes == 10);
    bandwidth_close(&summary);
    return 0;
}

static int conversation_counts(void)
{
    static const uint8_t a[4] = {192, 0, 2, 1};
    static const uint8_t b[4] = {198, 51, 100, 10};
    Bandwidth summary;
    Packet packet = {0};
    packet.family = 4;
    packet.source_ip = a;
    packet.destination_ip = b;
    packet.ip_protocol = 6;
    packet.has_ports = true;
    packet.source_port = 12340;
    packet.destination_port = 443;
    CHECK(bandwidth_open(&summary, 4, NULL));
    CHECK(bandwidth_observe(&summary, &packet, 120));
    packet.source_ip = b;
    packet.destination_ip = a;
    packet.source_port = 443;
    packet.destination_port = 12340;
    CHECK(bandwidth_observe(&summary, &packet, 50));
    packet.ip_protocol = 17;
    CHECK(bandwidth_observe(&summary, &packet, 100));
    packet.fragmented = true;
    CHECK(bandwidth_observe(&summary, &packet, 100));
    CHECK(summary.conversation_count == 2 && summary.eligible == 4);
    CHECK(summary.conversations[0].total.packets == 2 && summary.conversations[0].total.bytes == 170);
    CHECK(summary.conversations[1].total.packets == 1 && summary.conversations[1].total.bytes == 100);
    bandwidth_close(&summary);
    return 0;
}

int main(void)
{
    uint8_t address[16] = {192, 0, 2, 1};
    BandwidthAddress v4, v6, candidate;
    BandwidthLocals locals = {0};
    CHECK(bandwidth_address(&v4, 4, address));
    CHECK(bandwidth_address(&v6, 6, address));
    CHECK(!bandwidth_address_equal(&v4, &v6));
    CHECK(bandwidth_add_local(&locals, &v4));
    CHECK(bandwidth_add_local(&locals, &v4));
    CHECK(locals.count == 1 && !bandwidth_is_local(&locals, &v6));
    address[3] = 2;
    CHECK(bandwidth_address(&candidate, 4, address));
    CHECK(!bandwidth_is_local(&locals, &candidate));
    CHECK(v4.bytes[3] == 1 && v4.bytes[4] == 0);
    for (unsigned i = 1; i < BANDWIDTH_LOCAL_LIMIT; ++i) {
        address[3] = (uint8_t)(i + 1u);
        CHECK(bandwidth_address(&candidate, 4, address));
        CHECK(bandwidth_add_local(&locals, &candidate));
    }
    CHECK(!bandwidth_add_local(&locals, &v6) && locals.count == BANDWIDTH_LOCAL_LIMIT);
    CHECK(host_counts() == 0 && conversation_counts() == 0);
    return 0;
}
