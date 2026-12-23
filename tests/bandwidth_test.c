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

static int host_ranking(void)
{
    Bandwidth summary = {0};
    BandwidthHost sample[4] = {0};
    const BandwidthHost *result[3] = {0};
    summary.hosts = sample;
    summary.host_count = 4;
    for (unsigned i = 0; i < 4; ++i) {
        uint8_t address[4] = {192, 0, 2, (uint8_t)(4u - i)};
        CHECK(bandwidth_address(&sample[i].address, 4, address));
    }
    sample[0].total = (BandwidthTotals){400, 1};
    sample[1].total = (BandwidthTotals){200, 3};
    sample[2].total = (BandwidthTotals){100, 5};
    sample[3].total = (BandwidthTotals){200, 3};
    CHECK(bandwidth_top_hosts(&summary, BANDWIDTH_BYTES, result, 3) == 3);
    CHECK(result[0] == &sample[0] && result[1] == &sample[3] && result[2] == &sample[1]);
    CHECK(bandwidth_top_hosts(&summary, BANDWIDTH_PACKETS, result, 2) == 2);
    CHECK(result[0] == &sample[2] && result[1] == &sample[3]);
    CHECK(bandwidth_top_hosts(&summary, BANDWIDTH_PACKETS, NULL, 0) == 0);
    CHECK(sample[0].total.bytes == 400 && sample[3].total.bytes == 200);
    return 0;
}

static int conversation_ranking(void)
{
    Bandwidth summary = {0};
    BandwidthConversation sample[3] = {0};
    const BandwidthConversation *result[2] = {0};
    summary.conversations = sample;
    summary.conversation_count = 3;
    sample[0].total = (BandwidthTotals){1024, 1};
    sample[1].total = (BandwidthTotals){320, 5};
    sample[2].total = (BandwidthTotals){320, 5};
    sample[1].key.protocol = 17;
    sample[2].key.protocol = 6;
    CHECK(bandwidth_top_conversations(&summary, BANDWIDTH_BYTES, result, 2) == 2);
    CHECK(result[0] == &sample[0] && result[1] == &sample[2]);
    CHECK(bandwidth_top_conversations(&summary, BANDWIDTH_PACKETS, result, 2) == 2);
    CHECK(result[0] == &sample[2] && result[1] == &sample[1]);
    return 0;
}

static int no_local_only_peers(void)
{
    static const uint8_t here[16] = {0x20, 0x01, 0x0d, 0xb8};
    static const uint8_t loop6[16] = {0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
    static const uint8_t peer[16] = {0x20, 0x01, 0x0d, 0xb8, 0x01};
    static const uint8_t multicast[16] = {0xff, 0x02};
    static const uint8_t unset[16] = {0};
    static const uint8_t group_mac[6] = {1, 0, 0, 0, 0, 0};
    BandwidthLocals locals = {0};
    BandwidthAddress address;
    Bandwidth summary;
    Packet packet = {0};
    CHECK(bandwidth_address(&address, 6, multicast) && !bandwidth_add_local(&locals, &address));
    CHECK(bandwidth_address(&address, 6, unset) && !bandwidth_add_local(&locals, &address));
    CHECK(bandwidth_address(&address, 6, here) && bandwidth_add_local(&locals, &address));
    CHECK(bandwidth_open(&summary, 4, &locals));
    packet.family = 6;
    packet.source_ip = here;
    packet.destination_ip = loop6;
    CHECK(!bandwidth_observe(&summary, &packet, 100));
    packet.destination_ip = multicast;
    CHECK(!bandwidth_observe(&summary, &packet, 100));
    packet.destination_ip = peer;
    packet.destination_mac = group_mac;
    CHECK(!bandwidth_observe(&summary, &packet, 100));
    packet.destination_mac = NULL;
    CHECK(bandwidth_observe(&summary, &packet, 100));
    CHECK(summary.eligible == 1 && summary.host_count == 1 && summary.hosts[0].total.bytes == 100);
    bandwidth_close(&summary);
    return 0;
}

static int full_capacity(void)
{
    uint8_t source[16] = {0x20, 0x01, 0x0d, 0xb8, 1};
    uint8_t destination[16] = {0x20, 0x01, 0x0d, 0xb8, 2};
    Bandwidth summary;
    const BandwidthHost *top[BANDWIDTH_RANK_LIMIT] = {0};
    Packet packet = {0};
    packet.family = 6;
    packet.source_ip = source;
    packet.destination_ip = destination;
    packet.has_ports = true;
    packet.ip_protocol = 6;
    packet.source_port = 1234;
    packet.destination_port = 80;
    CHECK(!bandwidth_open(&summary, BANDWIDTH_MAX_RECORDS + 1u, NULL));
    CHECK(bandwidth_open(&summary, BANDWIDTH_MAX_RECORDS, NULL));
    for (unsigned i = 0; i < BANDWIDTH_MAX_RECORDS; ++i) {
        source[14] = destination[14] = (uint8_t)(i >> 8u);
        source[15] = destination[15] = (uint8_t)i;
        CHECK(bandwidth_observe(&summary, &packet, UINT32_MAX));
    }
    CHECK(!bandwidth_observe(&summary, &packet, 5));
    CHECK(summary.host_count == BANDWIDTH_MAX_RECORDS * 2u);
    CHECK(summary.conversation_count == BANDWIDTH_MAX_RECORDS);
    CHECK(bandwidth_top_hosts(&summary, BANDWIDTH_BYTES, top, BANDWIDTH_RANK_LIMIT + 1u) ==
          BANDWIDTH_RANK_LIMIT);
    CHECK(top[0]->address.bytes[4] == 1 && top[0]->address.bytes[15] == 0);
    bandwidth_close(&summary);
    CHECK(bandwidth_open(&summary, 2, NULL));
    CHECK(bandwidth_observe(&summary, &packet, UINT32_MAX));
    CHECK(bandwidth_observe(&summary, &packet, UINT32_MAX));
    CHECK(summary.conversations[0].total.bytes == (uint64_t)UINT32_MAX * 2u);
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
    CHECK(host_counts() == 0 && conversation_counts() == 0 && host_ranking() == 0);
    CHECK(conversation_ranking() == 0 && no_local_only_peers() == 0 && full_capacity() == 0);
    return 0;
}
