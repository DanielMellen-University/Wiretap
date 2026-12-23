#include "filter.h"

#include <string.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

int main(void)
{
    PacketFilter filter = {0};
    Packet packet = {0};
    CHECK(filter_matches(&filter, &packet));
    CHECK(filter_parse(&filter, "  tcp\t  ") == NULL);
    CHECK(!filter_matches(&filter, &packet));
    packet.family = 4;
    packet.ip_protocol = 6;
    CHECK(filter_matches(&filter, &packet));
    CHECK(filter_parse(&filter, "invalid") != NULL);
    CHECK(filter_matches(&filter, &packet));
    CHECK(filter_parse(&filter, "tcp udp") == NULL);
    CHECK(!filter_matches(&filter, &packet));
    CHECK(filter_parse(&filter, "udp") == NULL);
    packet.ip_protocol = 17;
    CHECK(filter_matches(&filter, &packet));
    CHECK(filter_parse(&filter, "") == NULL && filter.count == 0);
    CHECK(filter_parse(&filter, "tcp tcp tcp tcp tcp tcp tcp tcp tcp") != NULL);
    {
        const uint8_t v4[4] = {192, 168, 1, 5};
        const uint8_t v6[16] = {0x20, 0x01, 0x0d, 0xb8,
                               0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
        packet.destination_ip = v4;
        CHECK(filter_parse(&filter, "udp 192.168.1.5") == NULL);
        CHECK(filter_matches(&filter, &packet));
        CHECK(filter_parse(&filter, "192.168.1.256") != NULL);
        CHECK(filter_matches(&filter, &packet));
        CHECK(filter_parse(&filter, "2001:db8::1") == NULL);
        CHECK(!filter_matches(&filter, &packet));
        packet.family = 6;
        packet.destination_ip = NULL;
        packet.source_ip = v6;
        CHECK(filter_matches(&filter, &packet));
        CHECK(filter_parse(&filter, "2001:0db8:0:0:0:0:0:1") == NULL);
        CHECK(filter_matches(&filter, &packet));
        CHECK(filter_parse(&filter, "::1::2") != NULL);
    }
    return 0;
}
