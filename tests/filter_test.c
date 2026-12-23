#include "filter.h"

#include <string.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

int main(void)
{
    /* packet borrows these test endpoints across subsequent match checks. */
    static const uint8_t v4[4] = {192, 168, 1, 5};
    static const uint8_t v6[16] = {0x20, 0x01, 0x0d, 0xb8,
                                  0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1};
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
    CHECK(filter_parse(&filter, "udp 2001:db8::1 port 443") == NULL);
    CHECK(!filter_matches(&filter, &packet));
    packet.has_ports = true;
    packet.source_port = 443;
    packet.destination_port = 65535;
    CHECK(filter_matches(&filter, &packet));
    CHECK(filter_parse(&filter, "port 65535") == NULL && filter_matches(&filter, &packet));
    CHECK(filter_parse(&filter, "port") != NULL);
    CHECK(filter_parse(&filter, "port +443") != NULL);
    CHECK(filter_parse(&filter, "port 65536") != NULL);
    CHECK(filter_parse(&filter, "port 0165535") != NULL);
    CHECK(filter_matches(&filter, &packet));
    CHECK(filter_parse(&filter, "port 0") == NULL && !filter_matches(&filter, &packet));
    packet.source_port = 0;
    CHECK(filter_matches(&filter, &packet));
    CHECK(filter_parse(&filter, "iPv6 ICMPv6") == NULL);
    packet.ip_protocol = 58;
    CHECK(filter_matches(&filter, &packet));
    packet.family = 4;
    packet.ip_protocol = 1;
    CHECK(!filter_matches(&filter, &packet));
    CHECK(filter_parse(&filter, "IPv4 icmp") == NULL && filter_matches(&filter, &packet));
    CHECK(filter_parse(&filter, "ICMP") == NULL);
    packet.family = 6;
    packet.ip_protocol = 58;
    CHECK(filter_matches(&filter, &packet));
    packet.family = 4;
    CHECK(!filter_matches(&filter, &packet));
    CHECK(filter_parse(&filter, "dns udp") == NULL);
    packet.ip_protocol = 17;
    packet.source_port = 53;
    packet.application = NULL;
    packet.application_length = 0;
    CHECK(filter_matches(&filter, &packet));
    packet.ip_protocol = 6;
    CHECK(!filter_matches(&filter, &packet));
    CHECK(filter_parse(&filter, "DNS tcp") == NULL && filter_matches(&filter, &packet));
    packet.fragmented = true;
    CHECK(!filter_matches(&filter, &packet));
    packet.fragmented = false;
    packet.note = "truncated packet";
    CHECK(!filter_matches(&filter, &packet));
    packet.note = NULL;
    packet.destination_port = 5353;
    packet.source_port = 1234;
    CHECK(!filter_matches(&filter, &packet));
    {
        char too_long[FILTER_TEXT_LIMIT + 2];
        memset(too_long, 'a', sizeof too_long - 1);
        too_long[sizeof too_long - 1] = '\0';
        CHECK(strstr(filter_parse(&filter, too_long), "too long") != NULL);
        CHECK(strstr(filter_parse(&filter, "tcp \x1b[31m"), "ordinary") != NULL);
        CHECK(strstr(filter_parse(&filter, "111.0.256.1"), "IP address") != NULL);
        CHECK(strstr(filter_parse(&filter, "port -1"), "0 to 65535") != NULL);
        CHECK(filter.count == 2); /* None of the invalid edits replaced the prior filter. */
    }
    return 0;
}
