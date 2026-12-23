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
    return 0;
}
