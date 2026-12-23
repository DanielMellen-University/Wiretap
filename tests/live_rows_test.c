#include "live_rows.h"

#include <string.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

int main(void)
{
    Packet packet = {0};
    Packet recalled;
    LiveRow row;
    uint8_t from[4] = {192, 0, 2, 1};
    uint8_t to[4] = {198, 51, 100, 2};
    uint8_t memory[512] = "fixture private payload";
    const uint8_t mac_from[6] = {2, 0, 0, 0, 0, 1};
    const uint8_t mac_to[6] = {2, 0, 0, 0, 0, 2};
    packet.family = 4;
    packet.ip_protocol = 6;
    packet.has_ports = true;
    packet.source_port = 12345;
    packet.destination_port = 443;
    packet.transport_name = "TCP";
    packet.source_ip = from;
    packet.destination_ip = to;
    packet.source_mac = mac_from;
    packet.destination_mac = mac_to;
    packet.application = memory;
    packet.application_length = sizeof memory;
    live_row_copy(&row, &packet, 26, 50, 60);
    memset(from, 0, sizeof from);
    memset(to, 0, sizeof to);
    memset(memory, 0, sizeof memory);
    recalled = live_row_packet(&row);
    CHECK(row.time_ms == 26 && row.captured == 50 && row.original == 60);
    CHECK(recalled.family == 4 && recalled.source_ip[0] == 192 && recalled.destination_ip[0] == 198);
    CHECK(recalled.application == NULL && recalled.application_length == 0);
    CHECK(recalled.source_port == 12345 && recalled.destination_port == 443);
    CHECK(row.metadata.source_ip == NULL && row.metadata.destination_ip == NULL);
    CHECK(!row.mac_endpoints && recalled.source_mac == NULL && recalled.destination_mac == NULL);
    {
        LiveRow link_row;
        Packet link_only = {0};
        link_only.source_mac = mac_from;
        link_only.destination_mac = mac_to;
        live_row_copy(&link_row, &link_only, 0, 14, 14);
        recalled = live_row_packet(&link_row);
        CHECK(link_row.mac_endpoints && recalled.source_mac[5] == 1 && recalled.destination_mac[5] == 2);
    }
    {
        LiveRows list = {0};
        CHECK(live_rows_at(&list, 0) == NULL);
        for (size_t i = 0; i < LIVE_ROW_LIMIT + 4u; ++i) {
            live_rows_push(&list, &packet, (uint64_t)i, 20, 21);
        }
        CHECK(list.count == LIVE_ROW_LIMIT && list.next == 4);
        CHECK(live_rows_at(&list, 0)->time_ms == 4);
        CHECK(live_rows_at(&list, LIVE_ROW_LIMIT - 1)->time_ms == LIVE_ROW_LIMIT + 3u);
        CHECK(live_rows_at(&list, LIVE_ROW_LIMIT) == NULL);
    }
    {
        LiveRows list = {0};
        PacketFilter filter = {0};
        char shown[512] = {0};
        FILE *out = tmpfile();
        CHECK(out != NULL);
        live_rows_push(&list, &packet, 100, 50, 50);
        packet.destination_port = 8080;
        live_rows_push(&list, &packet, 200, 50, 50);
        packet.destination_port = 443;
        live_rows_push(&list, &packet, 300, 50, 50);
        CHECK(filter_parse(&filter, "tcp port 443") == NULL);
        CHECK(live_rows_render(out, &list, &filter, 1) == 2);
        rewind(out);
        CHECK(fread(shown, 1, sizeof shown - 1, out) > 0);
        CHECK(fclose(out) == 0);
        CHECK(strstr(shown, "0.300") != NULL && strstr(shown, "0.100") == NULL);
        CHECK(strstr(shown, "0.200") == NULL && strstr(shown, "8080") == NULL);
    }
    CHECK(live_rows_view_limit(24, 80) == 5);
    CHECK(live_rows_view_limit(24, 40) == 2);
    CHECK(live_rows_view_limit(200, 200) == LIVE_ROW_LIMIT);
    CHECK(live_rows_view_limit(0, 0) == 0 && live_rows_view_limit(8, 80) == 0);
    return 0;
}
