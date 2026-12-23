#include "view.h"

#include <string.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

int main(void)
{
    static const uint8_t dns_query[] = {
        0, 1, 1, 0, 0, 1, 0, 0, 0, 0, 0, 0,
        7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1
    };
    Packet packet = {0};
    char output[512] = {0};
    FILE *fixture = tmpfile();
    ViewStream view = {fixture, 0, 0, false, false, true};
    CHECK(fixture != NULL);
    packet.application = dns_query;
    packet.application_length = sizeof dns_query;
    packet.ip_protocol = 17;
    packet.transport_name = "UDP";
    packet.has_ports = true;
    packet.source_port = 41000;
    packet.destination_port = 53;
    view_stream_row(&view, 100, &packet, 12, 12);
    CHECK(view_stream_key(&view, KEY_SPACE));
    view_stream_row(&view, 200, &packet, 13, 13);
    CHECK(view_stream_key(&view, KEY_SPACE));
    view_stream_row(&view, 300, &packet, 14, 14);
    CHECK(!view_stream_key(&view, KEY_QUIT));
    view_stream_row(&view, 400, &packet, 15, 15);
    CHECK(view.shown == 2 && view.hidden == 1);
    CHECK(!view_stream_key(&view, KEY_SPACE));
    rewind(fixture);
    CHECK(fread(output, 1, sizeof output - 1, fixture) > 0);
    CHECK(fclose(fixture) == 0);
    CHECK(strstr(output, "UDP message") != NULL);
    CHECK(strstr(output, "example.com") == NULL && strstr(output, "asked DNS") == NULL);
    CHECK(strstr(output, "0.100") != NULL && strstr(output, "0.300") != NULL);
    CHECK(strstr(output, "0.200") == NULL && strstr(output, "0.400") == NULL);
    CHECK(strstr(output, "[Paused]") != NULL && strstr(output, "[Resumed]") != NULL);
    return 0;
}
