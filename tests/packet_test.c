#include "packet.h"

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

int main(void)
{
    uint8_t frame[56] = {0};
    Packet packet;
    frame[0] = 0x45;
    frame[3] = 47; /* 20-byte IPv4, 24-byte TCP, 3 application bytes. */
    frame[9] = 6;
    frame[32] = 0x60;
    frame[44] = 'a';
    frame[45] = 'b';
    frame[46] = 'c';
    frame[47] = 'x'; /* Ethernet padding must never extend the span. */
    packet = packet_decode(frame, sizeof frame, 228);
    CHECK(packet.application == frame + 44 && packet.application_length == 3);
    packet = packet_decode(frame, 46, 228);
    CHECK(packet.application == NULL && packet.application_length == 0);
    frame[6] = 0x20;
    packet = packet_decode(frame, sizeof frame, 228);
    CHECK(packet.application == NULL && packet.application_length == 0);
    frame[6] = 0;
    frame[9] = 17;
    frame[24] = 0;
    frame[25] = 11;
    packet = packet_decode(frame, sizeof frame, 228);
    CHECK(packet.application == frame + 28 && packet.application_length == 3);
    packet = packet_decode(frame, 30, 228);
    CHECK(packet.application == NULL && packet.application_length == 0);
    packet = packet_decode(frame, 46, 228);
    CHECK(packet.application == NULL && packet.application_length == 0);
    frame[6] = 0x20;
    packet = packet_decode(frame, sizeof frame, 228);
    CHECK(packet.application == NULL && packet.application_length == 0);
    frame[3] = 28;
    frame[6] = 0;
    frame[9] = 1;
    frame[20] = 8;
    frame[21] = 0;
    frame[24] = 0x12;
    frame[25] = 0x34;
    packet = packet_decode(frame, 28, 228);
    CHECK(packet.has_echo_id && packet.echo_id == 0x1234);
    frame[20] = 0;
    packet = packet_decode(frame, 28, 228);
    CHECK(packet.has_echo_id && packet.echo_id == 0x1234);
    packet = packet_decode(frame, 27, 228);
    CHECK(!packet.has_echo_id);
    frame[20] = 3;
    packet = packet_decode(frame, 28, 228);
    CHECK(!packet.has_echo_id);
    frame[20] = 8;
    frame[6] = 0x20;
    packet = packet_decode(frame, 28, 228);
    CHECK(!packet.has_echo_id);
    return 0;
}
