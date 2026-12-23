#include "conversation.h"

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

int main(void)
{
    uint8_t frame[40] = {0x45};
    ConversationKey request, reply, different;
    bool from_a;
    ConversationEvent event;
    Packet packet;
    frame[3] = 40;
    frame[9] = 6;
    frame[12] = 10;
    frame[15] = 1;
    frame[16] = 10;
    frame[19] = 2;
    frame[21] = 80;
    frame[23] = 21;
    frame[32] = 0x50;
    packet = packet_decode(frame, sizeof frame, 228);
    CHECK(conversation_key(&packet, &request, &from_a) && from_a);
    CHECK(conversation_event(&packet, &event, 4, 12, 987654321u, 40));
    CHECK(conversation_equal(&request, &event.key) && event.from_a);
    CHECK(event.ordinal == 4 && event.seconds == 12 && event.fraction == 987654321u && event.original == 40);
    frame[15] = 2;
    frame[19] = 1;
    frame[21] = 21;
    frame[23] = 80;
    packet = packet_decode(frame, sizeof frame, 228);
    CHECK(conversation_key(&packet, &reply, &from_a) && !from_a);
    CHECK(conversation_equal(&request, &reply));
    CHECK(request.a.address[3] == 1 && request.b.address[3] == 2);
    packet.vlan_count = 1;
    packet.vlan_ids[0] = 100;
    CHECK(conversation_key(&packet, &different, &from_a));
    CHECK(!conversation_equal(&request, &different));
    CHECK(different.vlan_count == 1 && different.vlan_ids[0] == 100);
    packet.vlan_ids[0] = 200;
    CHECK(conversation_key(&packet, &reply, &from_a));
    CHECK(!conversation_equal(&reply, &different));
    frame[23] = 81;
    packet = packet_decode(frame, sizeof frame, 228);
    CHECK(conversation_key(&packet, &different, &from_a));
    CHECK(!conversation_equal(&request, &different));
    packet = packet_decode(frame, sizeof frame - 1, 228);
    CHECK(!conversation_key(&packet, &reply, &from_a));
    frame[3] = 28;
    frame[9] = 1;
    frame[20] = 8;
    frame[21] = 0;
    frame[24] = 0x12;
    frame[25] = 0x34;
    packet = packet_decode(frame, 28, 228);
    CHECK(conversation_key(&packet, &request, &from_a) && !from_a);
    CHECK(request.echo_id == 0x1234);
    frame[15] = 1;
    frame[19] = 2;
    frame[20] = 0;
    packet = packet_decode(frame, 28, 228);
    CHECK(conversation_key(&packet, &reply, &from_a) && from_a);
    CHECK(conversation_equal(&request, &reply));
    frame[25] = 0x35;
    packet = packet_decode(frame, 28, 228);
    CHECK(conversation_key(&packet, &different, &from_a));
    CHECK(!conversation_equal(&request, &different));
    frame[20] = 3;
    packet = packet_decode(frame, 28, 228);
    CHECK(!conversation_key(&packet, &different, &from_a));
    {
        uint8_t v6[48] = {0x60};
        v6[5] = 8;
        v6[6] = 58;
        v6[8] = v6[24] = 0x20;
        v6[23] = 2;
        v6[39] = 1;
        v6[40] = 128;
        v6[44] = 0x12;
        v6[45] = 0x34;
        packet = packet_decode(v6, sizeof v6, 229);
        CHECK(conversation_key(&packet, &request, &from_a) && !from_a);
        CHECK(request.family == 6 && request.echo_id == 0x1234);
        v6[23] = 1;
        v6[39] = 2;
        v6[40] = 129;
        packet = packet_decode(v6, sizeof v6, 229);
        CHECK(conversation_key(&packet, &reply, &from_a) && from_a);
        CHECK(conversation_equal(&request, &reply));
    }
    return 0;
}
