#include "conversation.h"
#include "conversation_file.h"
#include "conversation_text.h"
#include <string.h>

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

static int check_review_buffers(const char *path)
{
    ConversationFile index;
    ConversationText text[1];
    const ConversationEvent *events[1];
    ConversationEvent mismatch;
    CHECK(conversation_load(path, &index) == NULL);
    CHECK(index.capture.file != NULL && index.count > 0);
    CHECK(index.capture.buffer == NULL && index.capture.buffer_size == 0);
    events[0] = &index.events[0];
    CHECK(conversation_read_previews(&index, events, 1, text));
    CHECK(index.capture.buffer == NULL && index.capture.buffer_size == 0);
    mismatch = index.events[0];
    ++mismatch.seconds;
    events[0] = &mismatch;
    CHECK(!conversation_read_previews(&index, events, 1, text));
    CHECK(index.capture.buffer == NULL && index.capture.buffer_size == 0);
    mismatch = index.events[0];
    mismatch.ordinal = index.scanned + 1u;
    CHECK(!conversation_read_previews(&index, events, 1, text));
    CHECK(index.capture.buffer == NULL && index.capture.buffer_size == 0);
    conversation_close(&index);
    CHECK(index.capture.file == NULL);
    return 0;
}

int main(int argc, char **argv)
{
    uint8_t frame[40] = {0x45};
    ConversationKey request, reply, different;
    bool from_a;
    ConversationEvent event;
    Packet packet;
    if (argc == 2) {
        return check_review_buffers(argv[1]);
    }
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
    {
        ConversationEvent events[5] = {event, event, event, event, event};
        const ConversationEvent *matches[5] = {0};
        events[0].seconds = 10;
        events[0].fraction = 50;
        events[1].seconds = 9;
        events[2].seconds = 10;
        events[2].fraction = 49;
        events[3].seconds = 10;
        events[3].fraction = 50;
        events[0].ordinal = 3;
        events[3].ordinal = 2;
        ++events[4].key.a.port;
        CHECK(conversation_group(events, 5, &event.key, matches, 5) == 4);
        CHECK(matches[0] == &events[1] && matches[1] == &events[2]);
        CHECK(matches[2] == &events[3] && matches[3] == &events[0]);
        CHECK(conversation_group(events, 5, &event.key, NULL, 0) == 0);
    }
    {
        ConversationEvent events[3] = {event, event, event};
        ConversationFile index = {0};
        index.events = events;
        index.count = 3;
        events[0].ordinal = 1;
        events[1].ordinal = 4;
        events[2].ordinal = 7;
        CHECK(conversation_record(&index, 1) == events);
        CHECK(conversation_record(&index, 4) == events + 1);
        CHECK(conversation_record(&index, 7) == events + 2);
        CHECK(conversation_record(&index, 0) == NULL && conversation_record(&index, 2) == NULL);
        CHECK(conversation_record(&index, 8) == NULL);
        index.count = 0;
        CHECK(conversation_record(&index, 4) == NULL);
    }
    {
        static const uint8_t request_data[] =
            "GET /private-sentinel HTTP/1.1\r\nAuthorization: omitted\r\n";
        static const uint8_t response_data[] =
            "HTTP/1.0 200 private reason\r\n\r\nprivate body";
        static const uint8_t smtp_data[] = "EHLO private-sentinel\r\n";
        static const uint8_t ftp_data[] = "220 private-sentinel\r\n";
        static const uint8_t auth_data[] = "PASS private-sentinel\r\n";
        static const uint8_t control_data[] = "GET /\x1b[2J HTTP/1.1\r\n";
        Packet text_packet = {0};
        ConversationText text;
        text_packet.ip_protocol = 6;
        text_packet.application = request_data;
        text_packet.application_length = sizeof request_data - 1u;
        conversation_text(&text_packet, &text);
        CHECK(strcmp(text.line, "GET [target hidden] HTTP/1.1") == 0);
        text_packet.application = response_data;
        text_packet.application_length = sizeof response_data - 1u;
        conversation_text(&text_packet, &text);
        CHECK(strcmp(text.line, "HTTP/1.0 200 [reason hidden]") == 0);
        text_packet.application = control_data;
        text_packet.application_length = sizeof control_data - 1u;
        conversation_text(&text_packet, &text);
        CHECK(strcmp(text.line, "[Non-text or unrecognized payload hidden]") == 0);
        text_packet.has_ports = true;
        text_packet.destination_port = 25;
        text_packet.application = smtp_data;
        text_packet.application_length = sizeof smtp_data - 1u;
        conversation_text(&text_packet, &text);
        CHECK(strcmp(text.line, "SMTP EHLO [arguments hidden]") == 0);
        text_packet.destination_port = 0;
        text_packet.source_port = 21;
        text_packet.application = ftp_data;
        text_packet.application_length = sizeof ftp_data - 1u;
        conversation_text(&text_packet, &text);
        CHECK(strcmp(text.line, "FTP 220 [reply text hidden]") == 0);
        text_packet.source_port = 0;
        text_packet.destination_port = 21;
        text_packet.application = auth_data;
        text_packet.application_length = sizeof auth_data - 1u;
        conversation_text(&text_packet, &text);
        CHECK(strcmp(text.line, "[Non-text or unrecognized payload hidden]") == 0);
    }
    return 0;
}
