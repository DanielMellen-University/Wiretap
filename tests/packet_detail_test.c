#include "packet_detail.h"
#include "packet_detail_render.h"
#include "packet_detail_hex.h"
#include "packet_detail_file.h"
#include <stdio.h>
#include <string.h>

static unsigned failures;

#define EXPECT(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: %s\n", __FILE__, __LINE__, #condition); \
        ++failures; \
    } \
} while (0)

static void test_ranges(void)
{
    DetailRange range = packet_detail_range(8, 8, 10);
    PacketDetail detail = packet_detail_decode(NULL, 0, 60, 147);
    EXPECT(range.offset == 8 && range.length == 2);
    EXPECT(packet_detail_range(SIZE_MAX, 2, 11).length == 0);
    EXPECT(packet_detail_range(0, SIZE_MAX, 11).length == 11);
    EXPECT(packet_detail_range(11, 1, 11).length == 0);
    EXPECT(detail.captured == 0 && detail.original == 60 && detail.linktype == 147);
    EXPECT(detail.layer_count == 0 && detail.field_count == 0);
}


static void test_wire_values(void)
{
    const uint8_t data[] = {0xff, 1, 2, 3, 4, 0};
    uint32_t value = 99;
    EXPECT(packet_detail_read_uint(data, sizeof data, 1, 4, &value));
    EXPECT(value == 0x01020304u);
    EXPECT(!packet_detail_read_uint(data, sizeof data, 4, 4, &value));
    EXPECT(value == 0x01020304u);
    EXPECT(!packet_detail_read_uint(data, sizeof data, SIZE_MAX, 2, &value));
    EXPECT(!packet_detail_read_uint(data, sizeof data, 0, 5, &value));
    EXPECT(!packet_detail_read_uint(NULL, 10, 0, 1, &value));
    EXPECT(!packet_detail_read_uint(data, sizeof data, 0, 1, NULL));
}



static void test_ethernet(void)
{
    const uint8_t frame[] = {2, 0, 0, 0, 0, 2, 2, 0, 0, 0, 0, 1, 0x88, 0xb5};
    PacketDetail d = packet_detail_decode(frame, sizeof frame, sizeof frame, 1);
    EXPECT(d.layer_count == 1 && d.field_count == 3);
    EXPECT(strcmp(d.layers[0].name, "Ethernet") == 0);
    EXPECT(strcmp(d.fields[0].value, "02:00:00:00:00:02") == 0);
    EXPECT(strcmp(d.fields[2].value, "0x88B5") == 0);
    EXPECT(d.fields[2].range.offset == 12 && d.fields[2].range.length == 2);
    d = packet_detail_decode(frame, 13, sizeof frame, 1);
    EXPECT(!d.fields[2].complete && d.fields[2].range.length == 1);
    EXPECT(d.note_count == 1 && d.notes[0].offset == 13);
}

static void test_vlan(void)
{
    const uint8_t frame[] = {0,0,0,0,0,0, 0,0,0,0,0,0, 0x88,0xa8,
                             0xb0,0x23,0x81,0, 0,0x33,0x81,0, 0,0x44,8,0};
    PacketDetail d = packet_detail_decode(frame, sizeof frame, sizeof frame, 1);
    EXPECT(d.layer_count == 3 && d.layers[2].offset == 18);
    EXPECT(strcmp(d.fields[3].value, "5") == 0);
    EXPECT(strcmp(d.fields[5].value, "35") == 0);
    EXPECT(d.note_count == 1 && d.notes[0].offset == 22);
    d = packet_detail_decode(frame, 15, sizeof frame, 1);
    EXPECT(d.note_count == 1 && d.notes[0].offset == 15);
    EXPECT(!d.fields[5].complete && d.fields[5].range.length == 1);
}

static void test_ipv4(void)
{
    const uint8_t frame[] = {0,0,0,0,0,0, 0,0,0,0,0,0, 8,0, 0x45,0,0,20,
                             0,42,0,0,64,17,0,0, 192,0,2,1,198,51,100,2};
    PacketDetail d = packet_detail_decode(frame, sizeof frame, sizeof frame, 1);
    EXPECT(d.layer_count == 2 && strcmp(d.layers[1].name,"IPv4") == 0);
    EXPECT(strcmp(d.fields[4].value,"20") == 0);
    EXPECT(strcmp(d.fields[15].value,"192.0.2.1") == 0);
    EXPECT(d.fields[15].range.offset == 26 && d.fields[15].range.length == 4);
    d = packet_detail_decode(frame, 31, sizeof frame, 1);
    EXPECT(!d.fields[16].complete && d.fields[16].range.length == 1);
    EXPECT(d.note_count == 1 && d.notes[0].offset == 31);
}

static void test_ipv4_lengths(void)
{
    uint8_t frame[44] = {0};
    PacketDetail d;
    frame[12] = 8;
    frame[14] = 0x46;
    frame[17] = 28;
    d = packet_detail_decode(frame, 36, sizeof frame, 1);
    EXPECT(d.note_count == 1 && d.notes[0].offset == 36);
    EXPECT(strcmp(d.fields[d.field_count - 1].name, "IPv4 options") == 0);
    EXPECT(d.fields[d.field_count - 1].range.offset == 34);
    EXPECT(d.fields[d.field_count - 1].range.length == 2);
    d = packet_detail_decode(frame, 40, sizeof frame, 1);
    EXPECT(d.note_count == 1 && d.notes[0].offset == 40);
    frame[17] = 17;
    d = packet_detail_decode(frame, sizeof frame, sizeof frame, 1);
    EXPECT(d.note_count == 1 && strstr(d.notes[0].message, "Malformed IPv4") != NULL);
}

static void test_ipv4_fragments(void)
{
    uint8_t frame[42] = {0};
    PacketDetail d;
    frame[12] = 8;
    frame[14] = 0x45;
    frame[17] = 28;
    frame[20] = 0x20;
    frame[21] = 1;
    d = packet_detail_decode(frame, sizeof frame, sizeof frame, 1);
    EXPECT(strcmp(d.fields[11].value, "1") == 0);
    EXPECT(strcmp(d.fields[10].value, "1") == 0);
    EXPECT(d.note_count == 1 && d.notes[0].offset == 34);
    EXPECT(strstr(d.notes[0].message, "Later IPv4 fragment") != NULL);
}

static void test_ipv6(void)
{
    uint8_t frame[54] = {0};
    PacketDetail d;
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[19] = 10;
    frame[20] = 17;
    frame[21] = 64;
    frame[22] = 0x20;
    frame[23] = 1;
    frame[24] = 0x0d;
    frame[25] = 0xb8;
    frame[37] = 1;
    d = packet_detail_decode(frame, sizeof frame, sizeof frame, 1);
    EXPECT(d.layer_count == 2 && strcmp(d.layers[1].name, "IPv6") == 0);
    EXPECT(strcmp(d.fields[9].value, "2001:db8:0:0:0:0:0:1") == 0);
    EXPECT(d.fields[9].range.offset == 22 && d.fields[9].range.length == 16);
    EXPECT(d.note_count == 1 && d.notes[0].offset == sizeof frame);
    EXPECT(strstr(d.notes[0].message, "declared payload length") != NULL);
}

static void test_ipv6_extensions(void)
{
    uint8_t frame[130] = {0};
    PacketDetail d;
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[19] = 8;
    frame[20] = 0;
    frame[54] = 59;
    d = packet_detail_decode(frame, 62, 62, 1);
    EXPECT(d.layer_count == 3 && strcmp(d.layers[2].name, "IPv6 Hop-by-Hop Options") == 0);
    EXPECT(d.fields[d.field_count - 1].range.offset == 56);
    EXPECT(d.fields[d.field_count - 1].range.length == 6);
    d = packet_detail_decode(frame, 57, 62, 1);
    EXPECT(d.notes[d.note_count - 1].offset == 57);
    EXPECT(strstr(d.notes[d.note_count - 1].message, "Truncated IPv6 extension") != NULL);
    frame[55] = 1;
    d = packet_detail_decode(frame, 70, 70, 1);
    EXPECT(d.note_count == 1 && strstr(d.notes[0].message, "exceeds") != NULL);
    frame[55] = 0;
    frame[54] = 0;
    frame[19] = 72;
    d = packet_detail_decode(frame, sizeof frame, sizeof frame, 1);
    EXPECT(d.layer_count == 10 && d.note_count == 1);
    EXPECT(strstr(d.notes[0].message, "eight") != NULL);
}

static void test_ipv6_fragments(void)
{
    uint8_t frame[70] = {0};
    PacketDetail d;
    frame[12] = 0x86;
    frame[13] = 0xdd;
    frame[14] = 0x60;
    frame[19] = 16;
    frame[20] = 44;
    frame[54] = 44;
    frame[57] = 9;
    d = packet_detail_decode(frame, sizeof frame, sizeof frame, 1);
    EXPECT(d.layer_count == 3 && strcmp(d.layers[2].name, "IPv6 Fragment") == 0);
    EXPECT(strcmp(d.fields[d.layers[2].first_field + 1].value, "1") == 0);
    EXPECT(d.note_count == 1 && strstr(d.notes[0].message, "Later IPv6") != NULL);
    frame[57] = 0;
    d = packet_detail_decode(frame, sizeof frame, sizeof frame, 1);
    EXPECT(d.layer_count == 4 && d.note_count == 1);
    EXPECT(strstr(d.notes[0].message, "More than one") != NULL);
}

static void test_raw_formats(void)
{
    uint8_t raw[40] = {0x60};
    PacketDetail d = packet_detail_decode(raw, sizeof raw, sizeof raw, 101);
    EXPECT(d.layer_count == 1 && strcmp(d.layers[0].name, "IPv6") == 0);
    EXPECT(d.fields[0].range.offset == 0 && d.note_count == 0);
    d = packet_detail_decode(raw, sizeof raw, sizeof raw, 228);
    EXPECT(d.layer_count == 1 && strstr(d.notes[0].message, "Malformed IPv4") != NULL);
    d = packet_detail_decode(raw, sizeof raw, sizeof raw, 147);
    EXPECT(d.layer_count == 0 && d.note_count == 1);
    d = packet_detail_decode(NULL, 0, sizeof raw, 101);
    EXPECT(d.layer_count == 0 && d.notes[0].offset == 0);
}

static void test_udp(void)
{
    uint8_t packet[30] = {0x45, 0, 0, 28, 0, 0, 0, 0, 64, 17,
                          0, 0, 192, 0, 2, 1, 198, 51, 100, 2,
                          0x04, 0xd2, 0x10, 0xe1, 0, 8, 0, 0};
    PacketDetail d = packet_detail_decode(packet, sizeof packet, sizeof packet, 228);
    EXPECT(d.layer_count == 2 && strcmp(d.layers[1].name, "UDP") == 0);
    EXPECT(strcmp(d.fields[d.layers[1].first_field].value, "1234") == 0);
    EXPECT(d.fields[d.layers[1].first_field + 1].range.offset == 22);
    packet[3] = 24;
    d = packet_detail_decode(packet, sizeof packet, sizeof packet, 228);
    EXPECT(d.layer_count == 2 && d.note_count == 1);
    EXPECT(!d.fields[d.layers[1].first_field + 2].complete);
    EXPECT(strstr(d.notes[0].message, "declared IP payload") != NULL);
    packet[3] = 28;
    packet[25] = 9;
    d = packet_detail_decode(packet, sizeof packet, sizeof packet, 228);
    EXPECT(d.note_count == 1 && d.notes[0].offset == 24);
    EXPECT(strstr(d.notes[0].message, "Malformed UDP") != NULL);
}

static void test_tcp(void)
{
    uint8_t packet[44] = {0x45, 0, 0, 44, 0, 0, 0, 0, 64, 6,
                          0, 0, 192, 0, 2, 1, 198, 51, 100, 2,
                          0x04, 0xd2, 0, 80, 0, 0, 0, 5, 0, 0, 0, 3,
                          0x60, 0x12, 0x10, 0, 0, 0, 0, 0, 1, 2, 3, 4};
    PacketDetail d = packet_detail_decode(packet, sizeof packet, sizeof packet, 228);
    EXPECT(d.layer_count == 2 && strcmp(d.layers[1].name, "TCP") == 0);
    EXPECT(strcmp(d.fields[d.layers[1].first_field + 5].value, "0x12") == 0);
    EXPECT(d.fields[d.field_count - 1].range.offset == 40 && d.fields[d.field_count - 1].range.length == 4);
    d = packet_detail_decode(packet, 41, sizeof packet, 228);
    EXPECT(d.note_count == 2 && d.notes[1].offset == 41);
    EXPECT(d.fields[d.field_count - 1].range.length == 1 && !d.fields[d.field_count - 1].complete);
    packet[32] = 0x40;
    d = packet_detail_decode(packet, sizeof packet, sizeof packet, 228);
    EXPECT(d.note_count == 1 && strstr(d.notes[0].message, "Malformed TCP") != NULL);
}

static void test_icmp(void)
{
    uint8_t packet[48] = {0x60};
    PacketDetail d;
    packet[5] = 8;
    packet[6] = 58;
    packet[40] = 128;
    packet[44] = 0x12;
    packet[45] = 0x34;
    packet[47] = 1;
    d = packet_detail_decode(packet, sizeof packet, sizeof packet, 229);
    EXPECT(d.layer_count == 2 && strcmp(d.layers[1].name, "ICMPv6") == 0);
    EXPECT(d.layers[1].field_count == 5 && strcmp(d.fields[d.field_count - 2].value, "4660") == 0);
    d = packet_detail_decode(packet, 45, sizeof packet, 229);
    EXPECT(!d.fields[d.field_count - 2].complete && d.fields[d.field_count - 2].range.length == 1);
    EXPECT(strstr(d.notes[d.note_count - 1].message, "echo fields") != NULL);
    packet[40] = 1;
    d = packet_detail_decode(packet, sizeof packet, sizeof packet, 229);
    EXPECT(d.layers[1].field_count == 3);
}

static void test_arp(void)
{
    uint8_t frame[] = {0,0,0,0,0,0, 0,0,0,0,0,0, 8,6, 0,1,8,0,6,4,0,1,
                       2,0,0,0,0,1, 192,0,2,1, 0,0,0,0,0,0, 192,0,2,2};
    PacketDetail d = packet_detail_decode(frame, sizeof frame, sizeof frame, 1);
    EXPECT(d.layer_count == 2 && strcmp(d.layers[1].name, "ARP") == 0);
    EXPECT(strcmp(d.fields[d.field_count - 1].value, "192.0.2.2") == 0);
    EXPECT(d.fields[d.field_count - 1].range.offset == 38);
    d = packet_detail_decode(frame, 40, sizeof frame, 1);
    EXPECT(!d.fields[d.field_count - 1].complete && d.fields[d.field_count - 1].range.length == 2);
    EXPECT(d.notes[0].offset == 40);
    frame[18] = 7;
    d = packet_detail_decode(frame, sizeof frame, sizeof frame, 1);
    EXPECT(d.layers[1].field_count == 5 && strstr(d.notes[0].message, "Only ARP") != NULL);
}

static void test_render_snapshot(void)
{
    static const char expected[] =
        "Packet 7 | captured 13 / original 16 bytes | link type 1\n"
        "Capture cut at byte 13; 3 original bytes were not saved.\n"
        "Ethernet (byte 0)\n"
        "   01 Destination MAC: 02:00:00:00:00:02 | The hardware address the frame was sent to on this link. | bytes [0,6)\n"
        "   02 Source MAC: 02:00:00:00:00:01 | The hardware address that sent the frame on this link. | bytes [6,12)\n"
        "  *03 EtherType: not available | Identifies the format of the next header or the VLAN tag. | bytes [12,13)\n"
        "Note at byte 13: Truncated Ethernet header.\n";
    const uint8_t frame[] = {2,0,0,0,0,2, 2,0,0,0,0,1, 8};
    PacketDetail d = packet_detail_decode(frame, sizeof frame, 16, 1);
    FILE *out = tmpfile();
    char actual[1200];
    EXPECT(out != NULL);
    if (out == NULL) {
        return;
    }
    packet_detail_render(out, 7, &d, 3);
    rewind(out);
    size_t length = fread(actual, 1, sizeof actual - 1, out);
    actual[length] = '\0';
    EXPECT(strcmp(actual, expected) == 0);
    (void)fclose(out);
}

static void test_safe_hex(void)
{
    uint8_t input[PACKET_DETAIL_HEX_LIMIT + 2] = {0x41,0x1b,0x80,0x7f,0x0a,0x7e};
    char actual[2200];
    FILE *out = tmpfile();
    EXPECT(out != NULL);
    if (out == NULL) {
        return;
    }
    input[PACKET_DETAIL_HEX_LIMIT] = 0xab;
    input[PACKET_DETAIL_HEX_LIMIT + 1] = 0xcd;
    packet_detail_hex(out, input, sizeof input, sizeof input, (DetailRange){0, 0});
    rewind(out);
    size_t length = fread(actual, 1, sizeof actual - 1, out);
    actual[length] = '\0';
    EXPECT(strstr(actual, "showing 256 of 258 saved bytes") != NULL);
    EXPECT(strstr(actual, " 41  1B  80  7F  0A  7E ") != NULL);
    EXPECT(strstr(actual, "|A....~") != NULL);
    EXPECT(strchr(actual, 0x1b) == NULL && strchr(actual, 0x7f) == NULL);
    EXPECT(strstr(actual, " AB ") == NULL && strstr(actual, " CD ") == NULL);
    (void)fclose(out);
}

static void test_hex_selection(void)
{
    uint8_t input[14] = {0};
    char actual[400];
    FILE *out = tmpfile();
    EXPECT(out != NULL);
    if (out == NULL) {
        return;
    }
    input[10] = 0x42;
    input[11] = 0xab;
    input[12] = 0xcd;
    input[13] = 0xef;
    packet_detail_hex(out, input, sizeof input, sizeof input, (DetailRange){11, SIZE_MAX});
    rewind(out);
    size_t length = fread(actual, 1, sizeof actual - 1, out);
    actual[length] = '\0';
    EXPECT(strstr(actual, "Selection is clipped") != NULL);
    EXPECT(strstr(actual, " 42 [AB]") != NULL);
    EXPECT(strstr(actual, "000C  [CD][EF]") != NULL);
    EXPECT(strstr(actual, "[42]") == NULL);
    (void)fclose(out);
}

static void test_saved_budget(void)
{
    SavedPacketDetail result = {0};
    uint32_t failed = 17;
    const char *message;
    EXPECT(packet_detail_fetch_budget(0) == PACKET_DETAIL_RECORD_BYTES);
    EXPECT(packet_detail_fetch_budget(PACKET_DETAIL_SCAN_BYTES - 7u) == 7u);
    EXPECT(packet_detail_fetch_budget(PACKET_DETAIL_SCAN_BYTES) == 0u);
    EXPECT(packet_detail_fetch_budget(SIZE_MAX) == 0u);
    result.bytes_count = 42;
    message = packet_detail_load_saved(NULL, PACKET_DETAIL_RECORD_LIMIT + 1u, true, &result, &failed);
    EXPECT(message != NULL && strstr(message, "original saved record") != NULL);
    EXPECT(failed == 0 && result.bytes_count == 0 && result.detail.layer_count == 0);
}

static void test_every_nested_prefix(void)
{
    uint8_t frame[90] = {0};
    frame[12] = 0x81; /* VLAN */
    frame[16] = 0x86;
    frame[17] = 0xdd; /* IPv6 */
    frame[18] = 0x60;
    frame[23] = 32;
    frame[24] = 44; /* Fragment */
    frame[58] = 6; /* TCP after first fragment header */
    frame[61] = 1; /* More fragments */
    frame[78] = 0x60; /* 24-byte TCP header with four option bytes */
    for (size_t present = 0; present <= sizeof frame; ++present) {
        PacketDetail d = packet_detail_decode(frame, present, sizeof frame, 1);
        EXPECT(d.captured == present && d.original == sizeof frame);
        EXPECT(d.layer_count <= PACKET_DETAIL_MAX_LAYERS);
        EXPECT(d.field_count <= PACKET_DETAIL_MAX_FIELDS);
        EXPECT(d.note_count <= PACKET_DETAIL_MAX_NOTES);
        for (size_t index = 0; index < d.layer_count; ++index) {
            const DetailLayer *l = &d.layers[index];
            EXPECT(l->offset <= present);
            EXPECT(l->first_field <= d.field_count && l->field_count <= d.field_count - l->first_field);
        }
        for (size_t index = 0; index < d.field_count; ++index) {
            const DetailField *f = &d.fields[index];
            if (f->range.length != 0) {
                EXPECT(f->range.offset < present && f->range.length <= present - f->range.offset);
            } else {
                EXPECT(!f->complete);
            }
        }
        for (size_t index = 0; index < d.note_count; ++index) {
            EXPECT(d.notes[index].offset <= present);
        }
        if (present == sizeof frame) {
            EXPECT(d.layer_count == 5 && strcmp(d.layers[4].name, "TCP") == 0);
            EXPECT(d.fields[d.field_count - 1].range.length == 4 && d.note_count == 0);
        }
    }
}

int main(void)
{
    test_every_nested_prefix();
    test_saved_budget();
    test_hex_selection();
    test_safe_hex();
    test_render_snapshot();
    test_arp();
    test_icmp();
    test_tcp();
    test_udp();
    test_raw_formats();
    test_ipv6_fragments();
    test_ipv6_extensions();
    test_ipv6();
    test_ipv4_fragments();
    test_ipv4_lengths();
    test_ipv4();
    test_vlan();
    test_ranges();
    test_wire_values();
    test_ethernet();
    return failures != 0;
}
