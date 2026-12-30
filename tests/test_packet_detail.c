#include "packet_detail_render.h"
#include "packet_detail_view.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(condition) do { if (!(condition)) { fprintf(stderr, "check failed at line %d: %s\n", __LINE__, #condition); ++failures; } } while (0)

static char *slurp(FILE *out)
{
    long size = ftell(out);
    char *text;
    rewind(out);
    text = malloc((size_t)size + 1u);
    if (text != NULL) {
        size_t got = fread(text, 1, (size_t)size, out);
        text[got] = '\0';
    }
    fclose(out);
    return text;
}

static char *render(const uint8_t *data, size_t captured, size_t original, uint32_t linktype, size_t field)
{
    PacketDetail detail = packet_detail_decode(data, captured, original, linktype);
    DetailRenderOptions options;
    FILE *out = tmpfile();
    options.number = 1;
    options.selected_field = field;
    options.ansi = false;
    options.max_byte_lines = 0;
    options.width = 0;
    if (out == NULL) {
        return NULL;
    }
    packet_detail_render(out, &detail, &options);
    return slurp(out);
}

static void expect_contains(const char *text, const char *needle)
{
    if (text == NULL || strstr(text, needle) == NULL) {
        fprintf(stderr, "missing: %s\n--- output ---\n%s\n", needle, text != NULL ? text : "(null)");
        ++failures;
    }
}

static void expect_missing(const char *text, const char *needle)
{
    if (text != NULL && strstr(text, needle) != NULL) {
        fprintf(stderr, "unexpected: %s\n--- output ---\n%s\n", needle, text);
        ++failures;
    }
}

static const uint8_t tcp_syn[] = {
    0x00,0x11,0x22,0x33,0x44,0x55, 0x66,0x77,0x88,0x99,0xaa,0xbb, 0x08,0x00,
    0x45,0x00,0x00,0x28, 0x1c,0x46,0x40,0x00, 0x40,0x06, 0xb1,0xe6, 192,168,0,1, 192,168,0,2,
    0x30,0x39,0x00,0x50, 0,0,0,1, 0,0,0,0, 0x50,0x02, 0x20,0x00, 0,0, 0,0
};

static const uint8_t vlan_udp[] = {
    0x00,0x11,0x22,0x33,0x44,0x55, 0x66,0x77,0x88,0x99,0xaa,0xbb, 0x81,0x00, 0x20,0x2a, 0x08,0x00,
    0x45,0x00,0x00,0x1c, 0x00,0x01,0x00,0x00, 0x40,0x11, 0,0, 10,0,0,1, 10,0,0,2,
    0x00,0x35,0x14,0xe9, 0x00,0x08, 0,0
};

static void test_tcp(void)
{
    char *text = render(tcp_syn, sizeof tcp_syn, sizeof tcp_syn, 1, 0);
    PacketDetail detail = packet_detail_decode(tcp_syn, sizeof tcp_syn, sizeof tcp_syn, 1);
    CHECK(detail.layer_count == 3);
    CHECK(detail.field_count == 23);
    CHECK(!detail.truncated);
    expect_contains(text, "Ethernet (bytes 0-13)");
    expect_contains(text, "Destination MAC: 00:11:22:33:44:55  [bytes 0-5]");
    expect_contains(text, "Internet Protocol version 4 (IPv4) (bytes 14-33)");
    expect_contains(text, "Source address: 192.168.0.1  [bytes 26-29]");
    expect_contains(text, "Transmission Control Protocol (TCP) (bytes 34-53)");
    expect_contains(text, "Flags: 0x02 [SYN]");
    expect_contains(text, "Complete: all bytes");
    free(text);
}

static void test_highlight(void)
{
    char *text = render(tcp_syn, sizeof tcp_syn, sizeof tcp_syn, 1, 1);
    expect_contains(text, "[00 11 22 33 44 55]66");
    expect_contains(text, "|[..\"3DU]fw");
    expect_contains(text, " > 1 Destination MAC");
    free(text);
    text = render(tcp_syn, sizeof tcp_syn, sizeof tcp_syn, 1, 23);
    expect_contains(text, "[00 00]");
    expect_contains(text, "Selected field 23: Urgent pointer");
    free(text);
    text = render(tcp_syn, sizeof tcp_syn, sizeof tcp_syn, 1, 13);
    expect_contains(text, "e6[c0 a8 00 01]c0");
    free(text);
}

static void test_truncated(void)
{
    char *text = render(tcp_syn, 40, sizeof tcp_syn, 1, 17);
    expect_contains(text, "Captured 40 bytes, wire length 54 bytes");
    expect_contains(text, "Truncated: capture cut after 40 bytes; 40 of 54 bytes on the wire were saved.");
    expect_contains(text, "Sequence number: partial: 00 00  [bytes 38-39 (cut, 2 of 4)]");
    expect_contains(text, "capture cut here: 40 bytes captured, 54 bytes on the wire, 14 bytes missing");
    expect_contains(text, "50[00 00]");
    expect_missing(text, "Header length: 20 bytes");
    free(text);
    text = render(tcp_syn, 9, sizeof tcp_syn, 1, 2);
    expect_contains(text, "Source MAC: partial: 66 77 88  [bytes 6-8 (cut, 3 of 6)]");
    free(text);
}

static void test_vlan(void)
{
    char *text = render(vlan_udp, sizeof vlan_udp, sizeof vlan_udp, 1, 0);
    PacketDetail detail = packet_detail_decode(vlan_udp, sizeof vlan_udp, sizeof vlan_udp, 1);
    CHECK(detail.layer_count == 4);
    expect_contains(text, "VLAN tag (bytes 14-17)");
    expect_contains(text, "Tag control: VLAN 42, priority 1");
    expect_contains(text, "User Datagram Protocol (UDP)");
    expect_contains(text, "Destination port: 5353 (0x14e9)");
    free(text);
}

static void test_every_prefix(void)
{
    for (size_t length = 0; length <= sizeof tcp_syn; ++length) {
        PacketDetail detail = packet_detail_decode(tcp_syn, length, sizeof tcp_syn, 1);
        for (size_t i = 0; i < detail.field_count; ++i) {
            const DetailField *field = &detail.fields[i];
            CHECK(field->offset < length);
            CHECK(field->offset + field->length <= length);
            CHECK(field->length <= field->width);
            CHECK(field->explanation != NULL && field->explanation[0] != '\0');
        }
        for (size_t field = 0; field <= detail.field_count; ++field) {
            char *text = render(tcp_syn, length, sizeof tcp_syn, 1, field);
            CHECK(text != NULL);
            free(text);
        }
    }
}

static void test_raw_and_unknown(void)
{
    char *text = render(tcp_syn + 14, sizeof tcp_syn - 14, sizeof tcp_syn - 14, 228, 0);
    expect_contains(text, "Internet Protocol version 4 (IPv4) (bytes 0-19)");
    expect_missing(text, "Ethernet");
    free(text);
    text = render(tcp_syn, sizeof tcp_syn, sizeof tcp_syn, 147, 0);
    expect_contains(text, "unsupported link type");
    free(text);
}

static void test_view_keys(void)
{
    DetailCapture capture;
    DetailView view;
    DetailPacket packets[2];
    FILE *out;
    char *text;
    packets[0].data = (uint8_t *)tcp_syn;
    packets[0].captured = sizeof tcp_syn;
    packets[0].original = sizeof tcp_syn;
    packets[1].data = (uint8_t *)vlan_udp;
    packets[1].captured = sizeof vlan_udp;
    packets[1].original = sizeof vlan_udp;
    capture.packets = packets;
    capture.count = 2;
    capture.linktype = 1;
    capture.limited = false;
    detail_view_init(&view, &capture, 0, 0);
    CHECK(detail_view_key(&view, KEY_DOWN, 0));
    CHECK(view.field == 1);
    CHECK(detail_view_key(&view, KEY_DOWN, 0));
    CHECK(view.field == 2);
    CHECK(detail_view_key(&view, KEY_UP, 0));
    CHECK(view.field == 1);
    CHECK(detail_view_key(&view, KEY_SPACE, 0));
    CHECK(view.packet == 1);
    CHECK(detail_view_key(&view, KEY_TEXT, 'p'));
    CHECK(view.packet == 0);
    out = tmpfile();
    CHECK(out != NULL);
    if (out == NULL) {
        return;
    }
    detail_view_draw(out, &view, false);
    text = slurp(out);
    expect_contains(text, "Packet detail view | packet 1 of 2");
    expect_contains(text, " > 1 Destination MAC");
    expect_contains(text, "[00 11 22 33 44 55]");
    free(text);
    CHECK(detail_view_key(&view, KEY_TEXT, 'n'));
    CHECK(view.packet == 1);
    out = tmpfile();
    if (out != NULL) {
        detail_view_draw(out, &view, false);
        text = slurp(out);
        expect_contains(text, "Packet detail view | packet 2 of 2");
        expect_contains(text, "VLAN tag");
        free(text);
    }
    /* Help overlay is modal: hidden keys change nothing. */
    CHECK(detail_view_key(&view, KEY_HELP, 0));
    CHECK(view.help_visible);
    {
        size_t packet_before = view.packet;
        size_t field_before = view.field;
        size_t scroll_before = view.scroll;
        CHECK(!detail_view_key(&view, KEY_DOWN, 0));
        CHECK(!detail_view_key(&view, KEY_UP, 0));
        CHECK(!detail_view_key(&view, KEY_SPACE, 0));
        CHECK(!detail_view_key(&view, KEY_ENTER, 0));
        CHECK(!detail_view_key(&view, KEY_TEXT, 'n'));
        CHECK(!detail_view_key(&view, KEY_TEXT, 'p'));
        CHECK(!detail_view_key(&view, KEY_TEXT, 'j'));
        CHECK(!detail_view_key(&view, KEY_TEXT, ']'));
        CHECK(view.packet == packet_before);
        CHECK(view.field == field_before);
        CHECK(view.scroll == scroll_before);
        CHECK(!view.quit);
    }
    CHECK(detail_view_key(&view, KEY_ESCAPE, 0));
    CHECK(!view.help_visible);
    CHECK(detail_view_key(&view, KEY_DOWN, 0) || view.field != 0);
    (void)detail_view_key(&view, KEY_QUIT, 0);
    CHECK(view.quit);
}

static void test_empty_view_quit(void)
{
    DetailCapture capture = {0};
    DetailView view;
    TerminalKeys keys = {0};
    detail_view_init(&view, &capture, 0, 0);
    TerminalKey key = terminal_feed(&keys, 'N');
    CHECK(!detail_view_key(&view, key, keys.character));
    CHECK(!view.quit);
    key = terminal_feed(&keys, 4);
    CHECK(!detail_view_key(&view, key, keys.character));
    CHECK(view.quit);
}

static char *render_hex(const uint8_t *data, size_t length, size_t field_start,
                        size_t field_length, unsigned width, bool ansi, size_t max_lines)
{
    PacketDetail detail = {0};
    DetailRenderOptions options = {0};
    detail.data = data;
    detail.captured = length;
    detail.original = length;
    if (field_length != 0) {
        detail.field_count = 1;
        detail.fields[0].offset = field_start;
        detail.fields[0].length = field_length;
        options.selected_field = 1;
    }
    options.width = width;
    options.ansi = ansi;
    options.max_byte_lines = max_lines;
    FILE *out = tmpfile();
    if (out == NULL) {
        return NULL;
    }
    packet_detail_render_hex(out, &detail, &options);
    return slurp(out);
}

static void expect_line_width(const char *text, size_t width)
{
    size_t column = 0;
    CHECK(text != NULL);
    if (text == NULL) {
        return;
    }
    for (const char *at = text; *at != '\0'; ++at) {
        if (strncmp(at, "\033[7m", 4) == 0 || strncmp(at, "\033[0m", 4) == 0) {
            at += 3; /* The renderer's zero-width reverse-video sequences. */
        } else if (*at == '\n') {
            column = 0;
        } else if (++column > width) {
            fprintf(stderr, "visible column %zu exceeds width %zu\n", column, width);
            ++failures;
            return;
        }
    }
}

static void test_plain_hex_width(void)
{
    const uint8_t bytes[] = {0x41, 0x42, 0x43, 0x44, 0x45};
    for (unsigned width = 20; width <= 25; ++width) {
        char *text = render_hex(bytes, sizeof bytes, 0, 0, width, false, 0);
        expect_line_width(text, width);
        expect_contains(text, "0000   41 42");
        expect_contains(text, "45");
        free(text);
    }
}

static void test_large_hex_offsets(void)
{
    const size_t length = 0x10004u;
    uint8_t *bytes = malloc(length);
    CHECK(bytes != NULL);
    if (bytes == NULL) {
        return;
    }
    memset(bytes, 'X', length);
    bytes[length - 1u] = 'Z';
    /* At 22 columns the width of a fourth offset digit versus a fifth
       actually changes the number of slots on either side of the boundary. */
    char *text = render_hex(bytes, length, 0, 0, 22, false, 0);
    expect_line_width(text, 22);
    expect_contains(text, "0000   58 58 58");
    expect_contains(text, "10002   58 5a");
    free(text);
    free(bytes);
}

static void test_selected_hex_width(void)
{
    const uint8_t bytes[] = {0x41, 0x42, 0x43, 0x44, 0x45, 0x46, 0x47};
    for (unsigned width = 20; width <= 25; ++width) {
        char *text = render_hex(bytes, sizeof bytes, 1, 3, width, false, 0);
        expect_line_width(text, width);
        expect_contains(text, "[42");
        expect_contains(text, "44]");
        expect_contains(text, "[B");
        expect_contains(text, "D]");
        expect_contains(text, "47");
        free(text);
    }
}

static char *render_view_at_width(const DetailCapture *capture, unsigned width, bool help)
{
    DetailView view;
    FILE *out = tmpfile();
    if (out == NULL) {
        return NULL;
    }
    detail_view_init(&view, capture, 0, 0);
    view.help_visible = help;
    detail_view_draw_width(out, &view, false, width);
    return slurp(out);
}

static void test_empty_notice_width(void)
{
    DetailCapture capture = {0};
    for (unsigned width = 20; width <= 25; ++width) {
        char *text = render_view_at_width(&capture, width, false);
        expect_line_width(text, width);
        expect_contains(text, "This capture");
        expect_contains(text, "packets.");
        free(text);
    }
    char *plain = render_view_at_width(&capture, 0, false);
    expect_contains(plain, "This capture contains no packets.\n");
    free(plain);
}

static void test_limited_notice_width(void)
{
    DetailPacket packet = {(uint8_t *)tcp_syn, sizeof tcp_syn, sizeof tcp_syn};
    DetailCapture capture = {&packet, 1, 1, true};
    for (unsigned width = 20; width <= 25; ++width) {
        char *text = render_view_at_width(&capture, width, false);
        expect_line_width(text, width);
        expect_contains(text, "Note: only the");
        expect_contains(text, "loaded.");
        free(text);
    }
    char *plain = render_view_at_width(&capture, 0, false);
    expect_contains(plain, "Note: only the first part of this capture was loaded.\n");
    free(plain);
}

static void test_byte_dump_notices(void)
{
    const uint8_t bytes[] = {0x41, 0x42, 0x43, 0x44, 0x45};
    char *empty = render_hex(bytes, 0, 0, 0, 20, false, 0);
    expect_line_width(empty, 20);
    expect_contains(empty, "(no bytes captured)");
    free(empty);
    char *limited = render_hex(bytes, sizeof bytes, 0, 0, 20, false, 1);
    expect_line_width(limited, 20);
    expect_contains(limited, "... 3 more bytes");
    expect_contains(limited, "not\n  shown");
    expect_missing(limited, "0002");
    free(limited);
}

static void test_ansi_selected_tail(void)
{
    const uint8_t bytes[] = {0x41, 0x42, 0x43, 0x44, 0x45};
    for (unsigned width = 20; width <= 25; ++width) {
        char *text = render_hex(bytes, sizeof bytes, 4, 1, width, true, 0);
        expect_line_width(text, width);
        expect_contains(text, "[\033[7m45\033[0m]");
        expect_contains(text, "[\033[7mE\033[0m]");
        expect_missing(text, "\033[7m44");
        free(text);
    }
}

static void test_narrow_width(void)
{
    DetailCapture capture;
    DetailView view;
    DetailPacket packets[1];
    FILE *out;
    char *text;
    size_t column = 0;
    const char *bar;
    packets[0].data = (uint8_t *)tcp_syn;
    packets[0].captured = sizeof tcp_syn;
    packets[0].original = sizeof tcp_syn;
    capture.packets = packets;
    capture.count = 1;
    capture.linktype = 1;
    capture.limited = false;
    detail_view_init(&view, &capture, 0, 1);
    out = tmpfile();
    CHECK(out != NULL);
    if (out == NULL) {
        return;
    }
    detail_view_draw_width(out, &view, false, 38);
    text = slurp(out);
    for (size_t i = 0; text[i] != '\0'; ++i) {
        if (text[i] == '\n') {
            column = 0;
        } else {
            ++column;
            CHECK(column <= 38);
        }
    }
    /* Key bar is the last line, fitted to the narrow width. */
    bar = strstr(text, "Up/Down select field");
    CHECK(bar != NULL);
    CHECK(strchr(bar, '\n') != NULL);
    CHECK(strchr(bar, '\n')[1] == '\0');
    expect_contains(text, "Raw bytes");
    free(text);
    /* Help overlay at narrow width also fits, bar last. */
    view.help_visible = true;
    out = tmpfile();
    CHECK(out != NULL);
    if (out == NULL) {
        return;
    }
    detail_view_draw_width(out, &view, false, 40);
    text = slurp(out);
    column = 0;
    for (size_t i = 0; text[i] != '\0'; ++i) {
        if (text[i] == '\n') {
            column = 0;
        } else {
            ++column;
            CHECK(column <= 40);
        }
    }
    expect_contains(text, "Wiretap help");
    free(text);
}

int main(void)
{
    test_tcp();
    test_highlight();
    test_truncated();
    test_vlan();
    test_every_prefix();
    test_raw_and_unknown();
    test_view_keys();
    test_narrow_width();
    test_empty_view_quit();
    test_plain_hex_width();
    test_large_hex_offsets();
    test_selected_hex_width();
    test_empty_notice_width();
    test_limited_notice_width();
    test_byte_dump_notices();
    test_ansi_selected_tail();
    if (failures != 0) {
        fprintf(stderr, "%d packet detail checks failed\n", failures);
        return 1;
    }
    puts("packet detail checks passed");
    return 0;
}
