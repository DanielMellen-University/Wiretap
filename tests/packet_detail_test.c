#include "packet_detail.h"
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


int main(void)
{
    test_ranges();
    test_wire_values();
    return failures != 0;
}
