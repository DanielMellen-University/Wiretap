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

int main(void)
{
    test_ranges();
    return failures != 0;
}
