#include "packet_detail.h"

DetailRange packet_detail_range(size_t offset, size_t width, size_t captured)
{
    DetailRange range = {offset, 0};
    if (offset < captured) {
        size_t available = captured - offset;
        range.length = width < available ? width : available;
    }
    return range;
}

PacketDetail packet_detail_decode(const uint8_t *data, size_t captured,
                                  size_t original, uint32_t linktype)
{
    PacketDetail detail = {0};
    (void)data;
    detail.captured = captured;
    detail.original = original;
    detail.linktype = linktype;
    return detail;
}

bool packet_detail_read_uint(const uint8_t *data, size_t captured, size_t offset,
                             size_t width, uint32_t *value)
{
    uint32_t result = 0;
    if (data == NULL || value == NULL || width == 0 || width > 4 ||
        packet_detail_range(offset, width, captured).length != width) {
        return false;
    }
    for (size_t index = 0; index < width; ++index) {
        result = (result << 8) | data[offset + index];
    }
    *value = result;
    return true;
}
