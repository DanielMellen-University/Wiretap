#include "pcap_write.h"

static void little32(uint8_t bytes[4], uint32_t value)
{
    bytes[0] = (uint8_t)value;
    bytes[1] = (uint8_t)(value >> 8);
    bytes[2] = (uint8_t)(value >> 16);
    bytes[3] = (uint8_t)(value >> 24);
}

bool pcap_write_header(FILE *file, const Capture *source)
{
    uint8_t bytes[24] = {0};
    little32(bytes, source->nanoseconds ? UINT32_C(0xa1b23c4d) : UINT32_C(0xa1b2c3d4));
    bytes[4] = 2;
    bytes[6] = 4;
    little32(bytes + 16, source->snaplen);
    little32(bytes + 20, source->linktype);
    return fwrite(bytes, 1, sizeof bytes, file) == sizeof bytes;
}

bool pcap_write_record(FILE *file, const Record *record)
{
    uint8_t bytes[16];
    little32(bytes, record->seconds);
    little32(bytes + 4, record->fraction);
    little32(bytes + 8, record->captured);
    little32(bytes + 12, record->original);
    return fwrite(bytes, 1, sizeof bytes, file) == sizeof bytes &&
        (record->captured == 0 || fwrite(record->data, 1, record->captured, file) == record->captured);
}
