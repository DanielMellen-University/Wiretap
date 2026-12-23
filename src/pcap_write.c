#include "pcap_write.h"

static void little32(uint8_t bytes[4], uint32_t value)
{
    bytes[0] = (uint8_t)value;
    bytes[1] = (uint8_t)(value >> 8);
    bytes[2] = (uint8_t)(value >> 16);
    bytes[3] = (uint8_t)(value >> 24);
}

bool pcap_can_export(const Capture *source)
{
    uint32_t linktype = source->linktype & UINT32_C(0xffff);
    if (source->snaplen == 0 || source->snaplen > PCAP_EXPORT_SNAPLEN ||
        (source->linktype & UINT32_C(0x0bff0000)) != 0) {
        return false; /* PCAP 2.4: reserved fields and R are zero. */
    }
    if ((source->linktype & UINT32_C(0xf0000000)) != 0 &&
        (source->linktype & UINT32_C(0x04000000)) == 0) {
        return false; /* FCS length is defined only when P is set. */
    }
    return linktype == 1u || linktype == 101u || linktype == 228u || linktype == 229u;
}

bool pcap_write_header(FILE *file, const Capture *source)
{
    uint8_t bytes[24] = {0};
    if (!pcap_can_export(source)) {
        return false;
    }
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
