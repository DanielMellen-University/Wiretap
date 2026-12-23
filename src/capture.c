#include "capture.h"
#include <string.h>

static uint16_t read16(const uint8_t *bytes, bool little)
{
    if (little) {
        return (uint16_t)((uint16_t)bytes[0] | (uint16_t)(bytes[1] << 8));
    }
    return (uint16_t)((uint16_t)(bytes[0] << 8) | (uint16_t)bytes[1]);
}

static uint32_t read32(const uint8_t *bytes, bool little)
{
    if (little) {
        return (uint32_t)bytes[0] | ((uint32_t)bytes[1] << 8) |
            ((uint32_t)bytes[2] << 16) | ((uint32_t)bytes[3] << 24);
    }
    return ((uint32_t)bytes[0] << 24) | ((uint32_t)bytes[1] << 16) |
        ((uint32_t)bytes[2] << 8) | (uint32_t)bytes[3];
}

static const char *read_header(Capture *capture)
{
    static const struct {
        uint8_t bytes[4];
        bool little_endian;
        bool nanoseconds;
    } magics[] = {
        {{0xd4, 0xc3, 0xb2, 0xa1}, true, false},
        {{0xa1, 0xb2, 0xc3, 0xd4}, false, false},
        {{0x4d, 0x3c, 0xb2, 0xa1}, true, true},
        {{0xa1, 0xb2, 0x3c, 0x4d}, false, true},
    };
    uint8_t header[24];
    size_t index;

    if (fread(header, 1, sizeof header, capture->file) != sizeof header) {
        return ferror(capture->file) ? "Cannot read capture header." :
            "Incomplete PCAP file header (expected 24 bytes).";
    }
    for (index = 0; index < sizeof magics / sizeof magics[0]; ++index) {
        if (memcmp(header, magics[index].bytes, sizeof magics[index].bytes) == 0) {
            break;
        }
    }
    if (index == sizeof magics / sizeof magics[0]) {
        return "Not a classic PCAP file. PCAPNG is not supported yet.";
    }
    capture->little_endian = magics[index].little_endian;
    capture->nanoseconds = magics[index].nanoseconds;
    if (read16(header + 4, capture->little_endian) != 2 ||
        read16(header + 6, capture->little_endian) != 4) {
        return "Unsupported PCAP version (expected 2.4).";
    }
    capture->snaplen = read32(header + 16, capture->little_endian);
    capture->linktype = read32(header + 20, capture->little_endian);
    if (capture->snaplen == 0) {
        return "Invalid PCAP capture length limit (zero).";
    }
    return NULL;
}

const char *capture_open(Capture *capture, const char *path)
{
    const char *error;

    memset(capture, 0, sizeof *capture);
    capture->file = fopen(path, "rb");
    if (capture->file == NULL) {
        return "Cannot open capture file. Check the path and file permissions.";
    }
    error = read_header(capture);
    if (error != NULL) {
        capture_close(capture);
    }
    return error;
}

void capture_close(Capture *capture)
{
    if (capture->file != NULL) {
        (void)fclose(capture->file);
        capture->file = NULL;
    }
}
