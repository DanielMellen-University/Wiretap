#define _POSIX_C_SOURCE 200809L
#include "capture.h"
#include <stdlib.h>
#include <string.h>
#include <fcntl.h>
#include <sys/types.h>
#include <sys/stat.h>
#if defined(_WIN32)
#include <io.h>
#else
#include <unistd.h>
#endif

#define MAX_CAPTURE_BYTES (16u * 1024u * 1024u)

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

const char *capture_open_saved(Capture *capture, const char *path)
{
    FILE *file;
    memset(capture, 0, sizeof *capture);
#if defined(_WIN32)
    struct __stat64 info;
    int fd;
    if (_stat64(path, &info) != 0 || (info.st_mode & _S_IFMT) != _S_IFREG) {
        return "Choose an existing regular saved PCAP file.";
    }
    fd = _open(path, _O_RDONLY | _O_BINARY | _O_NOINHERIT);
    if (fd < 0) {
        return "Cannot open saved PCAP file. Check the path and permissions.";
    }
    if (_fstat64(fd, &info) != 0 || (info.st_mode & _S_IFMT) != _S_IFREG) {
        (void)_close(fd);
        return "Choose an existing regular saved PCAP file.";
    }
    file = _fdopen(fd, "rb");
    if (file == NULL) {
        (void)_close(fd);
    }
#else
    struct stat info;
    /* A path that becomes a FIFO between selection and open must not block. */
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) {
        return "Cannot open saved PCAP file. Check the path and permissions.";
    }
    if (fstat(fd, &info) != 0 || !S_ISREG(info.st_mode)) {
        (void)close(fd);
        return "Choose an existing regular saved PCAP file.";
    }
    file = fdopen(fd, "rb");
    if (file == NULL) {
        (void)close(fd);
    }
#endif
    return capture_open_stream(capture, file);
}

const char *capture_open_stream(Capture *capture, FILE *file)
{
    const char *error;
    memset(capture, 0, sizeof *capture);
    if (file == NULL) {
        return "Cannot read the saved PCAP file.";
    }
    capture->file = file;
    /* The capped reader may stop after a header. Do not read ahead into its body. */
    if (setvbuf(capture->file, NULL, _IONBF, 0) != 0) {
        capture_close(capture);
        return "Cannot limit read-ahead for the saved PCAP file.";
    }
    error = read_header(capture);
    if (error != NULL) {
        capture_close(capture);
    }
    return error;
}

const char *capture_reset(Capture *capture)
{
    if (fseek(capture->file, 0L, SEEK_SET) != 0) {
        return "Cannot rewind the saved PCAP file.";
    }
    clearerr(capture->file);
    return read_header(capture);
}

void capture_discard_bytes(Capture *capture)
{
    free(capture->buffer);
    capture->buffer = NULL;
    capture->buffer_size = 0;
}

void capture_close(Capture *capture)
{
    capture_discard_bytes(capture);
    if (capture->file != NULL) {
        (void)fclose(capture->file);
        capture->file = NULL;
    }
}

CaptureNext capture_next_bounded(Capture *capture, Record *record, const char **error, uint32_t byte_budget)
{
    uint8_t header[16];
    size_t count = fread(header, 1, sizeof header, capture->file);

    if (count != sizeof header) {
        if (count == 0 && feof(capture->file) && !ferror(capture->file)) {
            return CAPTURE_NEXT_END;
        }
        *error = ferror(capture->file) ? "Cannot read packet header." :
            "Incomplete packet header (expected 16 bytes).";
        return CAPTURE_NEXT_ERROR;
    }
    record->seconds = read32(header, capture->little_endian);
    record->fraction = read32(header + 4, capture->little_endian);
    if (record->fraction >= (capture->nanoseconds ? 1000000000u : 1000000u)) {
        *error = "Invalid fractional packet timestamp.";
        return CAPTURE_NEXT_ERROR;
    }
    record->captured = read32(header + 8, capture->little_endian);
    record->original = read32(header + 12, capture->little_endian);
    if (record->captured > capture->snaplen || record->captured > record->original) {
        *error = "Invalid packet lengths: captured length exceeds snapshot or original length.";
        return CAPTURE_NEXT_ERROR;
    }
    if (record->captured > byte_budget) {
        return CAPTURE_NEXT_LIMIT;
    }
    if (record->captured > MAX_CAPTURE_BYTES) {
        *error = "Packet exceeds Wiretap's 16 MiB per-packet limit.";
        return CAPTURE_NEXT_ERROR;
    }
    if ((size_t)record->captured > capture->buffer_size) {
        uint8_t *buffer = realloc(capture->buffer, (size_t)record->captured);
        if (buffer == NULL) {
            *error = "Not enough memory to read this packet.";
            return CAPTURE_NEXT_ERROR;
        }
        capture->buffer = buffer;
        capture->buffer_size = (size_t)record->captured;
    }
    if (record->captured != 0 && fread(capture->buffer, 1,
            (size_t)record->captured, capture->file) != (size_t)record->captured) {
        *error = ferror(capture->file) ? "Cannot read packet bytes." :
            "Incomplete packet bytes (file ended inside a packet).";
        return CAPTURE_NEXT_ERROR;
    }
    record->data = capture->buffer;
    return CAPTURE_NEXT_OK;
}

CaptureNext capture_next(Capture *capture, Record *record, const char **error)
{
    return capture_next_bounded(capture, record, error, UINT32_MAX);
}
