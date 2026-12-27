#define _POSIX_C_SOURCE 200809L
#include "pcap_io.h"
#include "capture.h"

#include <errno.h>
#include <fcntl.h>
#include <stdlib.h>
#include <string.h>
#include <sys/types.h>
#if defined(_WIN32)
#include <io.h>
#include <sys/stat.h>
#else
#include <unistd.h>
#endif

static void put16(uint8_t *out, uint16_t value)
{
    out[0] = (uint8_t)(value & 0xffu);
    out[1] = (uint8_t)(value >> 8);
}

static void put32(uint8_t *out, uint32_t value)
{
    out[0] = (uint8_t)(value & 0xffu);
    out[1] = (uint8_t)((value >> 8) & 0xffu);
    out[2] = (uint8_t)((value >> 16) & 0xffu);
    out[3] = (uint8_t)(value >> 24);
}

static FILE *create_exclusive(const char *path)
{
    int fd;
#if defined(_WIN32)
    fd = _open(path, _O_WRONLY | _O_CREAT | _O_EXCL | _O_BINARY, _S_IREAD | _S_IWRITE);
    if (fd < 0) {
        return NULL;
    }
    return _fdopen(fd, "wb");
#else
    fd = open(path, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC, 0600);
    if (fd < 0) {
        return NULL;
    }
    return fdopen(fd, "wb");
#endif
}

const char *pcap_writer_open(PcapWriter *writer, const char *path, uint32_t snaplen, uint32_t linktype)
{
    uint8_t header[24];

    memset(writer, 0, sizeof *writer);
    if (snaplen == 0) {
        return "Cannot write a PCAP file with a zero snapshot length.";
    }
    writer->file = create_exclusive(path);
    if (writer->file == NULL) {
        return errno == EEXIST ? "The destination already exists. Choose a new file name." :
            "Cannot create the destination PCAP file. Check the folder and permissions.";
    }
    writer->snaplen = snaplen;
    writer->linktype = linktype;
    /* Little-endian classic PCAP: magic 0xa1b2c3d4 stored as d4 c3 b2 a1. */
    header[0] = 0xd4;
    header[1] = 0xc3;
    header[2] = 0xb2;
    header[3] = 0xa1;
    put16(header + 4, 2);
    put16(header + 6, 4);
    put32(header + 8, 0);
    put32(header + 12, 0);
    put32(header + 16, snaplen);
    put32(header + 20, linktype);
    if (fwrite(header, 1, sizeof header, writer->file) != sizeof header) {
        writer->failed = true;
        (void)pcap_writer_close(writer, path);
        return "Cannot write the PCAP file header.";
    }
    return NULL;
}

const char *pcap_writer_packet(PcapWriter *writer, uint32_t seconds, uint32_t microseconds,
                               uint32_t captured, uint32_t original, const uint8_t *data)
{
    uint8_t header[16];

    if (writer->file == NULL || writer->failed) {
        return "The PCAP file is not open for writing.";
    }
    if (microseconds >= 1000000u) {
        return "Invalid fractional packet timestamp.";
    }
    if (captured > original || captured > writer->snaplen) {
        return "Invalid packet lengths for the PCAP snapshot length.";
    }
    put32(header, seconds);
    put32(header + 4, microseconds);
    put32(header + 8, captured);
    put32(header + 12, original);
    if (fwrite(header, 1, sizeof header, writer->file) != sizeof header ||
        (captured != 0 && fwrite(data, 1, captured, writer->file) != captured)) {
        writer->failed = true;
        return "Cannot write packet bytes to the PCAP file.";
    }
    ++writer->packets;
    return NULL;
}

const char *pcap_writer_close(PcapWriter *writer, const char *path)
{
    const char *error = NULL;

    if (writer->file != NULL) {
        if (fflush(writer->file) != 0) {
            writer->failed = true;
        }
        if (fclose(writer->file) != 0) {
            writer->failed = true;
        }
        writer->file = NULL;
    }
    if (writer->failed) {
        (void)remove(path);
        error = "Writing the PCAP file failed; the incomplete file was removed.";
    }
    return error;
}

const char *pcap_read_file(const char *path, PcapFile *out)
{
    Capture capture;
    Record record;
    CaptureNext next;
    const char *error = capture_open(&capture, path);

    memset(out, 0, sizeof *out);
    if (error != NULL) {
        return error;
    }
    out->snaplen = capture.snaplen;
    out->linktype = capture.linktype;
    out->nanoseconds = capture.nanoseconds;
    while ((next = capture_next(&capture, &record, &error)) == CAPTURE_NEXT_OK) {
        PcapPacket *grown = realloc(out->packets, (out->count + 1u) * sizeof *grown);
        PcapPacket *slot;
        if (grown == NULL) {
            error = "Not enough memory to load this capture.";
            break;
        }
        out->packets = grown;
        slot = &out->packets[out->count];
        memset(slot, 0, sizeof *slot);
        slot->data = malloc(record.captured != 0 ? record.captured : 1u);
        if (slot->data == NULL) {
            error = "Not enough memory to load this capture.";
            break;
        }
        if (record.captured != 0) {
            memcpy(slot->data, record.data, record.captured);
        }
        slot->seconds = record.seconds;
        slot->microseconds = record.fraction;
        slot->captured = record.captured;
        slot->original = record.original;
        ++out->count;
    }
    capture_close(&capture);
    if (next == CAPTURE_NEXT_ERROR || error != NULL) {
        pcap_file_free(out);
        return error != NULL ? error : "Cannot read the capture file.";
    }
    return NULL;
}

void pcap_file_free(PcapFile *file)
{
    for (size_t index = 0; index < file->count; ++index) {
        free(file->packets[index].data);
    }
    free(file->packets);
    memset(file, 0, sizeof *file);
}
