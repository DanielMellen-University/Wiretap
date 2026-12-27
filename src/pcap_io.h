#ifndef WIRETAP_PCAP_IO_H
#define WIRETAP_PCAP_IO_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#define PCAP_LINKTYPE_ETHERNET 1u
#define PCAP_LINKTYPE_RAW 101u
#define PCAP_LINKTYPE_IPV4 228u
#define PCAP_DEFAULT_SNAPLEN 65535u

typedef struct {
    FILE *file;
    uint32_t snaplen;
    uint32_t linktype;
    uint64_t packets;
    bool failed;
} PcapWriter;

typedef struct {
    uint32_t seconds;
    uint32_t microseconds;
    uint32_t captured;
    uint32_t original;
    uint8_t *data;
} PcapPacket;

typedef struct {
    PcapPacket *packets;
    size_t count;
    uint32_t snaplen;
    uint32_t linktype;
    bool nanoseconds;
} PcapFile;

/* Creates path exclusively; an existing file is never replaced. */
const char *pcap_writer_open(PcapWriter *writer, const char *path, uint32_t snaplen, uint32_t linktype);
const char *pcap_writer_packet(PcapWriter *writer, uint32_t seconds, uint32_t microseconds,
                               uint32_t captured, uint32_t original, const uint8_t *data);
/* Flushes and closes. Removes the new file if any earlier write failed. */
const char *pcap_writer_close(PcapWriter *writer, const char *path);

/* Reads a whole classic PCAP into owned packets. Nanosecond fractions are kept as stored. */
const char *pcap_read_file(const char *path, PcapFile *out);
void pcap_file_free(PcapFile *file);

#endif
