#include "capture.h"
#include "pcap_io.h"
#include "pcap_session.h"

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int failures = 0;

#define CHECK(condition) do { \
    if (!(condition)) { \
        fprintf(stderr, "%s:%d: check failed: %s\n", __FILE__, __LINE__, #condition); \
        ++failures; \
    } \
} while (0)

static const uint8_t frame_a[] = {
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x06,
    0x00, 0x01, 0x08, 0x00, 0x06, 0x04, 0x00, 0x01
};
static const uint8_t frame_b[] = {
    0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x08, 0x00,
    0x45, 0x00, 0x00, 0x1c, 0x00, 0x00, 0x00, 0x00, 0x40, 0x11, 0x00, 0x00,
    192, 0, 2, 1, 198, 51, 100, 2, 0x9c, 0x40, 0x00, 0x35, 0x00, 0x08, 0x00, 0x00
};

static const char *dir = ".";

static void path_for(char *out, size_t size, const char *name)
{
    (void)snprintf(out, size, "%s/%s", dir, name);
}

static uint8_t *slurp(const char *path, size_t *size)
{
    FILE *file = fopen(path, "rb");
    uint8_t *data;
    long length;
    if (file == NULL) {
        return NULL;
    }
    (void)fseek(file, 0, SEEK_END);
    length = ftell(file);
    (void)fseek(file, 0, SEEK_SET);
    data = malloc(length > 0 ? (size_t)length : 1u);
    if (data != NULL && length > 0 && fread(data, 1, (size_t)length, file) != (size_t)length) {
        free(data);
        data = NULL;
    }
    (void)fclose(file);
    *size = length > 0 ? (size_t)length : 0u;
    return data;
}

static void test_header_bytes(void)
{
    char path[512];
    PcapWriter writer;
    uint8_t *bytes;
    size_t size = 0;
    static const uint8_t expected[24] = {
        0xd4, 0xc3, 0xb2, 0xa1, 0x02, 0x00, 0x04, 0x00, 0, 0, 0, 0, 0, 0, 0, 0,
        0xff, 0xff, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00
    };

    path_for(path, sizeof path, "pcap-io-header.pcap");
    (void)remove(path);
    CHECK(pcap_writer_open(&writer, path, PCAP_DEFAULT_SNAPLEN, PCAP_LINKTYPE_ETHERNET) == NULL);
    CHECK(pcap_writer_close(&writer, path) == NULL);
    bytes = slurp(path, &size);
    CHECK(bytes != NULL && size == 24);
    if (bytes != NULL && size == 24) {
        CHECK(memcmp(bytes, expected, sizeof expected) == 0);
    }
    free(bytes);
    (void)remove(path);
}

static void test_record_bytes(void)
{
    char path[512];
    PcapWriter writer;
    uint8_t *bytes;
    size_t size = 0;

    path_for(path, sizeof path, "pcap-io-record.pcap");
    (void)remove(path);
    CHECK(pcap_writer_open(&writer, path, PCAP_DEFAULT_SNAPLEN, PCAP_LINKTYPE_ETHERNET) == NULL);
    CHECK(pcap_writer_packet(&writer, 0x01020304u, 0x00050607u, (uint32_t)sizeof frame_a,
                             (uint32_t)sizeof frame_a + 5u, frame_a) == NULL);
    CHECK(writer.packets == 1);
    CHECK(pcap_writer_close(&writer, path) == NULL);
    bytes = slurp(path, &size);
    CHECK(bytes != NULL && size == 24 + 16 + sizeof frame_a);
    if (bytes != NULL && size == 24 + 16 + sizeof frame_a) {
        const uint8_t *record = bytes + 24;
        CHECK(record[0] == 0x04 && record[1] == 0x03 && record[2] == 0x02 && record[3] == 0x01);
        CHECK(record[4] == 0x07 && record[5] == 0x06 && record[6] == 0x05 && record[7] == 0x00);
        CHECK(record[8] == sizeof frame_a && record[9] == 0 && record[10] == 0 && record[11] == 0);
        CHECK(record[12] == sizeof frame_a + 5u && record[13] == 0);
        CHECK(memcmp(record + 16, frame_a, sizeof frame_a) == 0);
    }
    free(bytes);
    (void)remove(path);
}

static void test_round_trip(uint32_t linktype)
{
    char path[512];
    PcapWriter writer;
    PcapFile file;

    path_for(path, sizeof path, "pcap-io-roundtrip.pcap");
    (void)remove(path);
    CHECK(pcap_writer_open(&writer, path, PCAP_DEFAULT_SNAPLEN, linktype) == NULL);
    CHECK(pcap_writer_packet(&writer, 1700000000u, 123456u, (uint32_t)sizeof frame_a,
                             (uint32_t)sizeof frame_a, frame_a) == NULL);
    CHECK(pcap_writer_packet(&writer, 1700000001u, 0u, (uint32_t)sizeof frame_b,
                             (uint32_t)sizeof frame_b + 40u, frame_b) == NULL);
    CHECK(pcap_writer_packet(&writer, 1700000002u, 999999u, 0, 0, NULL) == NULL);
    CHECK(pcap_writer_close(&writer, path) == NULL);

    CHECK(pcap_read_file(path, &file) == NULL);
    CHECK(file.count == 3);
    CHECK(file.linktype == linktype);
    CHECK(file.snaplen == PCAP_DEFAULT_SNAPLEN);
    CHECK(!file.nanoseconds);
    if (file.count == 3) {
        CHECK(file.packets[0].seconds == 1700000000u && file.packets[0].microseconds == 123456u);
        CHECK(file.packets[0].captured == sizeof frame_a && file.packets[0].original == sizeof frame_a);
        CHECK(memcmp(file.packets[0].data, frame_a, sizeof frame_a) == 0);
        CHECK(file.packets[1].seconds == 1700000001u && file.packets[1].microseconds == 0u);
        CHECK(file.packets[1].captured == sizeof frame_b);
        CHECK(file.packets[1].original == sizeof frame_b + 40u);
        CHECK(memcmp(file.packets[1].data, frame_b, sizeof frame_b) == 0);
        CHECK(file.packets[2].seconds == 1700000002u && file.packets[2].microseconds == 999999u);
        CHECK(file.packets[2].captured == 0 && file.packets[2].original == 0);
    }
    pcap_file_free(&file);
    (void)remove(path);
}

static void test_writer_rejects_bad_records(void)
{
    char path[512];
    PcapWriter writer;

    path_for(path, sizeof path, "pcap-io-bad.pcap");
    (void)remove(path);
    CHECK(pcap_writer_open(&writer, path, 0, PCAP_LINKTYPE_ETHERNET) != NULL);
    CHECK(pcap_writer_open(&writer, path, 64, PCAP_LINKTYPE_ETHERNET) == NULL);
    CHECK(pcap_writer_packet(&writer, 1, 1000000u, 4, 4, frame_a) != NULL);
    CHECK(pcap_writer_packet(&writer, 1, 0, 10, 4, frame_a) != NULL);
    CHECK(pcap_writer_packet(&writer, 1, 0, 65, 65, frame_a) != NULL);
    CHECK(pcap_writer_close(&writer, path) == NULL);
    (void)remove(path);
}

static void test_no_clobber(void)
{
    char path[512];
    PcapWriter writer;
    PcapWriter second;
    const char *error;

    path_for(path, sizeof path, "pcap-io-exists.pcap");
    (void)remove(path);
    CHECK(pcap_writer_open(&writer, path, PCAP_DEFAULT_SNAPLEN, PCAP_LINKTYPE_ETHERNET) == NULL);
    CHECK(pcap_writer_close(&writer, path) == NULL);
    error = pcap_writer_open(&second, path, PCAP_DEFAULT_SNAPLEN, PCAP_LINKTYPE_ETHERNET);
    CHECK(error != NULL);
    (void)remove(path);
}

/* Writes a fixture for the Python tshark check: argv[2] path, argv[3] link type. */
int main(int argc, char **argv)
{
    if (argc == 2) {
        dir = argv[1];
    }
    test_header_bytes();
    test_record_bytes();
    test_round_trip(PCAP_LINKTYPE_ETHERNET);
    test_round_trip(PCAP_LINKTYPE_IPV4);
    test_round_trip(PCAP_LINKTYPE_RAW);
    test_writer_rejects_bad_records();
    test_no_clobber();
    if (failures != 0) {
        fprintf(stderr, "%d pcap I/O checks failed\n", failures);
        return 1;
    }
    puts("pcap I/O checks passed");
    return 0;
}
