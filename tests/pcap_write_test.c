#include "pcap_write.h"

#include <stdlib.h>
#include <string.h>

static void check(int condition)
{
    if (!condition) {
        fputs("PCAP writer assertion failed.\n", stderr);
        exit(1);
    }
}

static const char fixture[] = "wiretap-pcap-writer-test.pcap";

static FILE *open_fixture(void)
{
    FILE *file = fopen(fixture, "w+bx");
    check(file != NULL);
    return file;
}

static void close_fixture(FILE *file)
{
    check(fclose(file) == 0);
    check(remove(fixture) == 0);
}

static void expect_header(bool nanos, uint32_t snaplen, uint32_t linktype, const uint8_t expected[24])
{
    uint8_t actual[24];
    Capture source = {0};
    FILE *file = open_fixture();
    source.nanoseconds = nanos;
    source.snaplen = snaplen;
    source.linktype = linktype;
    check(pcap_write_header(file, &source));
    check(fseek(file, 0L, SEEK_SET) == 0);
    check(fread(actual, 1, sizeof actual, file) == sizeof actual);
    check(memcmp(actual, expected, sizeof actual) == 0);
    check(fgetc(file) == EOF && !ferror(file));
    close_fixture(file);
}

static void expect_record(void)
{
    const uint8_t body[] = {0x5a, 0x00, 0xff};
    static const uint8_t expected[] = {
        0x34, 0x12, 0, 0, 0x42, 0x1f, 0, 0, 3, 0, 0, 0, 0xff, 0, 0, 0,
        0x5a, 0x00, 0xff,
    };
    uint8_t actual[sizeof expected];
    Record record = {0x1234u, 0x1f42u, (uint32_t)sizeof body, 255u, body};
    FILE *file = open_fixture();
    check(pcap_write_record(file, &record));
    check(fseek(file, 0L, SEEK_SET) == 0);
    check(fread(actual, 1, sizeof actual, file) == sizeof actual);
    check(memcmp(actual, expected, sizeof actual) == 0);
    check(fgetc(file) == EOF && !ferror(file));
    close_fixture(file);
}

static void reject_unexportable(void)
{
    static const uint32_t invalid[] = {
        0u, 12u, 147u, UINT32_C(0x00010001), UINT32_C(0x08000001), UINT32_C(0x20000001)
    };
    Capture source = {0};
    FILE *file = open_fixture();
    source.snaplen = 128;
    for (size_t i = 0; i < sizeof invalid / sizeof invalid[0]; ++i) {
        source.linktype = invalid[i];
        check(!pcap_can_export(&source));
        check(!pcap_write_header(file, &source));
    }
    source.linktype = 1;
    source.snaplen = 0;
    check(!pcap_write_header(file, &source));
    check(ftell(file) == 0);
    close_fixture(file);
}

int main(void)
{
    static const uint8_t ethernet[24] = {
        0xd4, 0xc3, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0xff, 0xff, 0, 0, 1, 0, 0, 0x24
    };
    static const uint8_t raw[24] = {
        0x4d, 0x3c, 0xb2, 0xa1, 2, 0, 4, 0, 0, 0, 0, 0,
        0, 0, 0, 0, 0x00, 0x01, 0x02, 0x00, 101, 0, 0, 0
    };
    expect_header(false, 65535u, UINT32_C(0x24000001), ethernet);
    expect_header(true, UINT32_C(0x20100), 101u, raw);
    expect_record();
    reject_unexportable();
    return 0;
}
