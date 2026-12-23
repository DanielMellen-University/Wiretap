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

static void expect_header(bool nanos, uint32_t snaplen, uint32_t linktype, const uint8_t expected[24])
{
    uint8_t actual[24];
    Capture source = {0};
    FILE *file = tmpfile();
    check(file != NULL);
    source.nanoseconds = nanos;
    source.snaplen = snaplen;
    source.linktype = linktype;
    check(pcap_write_header(file, &source));
    check(fseek(file, 0L, SEEK_SET) == 0);
    check(fread(actual, 1, sizeof actual, file) == sizeof actual);
    check(memcmp(actual, expected, sizeof actual) == 0);
    check(fgetc(file) == EOF && !ferror(file));
    check(fclose(file) == 0);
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
    return 0;
}
