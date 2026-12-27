#ifndef WIRETAP_PACKET_DETAIL_FILE_H
#define WIRETAP_PACKET_DETAIL_FILE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PACKET_DETAIL_MAX_PACKETS 4096u
#define PACKET_DETAIL_MAX_BYTES (16u * 1024u * 1024u)

typedef struct {
    uint8_t *data;
    size_t captured;
    size_t original;
} DetailPacket;

typedef struct {
    DetailPacket *packets;
    size_t count;
    uint32_t linktype;
    bool limited;
} DetailCapture;

/* Load saved packets into memory. Returns NULL on success or an error message. */
const char *packet_detail_load(const char *path, DetailCapture *capture);
void packet_detail_free(DetailCapture *capture);
bool packet_detail_parse_number(const char *text, uint64_t *value);

#endif
