#ifndef WIRETAP_PACKET_DETAIL_FILE_H
#define WIRETAP_PACKET_DETAIL_FILE_H

#include "packet_detail.h"
#include "packet_detail_hex.h"

#define PACKET_DETAIL_RECORD_LIMIT 1024u
#define PACKET_DETAIL_RECORD_BYTES (64u * 1024u)
#define PACKET_DETAIL_SCAN_BYTES (1024u * 1024u)

typedef struct {
    PacketDetail detail;
    uint8_t bytes[PACKET_DETAIL_HEX_LIMIT];
    size_t bytes_count;
} SavedPacketDetail;

uint32_t packet_detail_fetch_budget(size_t already_read);
/* Copying raw bytes is optional, clipped, and only for the one selected record. */
const char *packet_detail_load_saved(const char *path, uint32_t selected, bool want_bytes,
                                     SavedPacketDetail *result, uint32_t *error_record);

#endif
