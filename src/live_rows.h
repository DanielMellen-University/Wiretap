#ifndef WIRETAP_LIVE_ROWS_H
#define WIRETAP_LIVE_ROWS_H

#include "filter.h"

typedef struct {
    Packet metadata;
    uint8_t source_ip[16];
    uint8_t destination_ip[16];
    uint8_t source_mac[6];
    uint8_t destination_mac[6];
    bool mac_endpoints;
    uint64_t time_ms;
    uint32_t captured;
    uint32_t original;
} LiveRow;

/* Copy only display/matching header metadata, never the frame bytes. */
void live_row_copy(LiveRow *row, const Packet *packet, uint64_t time_ms,
                   uint32_t captured, uint32_t original);
/* Borrow address fields owned by this row; the row must remain alive. */
Packet live_row_packet(const LiveRow *row);

#endif
