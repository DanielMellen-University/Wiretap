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

enum { LIVE_ROW_LIMIT = 16 };

typedef struct {
    LiveRow slots[LIVE_ROW_LIMIT];
    size_t count;
    size_t next;
} LiveRows;

/* Copy only display/matching header metadata, never the frame bytes. */
void live_row_copy(LiveRow *row, const Packet *packet, uint64_t time_ms,
                   uint32_t captured, uint32_t original);
/* Borrow address fields owned by this row; the row must remain alive. */
Packet live_row_packet(const LiveRow *row);
void live_rows_push(LiveRows *list, const Packet *packet, uint64_t time_ms,
                    uint32_t captured, uint32_t original);
const LiveRow *live_rows_at(const LiveRows *list, size_t age);
/* Write up to limit newest matching rows in chronological order; return match count. */
size_t live_rows_render(FILE *out, const LiveRows *list, const PacketFilter *filter, size_t limit);
size_t live_rows_view_limit(unsigned rows, unsigned columns);

#endif
