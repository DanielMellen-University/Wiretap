#include "packet_detail_file.h"
#include "capture.h"
#include <string.h>

uint32_t packet_detail_fetch_budget(size_t already_read)
{
    if (already_read >= PACKET_DETAIL_SCAN_BYTES) {
        return 0;
    }
    size_t remaining = PACKET_DETAIL_SCAN_BYTES - already_read;
    return remaining < PACKET_DETAIL_RECORD_BYTES ? (uint32_t)remaining : PACKET_DETAIL_RECORD_BYTES;
}

const char *packet_detail_load_saved(const char *path, uint32_t selected, bool want_bytes,
                                     SavedPacketDetail *result, uint32_t *error_record)
{
    Capture capture;
    Record record;
    size_t fetched = 0;
    const char *error;
    *error_record = 0;
    memset(result, 0, sizeof *result);
    if (selected == 0 || selected > PACKET_DETAIL_RECORD_LIMIT) {
        return "Choose an original saved record number from 1 through 1024.";
    }
    error = capture_open_saved(&capture, path);
    if (error != NULL) {
        return error;
    }
    for (uint32_t number = 1; number <= selected; ++number) {
        CaptureNext next = capture_next_bounded(&capture, &record, &error,
                                                packet_detail_fetch_budget(fetched));
        if (next != CAPTURE_NEXT_OK) {
            *error_record = number;
            if (next == CAPTURE_NEXT_END) {
                error = "The selected record is not present in this saved file.";
            } else if (next == CAPTURE_NEXT_LIMIT) {
                error = "Offline detail fetch limit reached before reading this record body.";
            }
            capture_close(&capture);
            return error;
        }
        fetched += (size_t)record.captured;
        if (number == selected) {
            result->detail = packet_detail_decode(record.data, record.captured, record.original, capture.linktype);
            if (want_bytes && record.captured != 0) {
                size_t copying = record.captured < PACKET_DETAIL_HEX_LIMIT ? record.captured : PACKET_DETAIL_HEX_LIMIT;
                memcpy(result->bytes, record.data, copying);
                result->bytes_count = copying;
            }
        }
    }
    capture_close(&capture);
    return NULL;
}
