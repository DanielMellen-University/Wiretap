#include "packet_detail_file.h"
#include "capture.h"

#include <stdlib.h>
#include <string.h>

bool packet_detail_parse_number(const char *text, uint64_t *value)
{
    uint64_t result = 0;
    if (text == NULL || *text == '\0') {
        return false;
    }
    for (; *text != '\0'; ++text) {
        uint64_t digit;
        if (*text < '0' || *text > '9') {
            return false;
        }
        digit = (uint64_t)(*text - '0');
        if (result > (UINT64_MAX - digit) / 10u) {
            return false;
        }
        result = result * 10u + digit;
    }
    *value = result;
    return result != 0;
}

const char *packet_detail_load(const char *path, DetailCapture *capture)
{
    Capture reader;
    Record record;
    CaptureNext next;
    const char *error;
    size_t capacity = 0;
    size_t bytes = 0;
    memset(capture, 0, sizeof *capture);
    error = capture_open(&reader, path);
    if (error != NULL) {
        return error;
    }
    capture->linktype = reader.linktype;
    while ((next = capture_next(&reader, &record, &error)) == CAPTURE_NEXT_OK) {
        if (capture->count == PACKET_DETAIL_MAX_PACKETS ||
            bytes + record.captured > PACKET_DETAIL_MAX_BYTES) {
            capture->limited = true;
            break;
        }
        if (capture->count == capacity) {
            size_t grown = capacity == 0 ? 16u : capacity * 2u;
            DetailPacket *packets = realloc(capture->packets, grown * sizeof *packets);
            if (packets == NULL) {
                capture_close(&reader);
                packet_detail_free(capture);
                return "Not enough memory to load this capture.";
            }
            capture->packets = packets;
            capacity = grown;
        }
        {
            DetailPacket *packet = &capture->packets[capture->count];
            packet->data = malloc(record.captured != 0 ? record.captured : 1u);
            if (packet->data == NULL) {
                capture_close(&reader);
                packet_detail_free(capture);
                return "Not enough memory to load this capture.";
            }
            if (record.captured != 0) {
                memcpy(packet->data, record.data, record.captured);
            }
            packet->captured = record.captured;
            packet->original = record.original;
        }
        ++capture->count;
        bytes += record.captured;
    }
    capture_close(&reader);
    if (next == CAPTURE_NEXT_ERROR) {
        packet_detail_free(capture);
        return error;
    }
    return NULL;
}

void packet_detail_free(DetailCapture *capture)
{
    for (size_t i = 0; i < capture->count; ++i) {
        free(capture->packets[i].data);
    }
    free(capture->packets);
    memset(capture, 0, sizeof *capture);
}
