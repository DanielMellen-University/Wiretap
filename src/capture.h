#ifndef WIRETAP_CAPTURE_H
#define WIRETAP_CAPTURE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    FILE *file;
    bool little_endian;
    bool nanoseconds;
    uint32_t snaplen;
    uint32_t linktype;
    uint8_t *buffer;
    size_t buffer_size;
} Capture;

typedef struct {
    uint32_t seconds;
    uint32_t fraction;
    uint32_t captured;
    uint32_t original;
    const uint8_t *data;
} Record;

typedef enum {
    CAPTURE_NEXT_OK,
    CAPTURE_NEXT_END,
    CAPTURE_NEXT_LIMIT,
    CAPTURE_NEXT_ERROR,
} CaptureNext;

/* Returns LIMIT after the header, without allocating or reading the packet body. */
CaptureNext capture_next_bounded(Capture *capture, Record *record, const char **error, uint32_t byte_budget);
CaptureNext capture_next(Capture *capture, Record *record, const char **error);
const char *capture_open(Capture *capture, const char *path);
const char *capture_open_saved(Capture *capture, const char *path);
/* Takes ownership of the already-validated regular file, even on error. */
const char *capture_open_stream(Capture *capture, FILE *file);
const char *capture_reset(Capture *capture);
void capture_discard_bytes(Capture *capture);
void capture_close(Capture *capture);

#endif
