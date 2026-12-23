#ifndef WIRETAP_CAPTURE_H
#define WIRETAP_CAPTURE_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    FILE *file;
    bool little_endian;
    bool nanoseconds;
    uint32_t snaplen;
    uint32_t linktype;
} Capture;

const char *capture_open(Capture *capture, const char *path);
void capture_close(Capture *capture);

#endif
