#ifndef WIRETAP_VIEW_H
#define WIRETAP_VIEW_H

#include "packet.h"
#include "terminal.h"

typedef struct {
    FILE *output;
    uint64_t shown;
    uint64_t hidden;
    bool paused;
    bool stopped;
    bool interactive;
} ViewStream;

bool view_stream_key(ViewStream *stream, TerminalKey key);
void view_stream_row(void *state, uint64_t millis, const Packet *packet,
                     uint32_t captured, uint32_t original);
void view_heading(FILE *out);
void view_row(FILE *out, uint64_t millis, const Packet *packet,
              uint32_t captured, uint32_t original);
void view_recorded_row(FILE *out, uint64_t millis, const Packet *packet,
                       uint32_t captured, uint32_t original);
int view_recorded(const char *path);

#endif
