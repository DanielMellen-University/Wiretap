#ifndef WIRETAP_PACKET_DETAIL_RENDER_H
#define WIRETAP_PACKET_DETAIL_RENDER_H

#include "packet_detail.h"
#include <stdio.h>

typedef struct {
    uint64_t number;
    /* 1-based field number to highlight; 0 selects no field. */
    size_t selected_field;
    /* Mark highlighted bytes with ANSI reverse video as well as brackets. */
    bool ansi;
    size_t max_byte_lines;
    /* Actual terminal width in columns; 0 means no fitting. Narrow
       widths wrap field lines and shorten hex rows to fit. */
    unsigned width;
} DetailRenderOptions;

/* Write one detail line, wrapping it to the known width without losing text. */
void packet_detail_render_line(FILE *out, unsigned width, const char *text);

/* Write the layer list, field explanations, and highlighted hex/ASCII dump. */
void packet_detail_render(FILE *out, const PacketDetail *detail, const DetailRenderOptions *options);
/* Write only the hex/ASCII dump. */
void packet_detail_render_hex(FILE *out, const PacketDetail *detail, const DetailRenderOptions *options);

#endif
