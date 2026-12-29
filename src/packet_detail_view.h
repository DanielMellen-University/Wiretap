#ifndef WIRETAP_PACKET_DETAIL_VIEW_H
#define WIRETAP_PACKET_DETAIL_VIEW_H

#include "packet_detail_file.h"
#include "terminal.h"
#include <stdio.h>

typedef struct {
    const DetailCapture *capture;
    size_t packet;
    size_t field;
    size_t scroll;
    bool quit;
    bool help_visible;
} DetailView;

void detail_view_init(DetailView *view, const DetailCapture *capture, size_t packet, size_t field);
/* Apply one key. Returns true when the screen needs redrawing. */
bool detail_view_key(DetailView *view, TerminalKey key, unsigned char character);
/* Draw the current packet detail with the selected field highlighted.
   Width is the actual terminal width in columns, 0 when unknown; the
   help overlay and key bar fit that width instead of assuming 80. */
void detail_view_draw_width(FILE *out, const DetailView *view, bool ansi, unsigned width);
void detail_view_draw(FILE *out, const DetailView *view, bool ansi);
/* Interactive loop on the terminal; falls back to one plain snapshot when not a terminal. */
int packet_detail_view_run(const char *path, size_t packet, size_t field);

#endif
