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
/* Draw the current packet detail with the selected field highlighted. */
void detail_view_draw(FILE *out, const DetailView *view, bool ansi);
/* Interactive loop on the terminal; falls back to one plain snapshot when not a terminal. */
int packet_detail_view_run(const char *path, size_t packet, size_t field);

#endif
