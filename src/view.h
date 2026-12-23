#ifndef WIRETAP_VIEW_H
#define WIRETAP_VIEW_H

#include "packet.h"

void view_heading(FILE *out);
void view_row(FILE *out, uint64_t millis, const Packet *packet,
              uint32_t captured, uint32_t original);
int view_recorded(const char *path);

#endif
