#ifndef WIRETAP_PACKET_DETAIL_RENDER_H
#define WIRETAP_PACKET_DETAIL_RENDER_H

#include "packet_detail.h"
#include <stdio.h>

/* selected is one-based, or zero for no selected field. */
void packet_detail_render(FILE *out, uint32_t number, const PacketDetail *detail, size_t selected);

#endif
