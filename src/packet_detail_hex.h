#ifndef WIRETAP_PACKET_DETAIL_HEX_H
#define WIRETAP_PACKET_DETAIL_HEX_H

#include "packet_detail.h"
#include <stdio.h>

#define PACKET_DETAIL_HEX_LIMIT 256u

/* Only printable ASCII is used; these bytes are never interpreted as terminal controls. */
void packet_detail_hex(FILE *out, const uint8_t *data, size_t available, size_t saved,
                       DetailRange selected);

#endif
