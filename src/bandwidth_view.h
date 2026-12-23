#ifndef WIRETAP_BANDWIDTH_VIEW_H
#define WIRETAP_BANDWIDTH_VIEW_H

#include "bandwidth.h"
#include "bandwidth_labels.h"

void bandwidth_render(FILE *out, const Bandwidth *summary, BandwidthOrder order, size_t limit,
                      const BandwidthLabels *labels);

#endif
