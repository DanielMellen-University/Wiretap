#ifndef WIRETAP_BANDWIDTH_LABELS_H
#define WIRETAP_BANDWIDTH_LABELS_H

#include "app_summary.h"
#include "bandwidth.h"

enum { BANDWIDTH_LABEL_LIMIT = 128 };

typedef struct {
    BandwidthAddress address;
    char name[APP_DNS_NAME_LENGTH];
    bool ambiguous;
} BandwidthLabel;

typedef struct {
    BandwidthLabel labels[BANDWIDTH_LABEL_LIMIT];
    size_t count;
} BandwidthLabels;

void bandwidth_labels_observe(BandwidthLabels *labels, const Packet *saved_packet);
const char *bandwidth_label(const BandwidthLabels *labels, const BandwidthAddress *address);

#endif
