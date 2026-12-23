#ifndef WIRETAP_BANDWIDTH_H
#define WIRETAP_BANDWIDTH_H

#include "conversation.h"

enum { BANDWIDTH_MAX_RECORDS = 4096, BANDWIDTH_LOCAL_LIMIT = 32, BANDWIDTH_RANK_LIMIT = 10 };

typedef struct {
    unsigned family;
    uint8_t bytes[16];
} BandwidthAddress;

typedef struct {
    BandwidthAddress addresses[BANDWIDTH_LOCAL_LIMIT];
    size_t count;
} BandwidthLocals;

bool bandwidth_address(BandwidthAddress *out, unsigned family, const uint8_t *bytes);
bool bandwidth_address_equal(const BandwidthAddress *left, const BandwidthAddress *right);
bool bandwidth_add_local(BandwidthLocals *locals, const BandwidthAddress *address);
bool bandwidth_is_local(const BandwidthLocals *locals, const BandwidthAddress *address);

#endif
