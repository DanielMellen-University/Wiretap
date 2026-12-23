#include "bandwidth.h"

#include <string.h>

bool bandwidth_address(BandwidthAddress *out, unsigned family, const uint8_t *bytes)
{
    size_t width = family == 4 ? 4u : family == 6 ? 16u : 0u;
    if (width == 0 || bytes == NULL) {
        return false;
    }
    *out = (BandwidthAddress){0};
    out->family = family;
    memcpy(out->bytes, bytes, width);
    return true;
}

bool bandwidth_address_equal(const BandwidthAddress *left, const BandwidthAddress *right)
{
    return left->family == right->family && memcmp(left->bytes, right->bytes, sizeof left->bytes) == 0;
}

bool bandwidth_add_local(BandwidthLocals *locals, const BandwidthAddress *address)
{
    if (bandwidth_is_local(locals, address)) {
        return true;
    }
    if (locals->count >= BANDWIDTH_LOCAL_LIMIT) {
        return false;
    }
    locals->addresses[locals->count++] = *address;
    return true;
}

bool bandwidth_is_local(const BandwidthLocals *locals, const BandwidthAddress *address)
{
    for (size_t i = 0; i < locals->count; ++i) {
        if (bandwidth_address_equal(&locals->addresses[i], address)) {
            return true;
        }
    }
    return false;
}
