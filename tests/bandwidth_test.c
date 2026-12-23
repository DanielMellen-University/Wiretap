#include "bandwidth.h"

#define CHECK(condition) do { if (!(condition)) { \
    fprintf(stderr, "line %d: %s\n", __LINE__, #condition); return 1; \
} } while (0)

int main(void)
{
    uint8_t address[16] = {192, 0, 2, 1};
    BandwidthAddress v4, v6, candidate;
    BandwidthLocals locals = {0};
    CHECK(bandwidth_address(&v4, 4, address));
    CHECK(bandwidth_address(&v6, 6, address));
    CHECK(!bandwidth_address_equal(&v4, &v6));
    CHECK(bandwidth_add_local(&locals, &v4));
    CHECK(bandwidth_add_local(&locals, &v4));
    CHECK(locals.count == 1 && !bandwidth_is_local(&locals, &v6));
    address[3] = 2;
    CHECK(bandwidth_address(&candidate, 4, address));
    CHECK(!bandwidth_is_local(&locals, &candidate));
    CHECK(v4.bytes[3] == 1 && v4.bytes[4] == 0);
    for (unsigned i = 1; i < BANDWIDTH_LOCAL_LIMIT; ++i) {
        address[3] = (uint8_t)(i + 1u);
        CHECK(bandwidth_address(&candidate, 4, address));
        CHECK(bandwidth_add_local(&locals, &candidate));
    }
    CHECK(!bandwidth_add_local(&locals, &v6) && locals.count == BANDWIDTH_LOCAL_LIMIT);
    return 0;
}
