#include "bandwidth_scope.h"

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#define PARSE_ADDRESS InetPtonA
#else
#include <arpa/inet.h>
#define PARSE_ADDRESS inet_pton
#endif

bool bandwidth_parse_address(BandwidthAddress *address, const char *input)
{
    uint8_t packed[16] = {0};
    if (PARSE_ADDRESS(AF_INET, input, packed) == 1) {
        return bandwidth_address(address, 4, packed);
    }
    if (PARSE_ADDRESS(AF_INET6, input, packed) == 1) {
        return bandwidth_address(address, 6, packed);
    }
    return false;
}
