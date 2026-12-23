#define _POSIX_C_SOURCE 200809L
#include "bandwidth_scope.h"

#include <string.h>

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#define PARSE_ADDRESS InetPtonA
#else
#include <arpa/inet.h>
#define PARSE_ADDRESS inet_pton
#endif

#if defined(__linux__) && !defined(WIRETAP_TEST_INTERFACE_INVENTORY)
#include <ifaddrs.h>
#include <netinet/in.h>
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

bool bandwidth_interface_locals(BandwidthLocals *locals, const char *selector)
{
    *locals = (BandwidthLocals){0};
#if defined(WIRETAP_TEST_INTERFACE_INVENTORY)
    BandwidthAddress fixture;
    (void)selector;
    return bandwidth_parse_address(&fixture, "192.0.2.1") && bandwidth_add_local(locals, &fixture);
#elif defined(_WIN32)
    BandwidthAddress selected;
    /* Existing Windows capture is bound to one selected numeric IPv4 address. */
    return bandwidth_parse_address(&selected, selector) && selected.family == 4 &&
        bandwidth_add_local(locals, &selected);
#elif defined(__linux__)
    struct ifaddrs *interfaces;
    bool complete = true;
    if (getifaddrs(&interfaces) != 0) {
        return false;
    }
    for (const struct ifaddrs *it = interfaces; it != NULL; it = it->ifa_next) {
        BandwidthAddress address;
        unsigned family;
        const uint8_t *bytes;
        if (it->ifa_addr == NULL || it->ifa_name == NULL || strcmp(it->ifa_name, selector) != 0) {
            continue;
        }
        if (it->ifa_addr->sa_family == AF_INET) {
            const struct sockaddr_in *v4 = (const struct sockaddr_in *)it->ifa_addr;
            family = 4;
            bytes = (const uint8_t *)&v4->sin_addr;
        } else if (it->ifa_addr->sa_family == AF_INET6) {
            const struct sockaddr_in6 *v6 = (const struct sockaddr_in6 *)it->ifa_addr;
            family = 6;
            bytes = (const uint8_t *)&v6->sin6_addr;
        } else {
            continue;
        }
        if (!bandwidth_address(&address, family, bytes) || !bandwidth_add_local(locals, &address)) {
            complete = false;
            break;
        }
    }
    freeifaddrs(interfaces);
    return complete && locals->count != 0;
#else
    (void)selector;
    return false;
#endif
}
