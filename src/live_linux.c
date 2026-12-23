#define _POSIX_C_SOURCE 200809L
#include "live.h"
#include "linux_framing.h"

#if defined(__linux__)
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <net/ethernet.h>
#include <net/if.h>
#include <netpacket/packet.h>
#include <poll.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int64_t monotonic_ms(void)
{
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) {
        return -1;
    }
    return (int64_t)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

const char *live_platform_capture_to(const char *selector, FrameList *list,
                                     const LiveHooks *hooks)
{
    unsigned index = if_nametoindex(selector);
    unsigned hardware_type;
    struct sockaddr_ll binding = {0};
    int64_t started;
    const char *error = NULL;
    uint8_t data[LIVE_FRAME_CAPACITY];
    int fd;

    if (index == 0 || index > INT_MAX) {
        return "Interface name not found. Choose a named local interface you are allowed to monitor.";
    }
    /* Protocol zero receives nothing until binding selects the interface. */
    fd = socket(AF_PACKET, SOCK_RAW, 0);
    if (fd < 0) {
        return errno == EPERM || errno == EACCES ?
            LIVE_LINUX_PERMISSION :
            "Could not open the Linux packet socket.";
    }
    if (!linux_query_hardware_type(fd, selector, &hardware_type) ||
        !linux_ethernet_framing(hardware_type)) {
        (void)close(fd);
        return "This interface does not have verified Ethernet or loopback framing. Choose another interface or open a saved PCAP.";
    }
    binding.sll_family = AF_PACKET;
    binding.sll_protocol = htons(ETH_P_ALL);
    binding.sll_ifindex = (int)index;
    if (bind(fd, (const struct sockaddr *)&binding, sizeof binding) != 0) {
        error = errno == EPERM || errno == EACCES ? LIVE_LINUX_PERMISSION :
            "Could not bind packet capture to the selected local interface.";
        (void)close(fd);
        return error;
    }

    started = monotonic_ms();
    if (started < 0) {
        (void)close(fd);
        return "Could not start the local capture timer.";
    }
    for (unsigned read_count = 0; read_count < LIVE_READ_LIMIT;) {
        struct pollfd poll_fd = {fd, POLLIN, 0};
        struct sockaddr_ll received = {0};
        socklen_t address_size = sizeof received;
        int64_t now = monotonic_ms();
        int ready;
        int timeout;
        ssize_t read_bytes;
        uint32_t size;

        if (now < 0) {
            error = "Could not read the local capture timer.";
            break;
        }
        if (now - started >= LIVE_WINDOW_MS) {
            break;
        }
        timeout = (int)(LIVE_WINDOW_MS - (now - started));
        if (hooks != NULL && hooks->poll != NULL) {
            if (!hooks->poll(hooks->state)) {
                break;
            }
            if ((unsigned)timeout > LIVE_CONTROL_POLL_MS) {
                timeout = (int)LIVE_CONTROL_POLL_MS;
            }
        }
        ready = poll(&poll_fd, 1, timeout);
        if (ready < 0 && errno == EINTR) {
            continue;
        }
        if (ready == 0) {
            if (hooks != NULL && hooks->poll != NULL) {
                continue;
            }
            break;
        }
        if (ready < 0 || (poll_fd.revents & POLLIN) == 0) {
            error = "Selected interface became unavailable during capture.";
            break;
        }
        read_bytes = recvfrom(fd, data, sizeof data, MSG_TRUNC | MSG_DONTWAIT,
                              (struct sockaddr *)&received, &address_size);
        if (read_bytes < 0 && (errno == EAGAIN || errno == EWOULDBLOCK || errno == EINTR)) {
            continue;
        }
        if (read_bytes < 0) {
            error = "Could not read a frame from the selected local interface.";
            break;
        }
        ++read_count;
        /* Fail closed on incomplete or changed framing before the packet parser. */
        if (address_size < offsetof(struct sockaddr_ll, sll_addr) ||
            received.sll_family != AF_PACKET || received.sll_ifindex != (int)index ||
            !linux_frame_matches(hardware_type, (unsigned)received.sll_hatype)) {
            continue;
        }
        /* Never request promiscuous membership or describe other hosts' frames. */
        if (received.sll_pkttype != PACKET_HOST &&
            received.sll_pkttype != PACKET_OUTGOING) {
            continue;
        }
        now = monotonic_ms();
        if (now < 0) {
            error = "Could not read the local capture timer.";
            break;
        }
        if (now - started >= LIVE_WINDOW_MS) {
            break;
        }
        size = (uint32_t)read_bytes;
        live_deliver(list, hooks, (uint64_t)(now - started), data,
                     size > sizeof data ? (uint32_t)sizeof data : size, size, 1);
    }
    (void)close(fd);
    return error;
}

const char *live_platform_capture(const char *selector, FrameList *list)
{
    return live_platform_capture_to(selector, list, NULL);
}
#endif
