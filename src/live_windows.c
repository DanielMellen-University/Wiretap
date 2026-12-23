#include "live.h"

#if defined(_WIN32)
#define WIN32_LEAN_AND_MEAN
#ifndef _WIN32_WINNT
#define _WIN32_WINNT 0x0601
#endif
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mstcpip.h>
#include <windows.h>
#include <string.h>

const char *live_platform_capture_to(const char *selector, FrameList *list,
                                     const LiveHooks *hooks)
{
    WSADATA winsock;
    struct sockaddr_in binding = {0};
    DWORD returned_bytes = 0;
    RCVALL_VALUE capture_mode = RCVALL_IPLEVEL;
    ULONG host_address;
    u_long nonblocking = 1;
    ULONGLONG started;
    uint8_t data[LIVE_FRAME_CAPACITY];
    const char *error = NULL;
    SOCKET handle;

    if (WSAStartup(MAKEWORD(2, 2), &winsock) != 0) {
        return "Windows networking could not initialize.";
    }
    binding.sin_family = AF_INET;
    if (InetPtonA(AF_INET, selector, &binding.sin_addr) != 1) {
        (void)WSACleanup();
        return "Enter the selected local interface's IPv4 address.";
    }
    host_address = ntohl(binding.sin_addr.s_addr);
    if (host_address == 0 || host_address >= 0xe0000000UL) {
        (void)WSACleanup();
        return "Select a specific local unicast IPv4 address, not a wildcard or multicast address.";
    }
    handle = socket(AF_INET, SOCK_RAW, IPPROTO_IP);
    if (handle == INVALID_SOCKET) {
        error = WSAGetLastError() == WSAEACCES ?
            "Permission denied for local packet capture. Try offline PCAP preview." :
            "Could not open a Windows raw IPv4 socket.";
        (void)WSACleanup();
        return error;
    }
    if (bind(handle, (const struct sockaddr *)&binding, (int)sizeof binding) == SOCKET_ERROR) {
        error = "Could not bind packet capture to that local IPv4 address.";
        goto done;
    }
    if (ioctlsocket(handle, FIONBIO, &nonblocking) == SOCKET_ERROR) {
        error = "Could not configure bounded Windows packet reads.";
        goto done;
    }
    /* IPLEVEL does not ask the interface to enter promiscuous mode. */
    if (WSAIoctl(handle, SIO_RCVALL, &capture_mode, (DWORD)sizeof capture_mode,
                  NULL, 0, &returned_bytes, NULL, NULL) == SOCKET_ERROR) {
        error = WSAGetLastError() == WSAEACCES ?
            "Permission denied for local packet capture. Try offline PCAP preview." :
            "Windows could not enable IP-level capture on the selected interface.";
        goto done;
    }

    started = GetTickCount64();
    for (unsigned read_count = 0; read_count < LIVE_READ_LIMIT;) {
        ULONGLONG elapsed = GetTickCount64() - started;
        unsigned timeout_ms;
        struct timeval timeout;
        fd_set sockets;
        int ready;
        int size;

        if (elapsed >= LIVE_WINDOW_MS) {
            break;
        }
        timeout_ms = LIVE_WINDOW_MS - (unsigned)elapsed;
        if (hooks != NULL && hooks->poll != NULL) {
            if (!hooks->poll(hooks->state)) {
                break;
            }
            if (timeout_ms > LIVE_CONTROL_POLL_MS) {
                timeout_ms = LIVE_CONTROL_POLL_MS;
            }
        }
        timeout.tv_sec = (long)(timeout_ms / 1000u);
        timeout.tv_usec = (long)(timeout_ms % 1000u * 1000u);
        FD_ZERO(&sockets);
        FD_SET(handle, &sockets);
        ready = select(0, &sockets, NULL, NULL, &timeout);
        if (ready == 0) {
            if (hooks != NULL && hooks->poll != NULL) {
                continue;
            }
            break;
        }
        if (ready == SOCKET_ERROR) {
            error = "Selected interface became unavailable during capture.";
            break;
        }
        size = recv(handle, (char *)data, (int)sizeof data, 0);
        if (size == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK) {
            continue;
        }
        if (size == SOCKET_ERROR) {
            error = "Could not read a packet from the selected local interface.";
            break;
        }
        ++read_count;
        /* Keep only IPv4 traffic to or from the selected address. */
        if (size < 20 || data[0] >> 4 != 4 ||
            (memcmp(data + 12, &binding.sin_addr, 4) != 0 &&
             memcmp(data + 16, &binding.sin_addr, 4) != 0)) {
            continue;
        }
        elapsed = GetTickCount64() - started;
        if (elapsed >= LIVE_WINDOW_MS) {
            break;
        }
        live_deliver(list, hooks, (uint64_t)elapsed, data, (uint32_t)size, (uint32_t)size, 228);
    }
    capture_mode = RCVALL_OFF;
    (void)WSAIoctl(handle, SIO_RCVALL, &capture_mode, (DWORD)sizeof capture_mode,
                    NULL, 0, &returned_bytes, NULL, NULL);
done:
    (void)closesocket(handle);
    (void)WSACleanup();
    return error;
}

const char *live_platform_capture(const char *selector, FrameList *list)
{
    return live_platform_capture_to(selector, list, NULL);
}
#endif
