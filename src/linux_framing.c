#define _DEFAULT_SOURCE
#include "linux_framing.h"

#if defined(__linux__)
#include <net/if.h>
#include <net/if_arp.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/socket.h>
#include <unistd.h>

bool linux_ethernet_framing(unsigned type)
{
    /* Linux AF_PACKET/SOCK_RAW exposes an Ethernet-style header on lo too. */
    return type == ARPHRD_ETHER || type == ARPHRD_LOOPBACK;
}

bool linux_frame_matches(unsigned selected, unsigned observed)
{
    return selected == observed && linux_ethernet_framing(selected);
}

static bool valid_name(const char *name)
{
    return name[0] != '\0' && name[0] != '.' && strlen(name) < IFNAMSIZ &&
        strpbrk(name, "/: \t\r\n") == NULL;
}

bool linux_query_hardware_type(int socket_fd, const char *name, unsigned *type)
{
    struct ifreq request = {0};
    if (!valid_name(name)) {
        return false;
    }
    (void)memcpy(request.ifr_name, name, strlen(name) + 1);
    if (ioctl(socket_fd, SIOCGIFHWADDR, &request) != 0) {
        return false;
    }
    *type = (unsigned)request.ifr_hwaddr.sa_family;
    return true;
}

bool linux_read_hardware_type(const char *name, unsigned *type)
{
    char path[64];
    FILE *file;
    int fd;
    bool read_ok;
    if (!valid_name(name)) {
        return false;
    }
    (void)snprintf(path, sizeof path, "/sys/class/net/%s/type", name);
    file = fopen(path, "r");
    if (file != NULL) {
        read_ok = fscanf(file, "%u", type) == 1;
        (void)fclose(file);
        if (read_ok) {
            return true;
        }
    }
    /* Metadata query only: no bind, packet read, transmission or raw capture. */
    fd = socket(AF_INET, SOCK_DGRAM, 0);
    if (fd < 0) {
        return false;
    }
    read_ok = linux_query_hardware_type(fd, name, type);
    (void)close(fd);
    return read_ok;
}
#endif
