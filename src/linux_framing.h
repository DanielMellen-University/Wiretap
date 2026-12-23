#ifndef WIRETAP_LINUX_FRAMING_H
#define WIRETAP_LINUX_FRAMING_H

#include <stdbool.h>

#if defined(__linux__)
bool linux_ethernet_framing(unsigned type);
bool linux_frame_matches(unsigned selected, unsigned observed);
bool linux_query_hardware_type(int socket_fd, const char *name, unsigned *type);
bool linux_read_hardware_type(const char *name, unsigned *type);
#endif

#endif
