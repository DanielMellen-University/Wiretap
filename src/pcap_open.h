#ifndef WIRETAP_PCAP_OPEN_H
#define WIRETAP_PCAP_OPEN_H

#include <stdbool.h>
#include <stdint.h>

bool pcap_parse_limit(const char *arg, uint64_t *limit);
int pcap_open_command(int argc, char **argv);
int pcap_preview(const char *path, uint64_t limit, bool summary_only);

#endif
