#ifndef WIRETAP_PCAP_CLI_H
#define WIRETAP_PCAP_CLI_H

#include <stdbool.h>
#include <stdint.h>

/* wiretap record <interface> --authorized --save <file.pcap> */
int pcap_cli_record(int argc, char **argv);
/* Prints a loaded capture the same way the default preview does. */
int pcap_cli_preview(const char *path, uint64_t limit, bool summary_only);

#endif
