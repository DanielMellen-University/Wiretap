#ifndef WIRETAP_PCAP_COPY_H
#define WIRETAP_PCAP_COPY_H

#include "pcap_scan.h"

typedef struct {
    const char *error;
    uint32_t record;
} PcapCopyResult;

/* Copy a complete validated capture to a private stage (never a final pathname). */
PcapCopyResult pcap_copy(Capture *source, FILE *stage, PcapScan *scan);

#endif
