#ifndef WIRETAP_PCAP_SCAN_H
#define WIRETAP_PCAP_SCAN_H

#include "capture.h"

#define PCAP_SCAN_RECORDS 4096u
#define PCAP_SCAN_BYTES (64u * 1024u * 1024u)

typedef struct {
    uint32_t records;
    uint32_t bytes;
} PcapScan;

/* Start after the global header. Limits count headers as well as bodies. */
void pcap_scan_start(PcapScan *scan);
CaptureNext pcap_scan_next(PcapScan *scan, Capture *source, Record *record, const char **error);

#endif
