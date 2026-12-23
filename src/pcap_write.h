#ifndef WIRETAP_PCAP_WRITE_H
#define WIRETAP_PCAP_WRITE_H

#include "capture.h"

/* Serialize a canonical little-endian classic PCAP global header. */
bool pcap_write_header(FILE *file, const Capture *source);

/* Append one original captured record, without interpreting its bytes. */
bool pcap_write_record(FILE *file, const Record *record);

#endif
