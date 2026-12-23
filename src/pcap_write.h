#ifndef WIRETAP_PCAP_WRITE_H
#define WIRETAP_PCAP_WRITE_H

#include "capture.h"

/* The supported classic-PCAP link types use Wireshark's standard packet bound. */
#define PCAP_EXPORT_SNAPLEN (256u * 1024u)
#define PCAP_EXPORT_ORIGINAL (128u * 1024u * 1024u)

/* Export only the standardized framings Wiretap can reopen and decode. */
bool pcap_can_export(const Capture *source);

/* Serialize a canonical little-endian classic PCAP global header. */
bool pcap_write_header(FILE *file, const Capture *source);

/* Append one original captured record, without interpreting its bytes. */
bool pcap_write_record(FILE *file, const Record *record);

#endif
