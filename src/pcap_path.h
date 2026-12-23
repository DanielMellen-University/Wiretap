#ifndef WIRETAP_PCAP_PATH_H
#define WIRETAP_PCAP_PATH_H

#include <stdbool.h>
#include <stddef.h>

enum { PCAP_PATH_BYTES = 1024, PCAP_PATH_COMPONENTS = 128 };

typedef struct {
    char names[PCAP_PATH_BYTES];
    size_t offsets[PCAP_PATH_COMPONENTS];
    size_t count;
    bool absolute;
    char drive;
} PcapPath;

/* Parse only regular local paths, not device namespaces, URI or stream syntax. */
bool pcap_path_parse(PcapPath *path, const char *argument, bool windows);
bool pcap_path_export_name(const PcapPath *path);

#endif
