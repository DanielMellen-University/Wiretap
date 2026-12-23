#ifndef WIRETAP_PCAP_LOCAL_H
#define WIRETAP_PCAP_LOCAL_H

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

typedef struct {
    FILE *file;
    void *state;
} PcapStage;

typedef struct {
    uint64_t length;
    uint64_t stamps[4];
} PcapSourceInfo;

/* Snapshot metadata from this open handle, not the user-supplied name. */
bool pcap_source_info(FILE *file, PcapSourceInfo *info);

/* Choose a regular file reached without links or device paths. */
const char *pcap_local_read(const char *name, FILE **file);
/* Stage privately beside a new pathname; abort removes only that stage. */
const char *pcap_stage_open(PcapStage *output, const char *name);
const char *pcap_stage_commit(PcapStage *output);
void pcap_stage_abort(PcapStage *output);

#endif
