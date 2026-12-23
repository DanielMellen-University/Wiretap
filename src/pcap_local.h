#ifndef WIRETAP_PCAP_LOCAL_H
#define WIRETAP_PCAP_LOCAL_H

#include <stdio.h>

typedef struct {
    FILE *file;
    void *state;
} PcapStage;

/* Choose a regular file reached without links or device paths. */
const char *pcap_local_read(const char *name, FILE **file);
/* Stage privately beside a new pathname; abort removes only that stage. */
const char *pcap_stage_open(PcapStage *output, const char *name);
const char *pcap_stage_commit(PcapStage *output);
void pcap_stage_abort(PcapStage *output);

#endif
