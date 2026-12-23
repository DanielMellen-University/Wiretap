#ifndef WIRETAP_SUMMARY_H
#define WIRETAP_SUMMARY_H

#include "packet.h"

typedef enum {
    SUMMARY_TCP,
    SUMMARY_UDP,
    SUMMARY_ICMP,
    SUMMARY_ICMP6,
    SUMMARY_IPV4,
    SUMMARY_IPV6,
    SUMMARY_ETHERNET,
    SUMMARY_OTHER,
    SUMMARY_KINDS,
} SummaryKind;

typedef struct {
    uint64_t packets;
    uint64_t captured_bytes;
} SummaryRow;

typedef struct {
    SummaryRow rows[SUMMARY_KINDS];
    uint64_t snapshot_truncated;
} Summary;

SummaryKind summary_classify(const Packet *packet);
void summary_add_kind(Summary *summary, SummaryKind kind, uint32_t captured,
                      uint32_t original);
void summary_add(Summary *summary, const Packet *packet, uint32_t captured,
                 uint32_t original);
void summary_print(FILE *out, const Summary *summary);

#endif
