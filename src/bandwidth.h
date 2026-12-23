#ifndef WIRETAP_BANDWIDTH_H
#define WIRETAP_BANDWIDTH_H

#include "conversation.h"

enum { BANDWIDTH_MAX_RECORDS = 4096, BANDWIDTH_LOCAL_LIMIT = 32, BANDWIDTH_RANK_LIMIT = 10 };

typedef struct {
    unsigned family;
    uint8_t bytes[16];
} BandwidthAddress;

typedef struct {
    BandwidthAddress addresses[BANDWIDTH_LOCAL_LIMIT];
    size_t count;
} BandwidthLocals;

typedef struct {
    uint64_t bytes;
    uint64_t packets;
} BandwidthTotals;

typedef struct {
    BandwidthAddress address;
    BandwidthTotals total;
} BandwidthHost;

typedef struct {
    ConversationKey key;
    BandwidthTotals total;
} BandwidthConversation;

typedef struct {
    BandwidthHost *hosts;
    BandwidthConversation *conversations;
    size_t conversation_count;
    size_t host_count;
    size_t record_limit;
    size_t observed;
    size_t eligible;
    BandwidthLocals locals;
    bool remote_only;
} Bandwidth;

typedef enum { BANDWIDTH_BYTES, BANDWIDTH_PACKETS } BandwidthOrder;

size_t bandwidth_top_hosts(const Bandwidth *summary, BandwidthOrder order,
                           const BandwidthHost **out, size_t limit);

size_t bandwidth_top_conversations(const Bandwidth *summary, BandwidthOrder order,
                                   const BandwidthConversation **out, size_t limit);

bool bandwidth_open(Bandwidth *summary, size_t limit, const BandwidthLocals *locals);
void bandwidth_close(Bandwidth *summary);
bool bandwidth_observe(Bandwidth *summary, const Packet *packet, uint32_t original);
bool bandwidth_address(BandwidthAddress *out, unsigned family, const uint8_t *bytes);
bool bandwidth_address_equal(const BandwidthAddress *left, const BandwidthAddress *right);
bool bandwidth_add_local(BandwidthLocals *locals, const BandwidthAddress *address);
bool bandwidth_is_local(const BandwidthLocals *locals, const BandwidthAddress *address);

#endif
