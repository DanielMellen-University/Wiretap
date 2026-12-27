#ifndef WIRETAP_PCAP_SESSION_H
#define WIRETAP_PCAP_SESSION_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PCAP_SESSION_PACKET_LIMIT 4096u
#define PCAP_SESSION_BYTE_LIMIT (64u * 1024u * 1024u)

typedef struct {
    uint32_t seconds;
    uint32_t microseconds;
    uint32_t captured;
    uint32_t original;
    uint32_t linktype;
    uint8_t *data;
} SessionPacket;

/* Raw frames kept from the current capture session so they can be saved later. */
typedef struct {
    SessionPacket *packets;
    size_t count;
    size_t capacity;
    size_t bytes;
    size_t dropped;
    uint32_t linktype;
    bool has_linktype;
    bool mixed_linktype;
} PcapSession;

void session_init(PcapSession *session, uint32_t default_linktype);
/* Copies the frame. Frames seen while paused are not passed here by callers. */
bool session_add(PcapSession *session, uint32_t seconds, uint32_t microseconds,
                 const uint8_t *data, uint32_t captured, uint32_t original, uint32_t linktype);
void session_add_now(PcapSession *session, const uint8_t *data, uint32_t captured,
                     uint32_t original, uint32_t linktype);
const char *session_save(const PcapSession *session, const char *path);
void session_free(PcapSession *session);

#endif
