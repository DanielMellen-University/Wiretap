#include "pcap_session.h"

#include <stdlib.h>
#include <string.h>

void session_init(PcapSession *session, uint32_t default_linktype)
{
    memset(session, 0, sizeof *session);
    session->linktype = default_linktype;
}

bool session_add(PcapSession *session, uint32_t seconds, uint32_t microseconds,
                 const uint8_t *data, uint32_t captured, uint32_t original, uint32_t linktype)
{
    SessionPacket *slot;

    if (microseconds >= 1000000u || captured > original ||
        (captured != 0 && data == NULL)) {
        ++session->dropped;
        return false;
    }
    if (session->has_linktype && session->linktype != linktype) {
        session->mixed_linktype = true;
        ++session->dropped;
        return false;
    }
    if (session->count >= PCAP_SESSION_PACKET_LIMIT ||
        session->bytes + captured > PCAP_SESSION_BYTE_LIMIT) {
        ++session->dropped;
        return false;
    }
    if (session->count == session->capacity) {
        size_t capacity = session->capacity == 0 ? 16u : session->capacity * 2u;
        SessionPacket *grown = realloc(session->packets, capacity * sizeof *grown);
        if (grown == NULL) {
            ++session->dropped;
            return false;
        }
        session->packets = grown;
        session->capacity = capacity;
    }
    slot = &session->packets[session->count];
    slot->data = malloc(captured != 0 ? captured : 1u);
    if (slot->data == NULL) {
        ++session->dropped;
        return false;
    }
    if (captured != 0) {
        memcpy(slot->data, data, captured);
    }
    slot->seconds = seconds;
    slot->microseconds = microseconds;
    slot->captured = captured;
    slot->original = original;
    slot->linktype = linktype;
    session->linktype = linktype;
    session->has_linktype = true;
    session->bytes += captured;
    ++session->count;
    return true;
}

void session_free(PcapSession *session)
{
    for (size_t index = 0; index < session->count; ++index) {
        free(session->packets[index].data);
    }
    free(session->packets);
    memset(session, 0, sizeof *session);
}
