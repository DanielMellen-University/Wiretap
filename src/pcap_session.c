#include "pcap_session.h"
#include "pcap_io.h"

#include <stdlib.h>
#include <string.h>
#include <time.h>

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

void session_add_now(PcapSession *session, const uint8_t *data, uint32_t captured,
                     uint32_t original, uint32_t linktype)
{
    struct timespec now = {0, 0};
    uint32_t seconds = 0;
    uint32_t microseconds = 0;

    if (timespec_get(&now, TIME_UTC) == TIME_UTC) {
        seconds = (uint32_t)now.tv_sec;
        microseconds = (uint32_t)(now.tv_nsec / 1000);
        if (microseconds >= 1000000u) {
            microseconds = 999999u;
        }
    }
    (void)session_add(session, seconds, microseconds, data, captured, original, linktype);
}

const char *session_save(const PcapSession *session, const char *path)
{
    PcapWriter writer;
    const char *error;
    uint32_t snaplen = PCAP_DEFAULT_SNAPLEN;

    if (session->mixed_linktype) {
        return "This session mixes link-layer types, which one classic PCAP file cannot hold.";
    }
    for (size_t index = 0; index < session->count; ++index) {
        if (session->packets[index].captured > snaplen) {
            snaplen = session->packets[index].captured;
        }
    }
    error = pcap_writer_open(&writer, path, snaplen, session->linktype);
    if (error != NULL) {
        return error;
    }
    for (size_t index = 0; index < session->count; ++index) {
        const SessionPacket *packet = &session->packets[index];
        error = pcap_writer_packet(&writer, packet->seconds, packet->microseconds,
                                   packet->captured, packet->original, packet->data);
        if (error != NULL) {
            writer.failed = true;
            break;
        }
    }
    {
        const char *close_error = pcap_writer_close(&writer, path);
        if (error == NULL) {
            error = close_error;
        }
    }
    return error;
}

void session_free(PcapSession *session)
{
    for (size_t index = 0; index < session->count; ++index) {
        free(session->packets[index].data);
    }
    free(session->packets);
    memset(session, 0, sizeof *session);
}
