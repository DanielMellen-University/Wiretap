#ifndef WIRETAP_PACKET_DETAIL_H
#define WIRETAP_PACKET_DETAIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PACKET_DETAIL_MAX_LAYERS 16u
#define PACKET_DETAIL_MAX_FIELDS 128u
#define PACKET_DETAIL_VALUE_SIZE 80u

typedef struct {
    const char *name;
    const char *explanation;
    char value[PACKET_DETAIL_VALUE_SIZE];
    size_t offset;
    size_t length;
    size_t width;
} DetailField;

typedef struct {
    const char *name;
    size_t offset;
    size_t length;
    size_t first_field;
    size_t field_count;
} DetailLayer;

typedef struct {
    const uint8_t *data;
    size_t captured;
    size_t original;
    uint32_t linktype;
    bool truncated;
    DetailLayer layers[PACKET_DETAIL_MAX_LAYERS];
    DetailField fields[PACKET_DETAIL_MAX_FIELDS];
    size_t layer_count;
    size_t field_count;
    const char *notes[8];
    size_t note_offsets[8];
    size_t note_count;
} PacketDetail;

/* Build the layer and field list for one packet. original is the wire length. */
PacketDetail packet_detail_decode(const uint8_t *data, size_t captured,
                                  size_t original, uint32_t linktype);

#endif
