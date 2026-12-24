#ifndef WIRETAP_PACKET_DETAIL_H
#define WIRETAP_PACKET_DETAIL_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define PACKET_DETAIL_MAX_LAYERS 16u
#define PACKET_DETAIL_MAX_FIELDS 96u
#define PACKET_DETAIL_MAX_NOTES 8u
#define PACKET_DETAIL_VALUE_SIZE 64u

typedef struct {
    size_t offset;
    size_t length;
} DetailRange;

typedef struct {
    const char *name;
    const char *explanation;
    char value[PACKET_DETAIL_VALUE_SIZE];
    DetailRange range;
    bool complete;
} DetailField;

typedef struct {
    const char *name;
    size_t offset;
    size_t first_field;
    size_t field_count;
} DetailLayer;

typedef struct {
    const char *message;
    size_t offset;
} DetailNote;

typedef struct {
    size_t captured;
    size_t original;
    uint32_t linktype;
    DetailLayer layers[PACKET_DETAIL_MAX_LAYERS];
    DetailField fields[PACKET_DETAIL_MAX_FIELDS];
    DetailNote notes[PACKET_DETAIL_MAX_NOTES];
    size_t layer_count;
    size_t field_count;
    size_t note_count;
} PacketDetail;

/* Intersect a field with the captured range without adding untrusted lengths. */
DetailRange packet_detail_range(size_t offset, size_t width, size_t captured);
PacketDetail packet_detail_decode(const uint8_t *data, size_t captured,
                                  size_t original, uint32_t linktype);

bool packet_detail_read_uint(const uint8_t *data, size_t captured, size_t offset,
                             size_t width, uint32_t *value);

#endif
