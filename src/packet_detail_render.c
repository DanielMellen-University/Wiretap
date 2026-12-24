#include "packet_detail_render.h"
#include <inttypes.h>

void packet_detail_render(FILE *out, uint32_t number, const PacketDetail *detail, size_t selected)
{
    (void)fprintf(out, "Packet %" PRIu32 " | captured %zu / original %zu bytes | link type %" PRIu32 "\n",
                  number, detail->captured, detail->original, detail->linktype);
    if (detail->captured < detail->original) {
        (void)fprintf(out, "Capture cut at byte %zu; %zu original bytes were not saved.\n",
                      detail->captured, detail->original - detail->captured);
    }
    for (size_t l = 0; l < detail->layer_count; ++l) {
        const DetailLayer *layer = &detail->layers[l];
        (void)fprintf(out, "%s (byte %zu)\n", layer->name, layer->offset);
        for (size_t j = 0; j < layer->field_count; ++j) {
            size_t index = layer->first_field + j;
            const DetailField *field = &detail->fields[index];
            (void)fprintf(out, "  %c%02zu %s: %s | %s | ", selected == index + 1 ? '*' : ' ',
                          index + 1, field->name, field->value, field->explanation);
            if (field->range.length == 0) {
                (void)fputs("no saved bytes\n", out);
            } else {
                (void)fprintf(out, "bytes [%zu,%zu)\n", field->range.offset,
                              field->range.offset + field->range.length);
            }
        }
    }
    for (size_t n = 0; n < detail->note_count; ++n) {
        (void)fprintf(out, "Note at byte %zu: %s.\n", detail->notes[n].offset, detail->notes[n].message);
    }
}
