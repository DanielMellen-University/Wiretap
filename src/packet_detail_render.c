#include "packet_detail_render.h"

#include <inttypes.h>
#include <string.h>

static void byte_range(FILE *out, const DetailField *field)
{
    if (field->length == 0) {
        fputs("bytes none", out);
    } else if (field->length == 1) {
        fprintf(out, "byte %zu", field->offset);
    } else {
        fprintf(out, "bytes %zu-%zu", field->offset, field->offset + field->length - 1u);
    }
    if (field->length < field->width) {
        fprintf(out, " (cut, %zu of %zu)", field->length, field->width);
    }
}

void packet_detail_render(FILE *out, const PacketDetail *detail, const DetailRenderOptions *options)
{
    size_t number = 0;
    if (options->number != 0) {
        fprintf(out, "Packet %" PRIu64 " detail\n", options->number);
    } else {
        fputs("Packet detail\n", out);
    }
    fprintf(out, "Captured %zu bytes, wire length %zu bytes, link type %" PRIu32 "\n",
            detail->captured, detail->original, detail->linktype & 0xffffu);
    if (detail->truncated) {
        fprintf(out, "Truncated: capture cut after %zu bytes; %zu of %zu bytes on the wire were saved.\n",
                detail->captured, detail->captured, detail->original);
    } else {
        fputs("Complete: all bytes on the wire were captured.\n", out);
    }
    for (size_t layer = 0; layer < detail->layer_count; ++layer) {
        const DetailLayer *l = &detail->layers[layer];
        fprintf(out, "\n%s", l->name);
        if (l->length != 0) {
            fprintf(out, " (bytes %zu-%zu)", l->offset, l->offset + l->length - 1u);
        }
        fputc('\n', out);
        for (size_t i = 0; i < l->field_count; ++i) {
            const DetailField *field = &detail->fields[l->first_field + i];
            ++number;
            fprintf(out, " %c%2zu %s: %s  [", options->selected_field == number ? '>' : ' ',
                    number, field->name, field->value);
            byte_range(out, field);
            fprintf(out, "]\n      %s\n", field->explanation);
        }
    }
    if (detail->field_count == 0) {
        fputs("\nNo layers could be decoded for this packet.\n", out);
    }
    for (size_t i = 0; i < detail->note_count; ++i) {
        fprintf(out, "Note at byte %zu: %s.\n", detail->note_offsets[i], detail->notes[i]);
    }
    if (options->selected_field != 0 && options->selected_field <= detail->field_count) {
        const DetailField *field = &detail->fields[options->selected_field - 1u];
        fprintf(out, "\nSelected field %zu: %s = %s (", options->selected_field, field->name, field->value);
        byte_range(out, field);
        fputs(")\n", out);
    } else if (options->selected_field > detail->field_count) {
        fprintf(out, "\nSelected field %zu does not exist; this packet has %zu fields.\n",
                options->selected_field, detail->field_count);
    }
    packet_detail_render_hex(out, detail, options);
}

void packet_detail_render_hex(FILE *out, const PacketDetail *detail, const DetailRenderOptions *options)
{
    size_t start = 0;
    size_t end = 0;
    size_t lines = 0;
    bool highlight = options->selected_field != 0 && options->selected_field <= detail->field_count;
    if (highlight) {
        const DetailField *field = &detail->fields[options->selected_field - 1u];
        start = field->offset;
        end = field->offset + field->length;
        highlight = field->length != 0;
    }
    fprintf(out, "\nRaw bytes (%zu captured):\n", detail->captured);
    if (detail->captured == 0) {
        fputs("(no bytes captured)\n", out);
    }
    for (size_t row = 0; row < detail->captured; row += 16u) {
        size_t count = detail->captured - row < 16u ? detail->captured - row : 16u;
        if (options->max_byte_lines != 0 && lines == options->max_byte_lines) {
            fprintf(out, "... %zu more bytes not shown\n", detail->captured - row);
            break;
        }
        ++lines;
        fprintf(out, "%04zx  ", row);
        if (highlight && start == row) {
            fputc('[', out);
        } else {
            fputc(' ', out);
        }
        for (size_t i = 0; i < 16u; ++i) {
            size_t at = row + i;
            bool on = highlight && at >= start && at < end;
            if (i == 8u) {
                fputc(' ', out);
            }
            if (i >= count) {
                fputs("  ", out);
            } else {
                if (on && options->ansi) {
                    fputs("\033[7m", out);
                }
                fprintf(out, "%02x", (unsigned)detail->data[at]);
                if (on && options->ansi) {
                    fputs("\033[0m", out);
                }
            }
            if (highlight && at + 1u == start && i + 1u < 16u) {
                fputc('[', out);
            } else if (highlight && at + 1u == end) {
                fputc(']', out);
            } else {
                fputc(' ', out);
            }
        }
        fputs(" |", out);
        for (size_t i = 0; i < count; ++i) {
            size_t at = row + i;
            uint8_t ch = detail->data[at];
            bool on = highlight && at >= start && at < end;
            if (highlight && at == start) {
                fputc('[', out);
            }
            if (on && options->ansi) {
                fputs("\033[7m", out);
            }
            fputc(ch >= 32 && ch < 127 ? (char)ch : '.', out);
            if (on && options->ansi) {
                fputs("\033[0m", out);
            }
            if (highlight && at + 1u == end) {
                fputc(']', out);
            }
        }
        fputs("|\n", out);
    }
    if (detail->truncated) {
        fprintf(out, "----  capture cut here: %zu bytes captured, %zu bytes on the wire, %zu bytes missing ----\n",
                detail->captured, detail->original, detail->original - detail->captured);
    }
}
