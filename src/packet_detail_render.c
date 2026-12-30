#include "packet_detail_render.h"

#include <inttypes.h>
#include <stdarg.h>
#include <string.h>


/* Print one logical line, word-wrapped to width columns when width is
   known. Continuation lines keep a two-space indent so wrapped field
   explanations stay readable on narrow terminals. */
void packet_detail_render_line(FILE *out, unsigned width, const char *text)
{
    size_t length = strlen(text);
    if (width == 0 || length <= width) {
        fprintf(out, "%s\n", text);
        return;
    }
    {
        unsigned limit = width < 12u ? 12u : width;
        size_t at = 0;
        bool first = true;
        while (at < length) {
            size_t room = first ? limit : (limit > 2u ? limit - 2u : limit);
            size_t take = length - at < room ? length - at : room;
            if (at + take < length) {
                size_t cut = take;
                while (cut > 0 && text[at + cut] != ' ') {
                    --cut;
                }
                if (cut > room / 3u) {
                    take = cut;
                }
            }
            if (!first) {
                fputs("  ", out);
            }
            fwrite(text + at, 1, take, out);
            fputc('\n', out);
            at += take;
            while (at < length && text[at] == ' ') {
                ++at;
            }
            first = false;
        }
    }
}

static void emitf(FILE *out, unsigned width, const char *format, ...)
{
    char line[1024];
    va_list args;
    va_start(args, format);
    vsnprintf(line, sizeof line, format, args);
    va_end(args);
    packet_detail_render_line(out, width, line);
}

static void byte_range_text(char *buffer, size_t capacity, const DetailField *field)
{
    size_t used;
    if (field->length == 0) {
        snprintf(buffer, capacity, "bytes none");
    } else if (field->length == 1) {
        snprintf(buffer, capacity, "byte %zu", field->offset);
    } else {
        snprintf(buffer, capacity, "bytes %zu-%zu", field->offset,
                 field->offset + field->length - 1u);
    }
    if (field->length < field->width) {
        used = strlen(buffer);
        if (used < capacity) {
            snprintf(buffer + used, capacity - used, " (cut, %zu of %zu)",
                     field->length, field->width);
        }
    }
}

void packet_detail_render(FILE *out, const PacketDetail *detail, const DetailRenderOptions *options)
{
    size_t number = 0;
    if (options->number != 0) {
        emitf(out, options->width, "Packet %" PRIu64 " detail", options->number);
    } else {
        packet_detail_render_line(out, options->width, "Packet detail");
    }
    emitf(out, options->width,
          "Captured %zu bytes, wire length %zu bytes, link type %" PRIu32,
          detail->captured, detail->original, detail->linktype & 0xffffu);
    if (detail->truncated) {
        emitf(out, options->width,
              "Truncated: capture cut after %zu bytes; %zu of %zu bytes on the wire were saved.",
              detail->captured, detail->captured, detail->original);
    } else {
        packet_detail_render_line(out, options->width, "Complete: all bytes on the wire were captured.");
    }
    for (size_t layer = 0; layer < detail->layer_count; ++layer) {
        const DetailLayer *l = &detail->layers[layer];
        fputc('\n', out);
        if (l->length != 0) {
            emitf(out, options->width, "%s (bytes %zu-%zu)", l->name, l->offset,
                  l->offset + l->length - 1u);
        } else {
            packet_detail_render_line(out, options->width, l->name);
        }
        for (size_t i = 0; i < l->field_count; ++i) {
            const DetailField *field = &detail->fields[l->first_field + i];
            ++number;
            {
                char range[96];
                byte_range_text(range, sizeof range, field);
                emitf(out, options->width, " %c%2zu %s: %s  [%s]",
                      options->selected_field == number ? '>' : ' ',
                      number, field->name, field->value, range);
                emitf(out, options->width, "      %s", field->explanation);
            }
        }
    }
    if (detail->field_count == 0) {
        packet_detail_render_line(out, options->width, "");
        packet_detail_render_line(out, options->width, "No layers could be decoded for this packet.");
    }
    for (size_t i = 0; i < detail->note_count; ++i) {
        emitf(out, options->width, "Note at byte %zu: %s.", detail->note_offsets[i], detail->notes[i]);
    }
    if (options->selected_field != 0 && options->selected_field <= detail->field_count) {
        const DetailField *field = &detail->fields[options->selected_field - 1u];
        {
            char range[96];
            byte_range_text(range, sizeof range, field);
            fputc('\n', out);
            emitf(out, options->width, "Selected field %zu: %s = %s (%s)",
                  options->selected_field, field->name, field->value, range);
        }
    } else if (options->selected_field > detail->field_count) {
        fputc('\n', out);
        emitf(out, options->width,
              "Selected field %zu does not exist; this packet has %zu fields.",
              options->selected_field, detail->field_count);
    }
    packet_detail_render_hex(out, detail, options);
}

static size_t hex_row_slots(unsigned width, size_t offset, bool highlight)
{
    size_t digits = 4;
    for (size_t high = offset >> 16; high != 0; high >>= 4) {
        ++digits;
    }
    size_t slots = width == 0 || width >= 76u ? 16u : width >= 44u ? 8u : 4u;
    /* Hex highlights replace gaps; ASCII highlights add up to two
       printable delimiters. Reserve them so rows stay consistently sized
       before, within and after the selected field. */
    size_t markers = highlight ? 2u : 0u;
    while (width != 0 && slots > 1u &&
           digits + 6u + markers + 4u * slots + (slots > 8u ? 1u : 0u) > width) {
        --slots;
    }
    return slots;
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
    packet_detail_render_line(out, options->width, "");
    emitf(out, options->width, "Raw bytes (%zu captured):", detail->captured);
    if (detail->captured == 0) {
        packet_detail_render_line(out, options->width, "(no bytes captured)");
    }
    for (size_t row = 0; row < detail->captured;) {
        size_t per_row = hex_row_slots(options->width, row, highlight);
        size_t count = detail->captured - row < per_row ? detail->captured - row : per_row;
        if (options->max_byte_lines != 0 && lines == options->max_byte_lines) {
            emitf(out, options->width, "... %zu more bytes not shown", detail->captured - row);
            break;
        }
        ++lines;
        fprintf(out, "%04zx  ", row);
        if (highlight && start == row) {
            fputc('[', out);
        } else {
            fputc(' ', out);
        }
        for (size_t i = 0; i < per_row; ++i) {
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
            if (highlight && at + 1u == start && i + 1u < per_row) {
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
        row += count;
    }
    if (detail->truncated) {
        emitf(out, options->width,
              "----  capture cut here: %zu bytes captured, %zu bytes on the wire, %zu bytes missing ----",
              detail->captured, detail->original, detail->original - detail->captured);
    }
}
