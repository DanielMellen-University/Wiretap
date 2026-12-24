#include "packet_detail_hex.h"

#define DETAIL_HEX_COLUMNS 12u

static char ascii_glyph(uint8_t byte)
{
    return byte >= 0x20 && byte <= 0x7e ? (char)byte : '.';
}

void packet_detail_hex(FILE *out, const uint8_t *data, size_t available, size_t saved)
{
    size_t shown = available < saved ? available : saved;
    if (shown > PACKET_DETAIL_HEX_LIMIT) {
        shown = PACKET_DETAIL_HEX_LIMIT;
    }
    if (data == NULL) {
        shown = 0;
    }
    (void)fprintf(out, "Raw bytes | showing %zu of %zu saved bytes\n", shown, saved);
    for (size_t offset = 0; offset < shown; offset += DETAIL_HEX_COLUMNS) {
        size_t row = shown - offset < DETAIL_HEX_COLUMNS ? shown - offset : DETAIL_HEX_COLUMNS;
        (void)fprintf(out, "%04zX  ", offset);
        for (size_t column = 0; column < DETAIL_HEX_COLUMNS; ++column) {
            if (column < row) {
                (void)fprintf(out, " %02X ", (unsigned)data[offset + column]);
            } else {
                (void)fputs("    ", out);
            }
        }
        (void)fputs(" |", out);
        for (size_t column = 0; column < row; ++column) {
            (void)fputc(ascii_glyph(data[offset + column]), out);
        }
        (void)fputs("|\n", out);
    }
}
