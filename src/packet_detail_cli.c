#include "packet_detail_cli.h"
#include "packet_detail_file.h"
#include "packet_detail_render.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    const char *path;
    uint32_t selected;
    uint32_t field;
} DetailOptions;

static bool parse_number(const char *text, uint32_t *result)
{
    uint32_t value = 0;
    for (; *text != '\0'; ++text) {
        uint32_t digit;
        if (*text < '0' || *text > '9') {
            return false;
        }
        digit = (uint32_t)(*text - '0');
        if (value > (UINT32_MAX - digit) / 10u) {
            return false;
        }
        value = value * 10u + digit;
    }
    *result = value;
    return value != 0;
}

static bool parse_options(DetailOptions *options, int argc, char *argv[])
{
    bool flags = true;
    if (argc < 2 || !parse_number(argv[0], &options->selected) ||
        options->selected > PACKET_DETAIL_RECORD_LIMIT) {
        return false;
    }
    for (int index = 1; index < argc; ++index) {
        const char *argument = argv[index];
        if (flags && strcmp(argument, "--") == 0) {
            flags = false;
        } else if (flags && strcmp(argument, "--field") == 0 && options->field == 0) {
            if (++index == argc || !parse_number(argv[index], &options->field) ||
                options->field > PACKET_DETAIL_MAX_FIELDS) {
                return false;
            }
        } else if (options->path == NULL && (!flags || argument[0] != '-')) {
            options->path = argument;
        } else {
            return false;
        }
    }
    return options->path != NULL && options->path[0] != '\0';
}

int packet_detail_command(int argc, char *argv[])
{
    DetailOptions options = {0};
    SavedPacketDetail saved;
    uint32_t failed_record;
    const char *error;
    if (!parse_options(&options, argc, argv)) {
        (void)fputs("Usage: wiretap --inspect-record <1..1024> [--field N] [--] <file.pcap>\n", stderr);
        return 2;
    }
    error = packet_detail_load_saved(options.path, options.selected, false, &saved, &failed_record);
    if (error != NULL) {
        if (failed_record != 0) {
            (void)fprintf(stderr, "Wiretap: Packet %" PRIu32 ": %s\n", failed_record, error);
        } else {
            (void)fprintf(stderr, "Wiretap: %s\n", error);
        }
        return 1;
    }
    if ((size_t)options.field > saved.detail.field_count) {
        (void)fprintf(stderr, "Wiretap: select a listed field number (this packet has %zu fields).\n",
                      saved.detail.field_count);
        return 2;
    }
    packet_detail_render(stdout, options.selected, &saved.detail, options.field);
    return ferror(stdout) == 0 && fflush(stdout) == 0 ? 0 : 1;
}
