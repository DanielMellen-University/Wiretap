#include "packet_detail_cli.h"
#include "packet_detail_file.h"
#include "packet_detail_render.h"
#include "packet_detail_view.h"
#include "terminal.h"

#include <stdio.h>
#include <string.h>

int packet_detail_command(int argc, char **argv)
{
    uint64_t number = 0;
    uint64_t field = 0;
    const char *path = NULL;
    bool flags = true;
    DetailCapture capture;
    const char *error;
    if (argc < 1 || !packet_detail_parse_number(argv[0], &number)) {
        fputs("Wiretap: --detail needs a positive packet number and a saved PCAP file.\n", stderr);
        return 2;
    }
    for (int i = 1; i < argc; ++i) {
        const char *arg = argv[i];
        if (flags && strcmp(arg, "--") == 0) {
            flags = false;
        } else if (flags && strcmp(arg, "--field") == 0) {
            if (i + 1 == argc || !packet_detail_parse_number(argv[i + 1], &field) ||
                field > PACKET_DETAIL_MAX_FIELDS) {
                fputs("Wiretap: --field needs a field number from 1 to 128.\n", stderr);
                return 2;
            }
            ++i;
        } else if (path == NULL && (!flags || arg[0] != '-')) {
            path = arg;
        } else {
            fputs("Wiretap: --detail needs a positive packet number and a saved PCAP file.\n", stderr);
            return 2;
        }
    }
    if (path == NULL) {
        fputs("Wiretap: --detail needs a positive packet number and a saved PCAP file.\n", stderr);
        return 2;
    }
    error = packet_detail_load(path, &capture);
    if (error != NULL) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    if (number > capture.count) {
        fprintf(stderr, "Wiretap: packet %llu does not exist; this capture has %zu packets.\n",
                (unsigned long long)number, capture.count);
        packet_detail_free(&capture);
        return 1;
    }
    {
        const DetailPacket *packet = &capture.packets[number - 1u];
        PacketDetail detail = packet_detail_decode(packet->data, packet->captured,
                                                   packet->original, capture.linktype);
        DetailRenderOptions options;
        if (field > detail.field_count) {
            fprintf(stderr, "Wiretap: field %llu does not exist; packet %llu has %zu fields.\n",
                    (unsigned long long)field, (unsigned long long)number, detail.field_count);
            packet_detail_free(&capture);
            return 1;
        }
        options.number = number;
        options.selected_field = (size_t)field;
        options.ansi = false;
        options.max_byte_lines = 0;
        options.width = terminal_columns();
        packet_detail_render(stdout, &detail, &options);
    }
    packet_detail_free(&capture);
    return ferror(stdout) ? 1 : 0;
}

int packet_detail_view_command(int argc, char **argv)
{
    uint64_t packet = 1;
    uint64_t field = 0;
    const char *path = NULL;
    bool flags = true;
    for (int i = 0; i < argc; ++i) {
        const char *arg = argv[i];
        if (flags && strcmp(arg, "--") == 0) {
            flags = false;
        } else if (flags && strcmp(arg, "--packet") == 0) {
            if (i + 1 == argc || !packet_detail_parse_number(argv[i + 1], &packet)) {
                fputs("Wiretap: --packet needs a positive packet number.\n", stderr);
                return 2;
            }
            ++i;
        } else if (flags && strcmp(arg, "--field") == 0) {
            if (i + 1 == argc || !packet_detail_parse_number(argv[i + 1], &field) ||
                field > PACKET_DETAIL_MAX_FIELDS) {
                fputs("Wiretap: --field needs a field number from 1 to 128.\n", stderr);
                return 2;
            }
            ++i;
        } else if (path == NULL && (!flags || arg[0] != '-')) {
            path = arg;
        } else {
            fputs("Wiretap: --detail-view needs a saved PCAP file.\n", stderr);
            return 2;
        }
    }
    if (path == NULL) {
        fputs("Wiretap: --detail-view needs a saved PCAP file.\n", stderr);
        return 2;
    }
    return packet_detail_view_run(path, (size_t)(packet - 1u), (size_t)field);
}
