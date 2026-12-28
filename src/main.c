#include "capture.h"
#include "packet.h"
#include "live.h"
#include "interfaces.h"
#include "picker.h"
#include "summary.h"
#include "view.h"
#include "conversation_view.h"
#include "bandwidth_file.h"
#include "pcap_cli.h"
#include <inttypes.h>
#include <stdio.h>
#include <string.h>
#include "packet_detail_cli.h"
#include "help_text.h"

static void usage(FILE *out)
{
    fputs("Usage: wiretap [--summary | --limit N] [--] <file.pcap>\n"
          "Usage: wiretap [--help | --intro | --version | --list-interfaces]\n"
          "Usage: wiretap [--interface <name|number> [--authorized]]\n"
          "Usage: wiretap --pick-interface\n"
          "Usage: wiretap --view-recorded <file.pcap>\n"
          "Usage: wiretap --detail <packet-number> [--field N] [--] <file.pcap>\n"
          "Usage: wiretap --detail-view [--packet N] [--field N] [--] <file.pcap>\n"
          "Usage: wiretap --bandwidth [--packets] [--local <IP>] [--] <file.pcap>\n"
          "Usage: wiretap --follow <file.pcap>\n"
          "Usage: wiretap --follow-record <packet-number> <file.pcap>\n"
          "Usage: wiretap --capture-summary <local-interface> --authorized\n"
          "Usage: wiretap open [--summary | --limit N] [--] <file.pcap>\n"
          "Usage: wiretap record <interface> --authorized --save <file.pcap>\n", out);
}

static int local_summary(const char *selector)
{
    FrameList list = {0};
    Summary summary = {0};
    const char *error = live_platform_capture(selector, &list);

    if (error != NULL) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    for (size_t index = 0; index < list.count; ++index) {
        FrameObservation frame;
        if (frame_list_at(&list, index, &frame)) {
            summary_add_kind(&summary, frame.kind, frame.captured_bytes, frame.original_bytes);
        }
    }
    printf("Local capture summary | %zu retained metadata observations\n", list.count);
    if (list.discarded != 0) {
        printf("Older observations discarded: %zu\n", list.discarded);
    }
    summary_print(stdout, &summary);
    return 0;
}

static bool parse_limit(const char *arg, uint64_t *limit)
{
    uint64_t value = 0;

    if (*arg == '\0') {
        return false;
    }
    for (; *arg != '\0'; ++arg) {
        uint64_t digit;
        if (*arg < '0' || *arg > '9') {
            return false;
        }
        digit = (uint64_t)(*arg - '0');
        if (value > (UINT64_MAX - digit) / 10u) {
            return false;
        }
        value = value * 10u + digit;
    }
    *limit = value;
    return value > 0;
}

int main(int argc, char *argv[])
{
    const char *path = NULL;
    uint64_t limit = 25;
    bool summary_only = false;
    bool limit_set = false;
    bool options = true;

    if (argc >= 2 && strcmp(argv[1], "record") == 0) {
        return pcap_cli_record(argc - 1, argv + 1);
    }
    if (argc >= 2 && strcmp(argv[1], "open") == 0) {
        if (argc == 2) {
            fputs("Wiretap: open needs one saved PCAP file.\n", stderr);
            usage(stderr);
            return 2;
        }
        /* Drop the verb so open accepts the same options as the default preview. */
        argv[1] = argv[0];
        ++argv;
        --argc;
    }
    if (argc == 1 && terminal_available()) {
        return picker_live(NULL, false);
    }
    if (argc >= 2 && strcmp(argv[1], "--interface") == 0) {
        bool authorized = argc == 4 && strcmp(argv[3], "--authorized") == 0;
        if ((argc != 3 && !authorized) || argv[2][0] == '\0' || argv[2][0] == '-') {
            fputs("Wiretap: choose an interface name or number. Use --authorized only if you have permission.\n",
                  stderr);
            return 2;
        }
        return picker_live(argv[2], authorized);
    }
    if (argc == 2 && strcmp(argv[1], "--pick-interface") == 0) {
        return picker_preview();
    }
    if (argc == 3 && strcmp(argv[1], "--view-recorded") == 0) {
        return view_recorded(argv[2]);
    }
    if (argc >= 2 && strcmp(argv[1], "--detail") == 0) {
        return packet_detail_command(argc - 2, argv + 2);
    }
    if (argc >= 2 && strcmp(argv[1], "--detail-view") == 0) {
        return packet_detail_view_command(argc - 2, argv + 2);
    }
    if (argc >= 2 && strcmp(argv[1], "--bandwidth") == 0) {
        return bandwidth_file(argc - 2, argv + 2);
    }
    if (argc >= 2 && strcmp(argv[1], "--follow") == 0) {
        if (argc != 3) {
            fputs("Wiretap: --follow needs one saved PCAP file.\n", stderr);
            return 2;
        }
        return conversation_view_select(argv[2]);
    }
    if (argc >= 2 && strcmp(argv[1], "--follow-record") == 0) {
        uint64_t selected;
        if (argc != 4 || !parse_limit(argv[2], &selected) || selected > UINT32_MAX) {
            fputs("Wiretap: --follow-record needs a positive packet number and a saved PCAP file.\n", stderr);
            return 2;
        }
        return conversation_view_record(argv[3], (uint32_t)selected);
    }
    if (argc == 2 && strcmp(argv[1], "--list-interfaces") == 0) {
        InterfaceList list = {0};
        const char *error = interfaces_read(&list);
        if (error != NULL) {
            fprintf(stderr, "Wiretap: %s\n", error);
            return 1;
        }
        interfaces_print(stdout, &list);
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--version") == 0) {
        puts("Wiretap 0.1.0");
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--help") == 0) {
        usage(stdout);
        fputc('\n', stdout);
        help_print(stdout, 0);
        fputc('\n', stdout);
        help_permissions_print(stdout, 0);
        return 0;
    }
    if (argc == 2 && strcmp(argv[1], "--intro") == 0) {
        intro_print(stdout, 0);
        return 0;
    }
    if (argc >= 2 && strcmp(argv[1], "--capture-summary") == 0) {
        if (argc != 4 || argv[2][0] == '\0' || argv[2][0] == '-' ||
            strcmp(argv[3], "--authorized") != 0) {
            fputs("Wiretap: select one local interface and confirm authorization.\n", stderr);
            usage(stderr);
            return 2;
        }
        return local_summary(argv[2]);
    }
    for (int index = 1; index < argc; ++index) {
        const char *arg = argv[index];
        if (options && strcmp(arg, "--") == 0) {
            options = false;
        } else if (options && strcmp(arg, "--summary") == 0 && !summary_only) {
            summary_only = true;
        } else if (options && strcmp(arg, "--limit") == 0 && !limit_set) {
            if (++index == argc || !parse_limit(argv[index], &limit)) {
                fputs("Wiretap: --limit must be a positive whole number.\n", stderr);
                return 2;
            }
            limit_set = true;
        } else if (path == NULL && (!options || arg[0] != '-')) {
            path = arg;
        } else {
            usage(stderr);
            return 2;
        }
    }
    if (path == NULL || (summary_only && limit_set)) {
        usage(stderr);
        return 2;
    }
    return pcap_cli_preview(path, limit, summary_only);
}
