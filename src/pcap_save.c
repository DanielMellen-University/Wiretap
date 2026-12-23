#include "pcap_save.h"
#include "pcap_copy.h"
#include "pcap_local.h"
#include "pcap_write.h"

#include <inttypes.h>
#include <string.h>

static int save_selected(const char *input, const char *destination)
{
    Capture source;
    FILE *file = NULL;
    PcapStage stage;
    PcapScan scan;
    PcapCopyResult copied;
    const char *error = pcap_local_read(input, &file);

    if (error == NULL) {
        error = capture_open_stream(&source, file);
    }
    if (error != NULL) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    if (!pcap_can_export(&source)) {
        capture_close(&source);
        fputs("Wiretap: This classic PCAP link type or header flag cannot be exported.\n", stderr);
        return 1;
    }
    error = pcap_stage_open(&stage, destination);
    if (error != NULL) {
        capture_close(&source);
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    copied = pcap_copy(&source, stage.file, &scan);
    capture_close(&source);
    if (copied.error != NULL) {
        pcap_stage_abort(&stage);
        if (copied.record != 0) {
            fprintf(stderr, "Wiretap: Packet %" PRIu32 ": %s\n", copied.record, copied.error);
        } else {
            fprintf(stderr, "Wiretap: %s\n", copied.error);
        }
        return 1;
    }
    error = pcap_stage_commit(&stage);
    if (error != NULL) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    printf("Saved %" PRIu32 " records in %" PRIu32 " bytes of classic PCAP.\n", scan.records, scan.bytes);
    return 0;
}

int pcap_save_command(int argc, char **argv)
{
    bool separated = argc == 4 && strcmp(argv[1], "--") == 0;
    int first = separated ? 2 : 1;
    if ((argc != 3 && !separated) || strcmp(argv[0], "--authorized") != 0 ||
        argv[first][0] == '\0' || argv[first + 1][0] == '\0' ||
        strcmp(argv[first], "-") == 0 || strcmp(argv[first + 1], "-") == 0 ||
        (!separated && (argv[first][0] == '-' || argv[first + 1][0] == '-'))) {
        fputs("Usage: wiretap save --authorized [--] <owned-input.pcap> <new-output.pcap>\n"
              "Save only an existing capture you own or have permission to copy, to a private local path.\n",
            stderr);
        return 2;
    }
    return save_selected(argv[first], argv[first + 1]);
}
