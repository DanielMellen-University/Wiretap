#include "pcap_local.h"

#include <stdlib.h>
#if !defined(_WIN32)
#include <sys/stat.h>
#endif

static void check(int condition, const char *explanation)
{
    if (!condition) {
        fprintf(stderr, "PCAP staging: %s\n", explanation);
        exit(1);
    }
}

static void check_byte(const char *name, int expected)
{
    FILE *file = fopen(name, "rb");
    check(file != NULL, "final name must be readable");
    check(fgetc(file) == expected && fgetc(file) == EOF && !ferror(file),
        "final bytes must be unchanged");
    check(fclose(file) == 0, "cannot close fixture");
}

int main(void)
{
    const char name[] = "wiretap-pcap-stage-concurrent.pcap";
    PcapStage output;
    FILE *late;
    const char *error = pcap_stage_open(&output, name);
    check(error == NULL, error == NULL ? "" : error);
    check(fputc('P', output.file) == 'P', "cannot fill test stage");
    /* Simulate a second operation reserving the destination after we staged. */
    late = fopen(name, "wbx");
    check(late != NULL, "cannot exclusively reserve the concurrent destination");
    check(fputc('L', late) == 'L' && fclose(late) == 0, "cannot write competing fixture");
    check(pcap_stage_commit(&output) != NULL, "race must refuse to replace the late destination");
    check(output.file == NULL && output.state == NULL, "failed publication must close the stage");
    check_byte(name, 'L');
    check(remove(name) == 0, "cannot remove competing fixture");

    error = pcap_stage_open(&output, name);
    check(error == NULL, error == NULL ? "" : error);
    check(fputc('P', output.file) == 'P', "cannot fill replacement-free stage");
    error = pcap_stage_commit(&output);
    check(error == NULL, error == NULL ? "" : error);
    check_byte(name, 'P');
#if !defined(_WIN32)
    {
        struct stat info;
        check(stat(name, &info) == 0 && (info.st_mode & (S_IRWXG | S_IRWXO)) == 0,
            "export must not be readable by another account by default");
    }
#endif
    check(remove(name) == 0, "cannot remove completed fixture");
    return 0;
}
