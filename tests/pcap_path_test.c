#include "pcap_path.h"

#include <stdlib.h>
#include <stdio.h>
#include <string.h>

static void check(int condition)
{
    if (!condition) {
        fputs("PCAP path assertion failed.\n", stderr);
        exit(1);
    }
}

int main(void)
{
    PcapPath path;
    static const char *const bad_windows[] = {
        "\\\\server\\share\\copy.pcap", "\\\\?\\C:\\copy.pcap", "\\\\.\\NUL",
        "\\copy.pcap", "C:copy.pcap", "copy.pcap:stream", "CONOUT$.pcap",
        "NUL .pcap", "COM1.pcap", "LPT\xc2\xb2.pcap", "path.\\copy.pcap",
        "path \\copy.pcap", "C:\\..\\copy.pcap"
    };
    static const char *const bad_posix[] = {
        "", "/", ".", "../copy.pcap", "real/../copy.pcap", "file.pcap/",
        "//server/share/file.pcap", "a//copy.pcap", "path\nwith-break.pcap"
    };
    for (size_t i = 0; i < sizeof bad_windows / sizeof bad_windows[0]; ++i) {
        check(!pcap_path_parse(&path, bad_windows[i], true));
    }
    for (size_t i = 0; i < sizeof bad_posix / sizeof bad_posix[0]; ++i) {
        check(!pcap_path_parse(&path, bad_posix[i], false));
    }
    check(pcap_path_parse(&path, "./kept packets/Copy.PCAP", false));
    check(!path.absolute && path.count == 2 && pcap_path_export_name(&path));
    check(strcmp(path.names + path.offsets[0], "kept packets") == 0);
    check(pcap_path_parse(&path, "c:\\Users\\fixture\\copy.pcap", true));
    check(path.absolute && path.drive == 'C' && path.count == 3 && pcap_path_export_name(&path));
    check(pcap_path_parse(&path, "copy.pcapng", false));
    check(!pcap_path_export_name(&path));
    return 0;
}
