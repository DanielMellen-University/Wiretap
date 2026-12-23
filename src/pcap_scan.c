#include "pcap_scan.h"

enum { GLOBAL_HEADER = 24, RECORD_HEADER = 16 };

void pcap_scan_start(PcapScan *scan)
{
    *scan = (PcapScan){0, GLOBAL_HEADER};
}

CaptureNext pcap_scan_next(PcapScan *scan, Capture *source, Record *record, const char **error)
{
    uint32_t remaining = PCAP_SCAN_BYTES - scan->bytes;
    bool may_fit = remaining >= RECORD_HEADER && scan->records < PCAP_SCAN_RECORDS;
    CaptureNext next = capture_next_bounded(source, record, error,
        may_fit ? remaining - RECORD_HEADER : 0u);

    /* Look for EOF at exactly the boundary; never read another packet body. */
    if (next == CAPTURE_NEXT_OK && !may_fit) {
        return CAPTURE_NEXT_LIMIT;
    }
    if (next == CAPTURE_NEXT_OK) {
        ++scan->records;
        scan->bytes += RECORD_HEADER + record->captured;
    }
    return next;
}
