#include "pcap_copy.h"
#include "pcap_write.h"

PcapCopyResult pcap_copy(Capture *source, FILE *stage, PcapScan *scan)
{
    PcapCopyResult result = {0};
    Record record;
    pcap_scan_start(scan);
    if (!pcap_can_export(source)) {
        result.error = "Unsupported export link type, header flags, or snapshot above 256 KiB.";
        return result;
    }
    if (!pcap_write_header(stage, source)) {
        result.error = "Cannot write the staged PCAP header.";
        return result;
    }
    for (;;) {
        const char *error = NULL;
        CaptureNext next = pcap_scan_next(scan, source, &record, &error);
        if (next == CAPTURE_NEXT_END) {
            return result;
        }
        if (next == CAPTURE_NEXT_LIMIT) {
            result.error = "Save is limited to 4,096 records and 64 MiB per file; nothing was exported.";
        } else if (next == CAPTURE_NEXT_ERROR) {
            result.record = scan->records + 1u;
            result.error = error;
        } else if (record.original > PCAP_EXPORT_ORIGINAL) {
            result.record = scan->records;
            result.error = "Original packet length exceeds the 128 MiB interoperability limit.";
        } else if (!pcap_write_record(stage, &record)) {
            result.record = scan->records;
            result.error = "Cannot write the staged PCAP packet.";
        } else {
            continue;
        }
        return result;
    }
}
