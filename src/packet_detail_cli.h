#ifndef WIRETAP_PACKET_DETAIL_CLI_H
#define WIRETAP_PACKET_DETAIL_CLI_H

/* wiretap --detail <packet> [--field N] [--] <file.pcap> */
int packet_detail_command(int argc, char **argv);
/* wiretap --detail-view [--packet N] [--field N] [--] <file.pcap> */
int packet_detail_view_command(int argc, char **argv);

#endif
