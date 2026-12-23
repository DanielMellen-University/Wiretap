#include "packet.h"

static uint16_t big16(const uint8_t *bytes)
{
    return (uint16_t)((uint16_t)(bytes[0] << 8) | (uint16_t)bytes[1]);
}

static void decode_tcp(Packet *packet, const uint8_t *data,
                       size_t available, size_t declared)
{
    size_t header_bytes;

    packet->transport_name = "TCP";
    if (packet->later_fragment) {
        return;
    }
    if (available < 20) {
        packet->note = "truncated TCP header";
        return;
    }
    header_bytes = (size_t)(data[12] >> 4) * 4u;
    if (header_bytes < 20 || (!packet->fragmented && header_bytes > declared)) {
        packet->note = "invalid TCP header length";
        return;
    }
    if (available < header_bytes) {
        packet->note = "truncated TCP options";
        return;
    }
    packet->has_ports = true;
    packet->source_port = big16(data);
    packet->destination_port = big16(data + 2);
    packet->tcp_flags = data[13];
    if (!packet->fragmented && available == declared && available > header_bytes) {
        packet->application = data + header_bytes;
        packet->application_length = available - header_bytes;
    }
}

static void decode_icmp(Packet *packet, const uint8_t *data, size_t available, bool v6)
{
    packet->transport_name = v6 ? "ICMPv6" : "ICMP";
    if (packet->later_fragment) {
        return;
    }
    if (available < 4) {
        packet->note = v6 ? "truncated ICMPv6 header" : "truncated ICMP header";
        return;
    }
    if (data[1] == 0 && available < 8 &&
        ((!v6 && (data[0] == 0 || data[0] == 8)) ||
         (v6 && (data[0] == 128 || data[0] == 129)))) {
        packet->note = "truncated ping header";
        return;
    }
    packet->has_icmp = true;
    packet->icmp_type = data[0];
    packet->icmp_code = data[1];
    if (!packet->fragmented && data[1] == 0 &&
        ((!v6 && (data[0] == 0 || data[0] == 8)) ||
         (v6 && (data[0] == 128 || data[0] == 129)))) {
        /* Echo pairs have a common identifier; errors do not carry one here. */
        packet->has_echo_id = true;
        packet->echo_id = big16(data + 4);
    }
}

static void decode_transport(Packet *packet, const uint8_t *data,
                             size_t available, size_t declared)
{
    uint16_t length;
    if ((packet->family == 4 && packet->ip_protocol == 1) ||
        (packet->family == 6 && packet->ip_protocol == 58)) {
        decode_icmp(packet, data, available, packet->family == 6);
        return;
    }
    if (packet->ip_protocol == 6) {
        decode_tcp(packet, data, available, declared);
        return;
    }
    if (packet->ip_protocol != 17) {
        return;
    }
    packet->transport_name = "UDP";
    if (packet->later_fragment) {
        return;
    }
    if (available < 8) {
        packet->note = "truncated UDP header";
        return;
    }
    length = big16(data + 4);
    if (length < 8 || (!packet->fragmented && length > declared)) {
        packet->note = "invalid UDP length";
        return;
    }
    packet->has_ports = true;
    packet->source_port = big16(data);
    packet->destination_port = big16(data + 2);
    if (!packet->fragmented && available < length) {
        packet->note = "truncated UDP datagram";
    } else if (!packet->fragmented && available == declared && length > 8) {
        packet->application = data + 8;
        packet->application_length = (size_t)length - 8u;
    }
}

static void decode_ipv4(Packet *packet, const uint8_t *data, size_t length)
{
    size_t header_bytes;
    size_t total_bytes;
    uint16_t fragments;

    if (length < 20) {
        packet->note = "truncated IPv4 header";
        return;
    }
    header_bytes = (size_t)(data[0] & 15u) * 4u;
    total_bytes = big16(data + 2);
    if ((data[0] >> 4) != 4 || header_bytes < 20 || total_bytes < header_bytes) {
        packet->note = "invalid IPv4 header";
        return;
    }
    if (length < header_bytes) {
        packet->note = "truncated IPv4 options";
        return;
    }
    packet->family = 4;
    packet->source_ip = data + 12;
    packet->destination_ip = data + 16;
    packet->ip_protocol = data[9];
    fragments = big16(data + 6);
    packet->later_fragment = (fragments & 0x1fffu) != 0;
    packet->fragmented = packet->later_fragment || (fragments & 0x2000u) != 0;
    if (length < total_bytes) {
        packet->note = "truncated IPv4 packet";
    }
    if (total_bytes > header_bytes) {
        size_t available = (length < total_bytes ? length : total_bytes) - header_bytes;
        decode_transport(packet, data + header_bytes, available, total_bytes - header_bytes);
    }
}

static bool ipv6_extension(uint8_t protocol)
{
    return protocol == 0 || protocol == 43 || protocol == 44 || protocol == 60;
}

static void decode_ipv6(Packet *packet, const uint8_t *data, size_t length)
{
    size_t declared;
    size_t available;
    unsigned extensions = 0;
    bool seen_fragment = false;

    if (length < 40) {
        packet->note = "truncated IPv6 header";
        return;
    }
    if ((data[0] >> 4) != 6) {
        packet->note = "invalid IPv6 header";
        return;
    }
    packet->family = 6;
    packet->source_ip = data + 8;
    packet->destination_ip = data + 24;
    packet->ip_protocol = data[6];
    declared = big16(data + 4);
    available = length - 40;
    data += 40;
    if (available < declared) {
        packet->note = "truncated IPv6 packet";
    } else {
        available = declared;
    }
    while (ipv6_extension(packet->ip_protocol)) {
        size_t extension_length;
        bool fragment = packet->ip_protocol == 44;

        if (extensions++ == 8) {
            packet->note = "more than eight IPv6 extension headers; transport not decoded";
            return;
        }
        if (available < 8) {
            packet->note = "truncated IPv6 extension header";
            return;
        }
        extension_length = fragment ? 8u : ((size_t)data[1] + 1u) * 8u;
        if (available < extension_length) {
            packet->note = "truncated IPv6 extension header";
            return;
        }
        packet->ip_protocol = data[0];
        if (fragment) {
            uint16_t flags = big16(data + 2);
            if (seen_fragment) {
                packet->note = "more than one IPv6 fragment header";
                return;
            }
            seen_fragment = true;
            packet->later_fragment = (flags & 0xfff8u) != 0;
            packet->fragmented = packet->later_fragment || (flags & 1u) != 0;
            if (packet->later_fragment) {
                return;
            }
        }
        data += extension_length;
        available -= extension_length;
        declared -= extension_length;
    }
    if (declared != 0) {
        decode_transport(packet, data, available, declared);
    }
}

Packet packet_decode(const uint8_t *data, size_t length, uint32_t linktype)
{
    Packet packet = {0};
    size_t offset = 14;

    uint32_t type = linktype & 0xffffu;

    if (type == 101u || type == 228u || type == 229u) {
        unsigned version = length != 0 ? data[0] >> 4 : 0;
        if ((type == 101u && version == 4) || type == 228u) {
            decode_ipv4(&packet, data, length);
        } else if ((type == 101u && version == 6) || type == 229u) {
            decode_ipv6(&packet, data, length);
        } else {
            packet.note = "raw IP packet has no supported IP header";
        }
        return packet;
    }
    if (type != 1u) {
        packet.note = "unsupported link type; no packet decode";
        return packet;
    }
    if (length < 14) {
        packet.note = "truncated Ethernet header";
        return packet;
    }

    packet.destination_mac = data;
    packet.source_mac = data + 6;
    packet.ether_type = big16(data + 12);
    while (packet.ether_type == 0x8100u || packet.ether_type == 0x88a8u) {
        if (packet.vlan_count == sizeof packet.vlan_ids / sizeof packet.vlan_ids[0]) {
            packet.note = "more than two VLAN tags; inner packet not decoded";
            return packet;
        }
        if (length - offset < 4) {
            packet.note = "truncated VLAN tag";
            return packet;
        }
        packet.vlan_ids[packet.vlan_count++] = (uint16_t)(big16(data + offset) & 0x0fffu);
        packet.ether_type = big16(data + offset + 2);
        offset += 4;
    }
    if (packet.ether_type == 0x0800u) {
        decode_ipv4(&packet, data + offset, length - offset);
    } else if (packet.ether_type == 0x86ddu) {
        decode_ipv6(&packet, data + offset, length - offset);
    }
    return packet;
}

static void print_mac(FILE *out, const uint8_t *mac)
{
    fprintf(out, "%02x:%02x:%02x:%02x:%02x:%02x", (unsigned)mac[0],
        (unsigned)mac[1], (unsigned)mac[2], (unsigned)mac[3],
        (unsigned)mac[4], (unsigned)mac[5]);
}

static void print_ipv4(FILE *out, const uint8_t *ip)
{
    fprintf(out, "%u.%u.%u.%u", (unsigned)ip[0], (unsigned)ip[1],
        (unsigned)ip[2], (unsigned)ip[3]);
}

static void print_ipv6(FILE *out, const uint8_t *ip)
{
    uint16_t words[8];
    size_t run_start = 0;
    size_t run_length = 0;
    size_t best_start = 0;
    size_t best_length = 0;

    for (size_t word = 0; word < 8; ++word) {
        words[word] = big16(ip + word * 2u);
        if (words[word] == 0) {
            if (run_length == 0) {
                run_start = word;
            }
            ++run_length;
            if (run_length > best_length) {
                best_start = run_start;
                best_length = run_length;
            }
        } else {
            run_length = 0;
        }
    }
    if (best_length < 2) {
        best_length = 0;
    }
    for (size_t word = 0; word < 8;) {
        if (best_length != 0 && word == best_start) {
            fputs("::", out);
            word += best_length;
            continue;
        }
        if (word != 0 && (best_length == 0 || word != best_start + best_length)) {
            fputc(':', out);
        }
        fprintf(out, "%x", (unsigned)words[word++]);
    }
}

void packet_print_endpoint(FILE *out, const Packet *packet, bool source)
{
    if (packet->family == 4) {
        print_ipv4(out, source ? packet->source_ip : packet->destination_ip);
    } else if (packet->family == 6) {
        print_ipv6(out, source ? packet->source_ip : packet->destination_ip);
    } else if (packet->source_mac != NULL) {
        print_mac(out, source ? packet->source_mac : packet->destination_mac);
    } else {
        fputs("-", out);
    }
}

static void print_tcp_flags(FILE *out, uint8_t flags)
{
    static const char *const names[] = {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"};
    const char *separator = " [";

    for (unsigned bit = 0; bit < 8; ++bit) {
        if ((flags & (1u << bit)) != 0) {
            fprintf(out, "%s%s", separator, names[bit]);
            separator = ",";
        }
    }
    if (flags != 0) {
        fputc(']', out);
    }
}

void packet_print(FILE *out, const Packet *packet)
{
    if (packet->source_mac != NULL) {
        fputs(" | Ethernet ", out);
        print_mac(out, packet->source_mac);
        fputs(" -> ", out);
        print_mac(out, packet->destination_mac);
        for (unsigned i = 0; i < packet->vlan_count; ++i) {
            fprintf(out, " | VLAN %u", (unsigned)packet->vlan_ids[i]);
        }
        fprintf(out, " | type 0x%04x", (unsigned)packet->ether_type);
    }
    if (packet->family != 0) {
        void (*print_ip)(FILE *, const uint8_t *) =
            packet->family == 4 ? print_ipv4 : print_ipv6;
        fprintf(out, " | IPv%u ", packet->family);
        print_ip(out, packet->source_ip);
        fputs(" -> ", out);
        print_ip(out, packet->destination_ip);
        if (packet->transport_name != NULL) {
            fprintf(out, " | %s", packet->transport_name);
        } else {
            fprintf(out, " | IP protocol %u", (unsigned)packet->ip_protocol);
        }
        if (packet->has_ports) {
            fprintf(out, " %u -> %u", (unsigned)packet->source_port,
                (unsigned)packet->destination_port);
            if (packet->ip_protocol == 6) {
                print_tcp_flags(out, packet->tcp_flags);
            }
        }
        if (packet->has_icmp) {
            const char *label = NULL;
            if ((packet->family == 4 && packet->icmp_type == 8) ||
                (packet->family == 6 && packet->icmp_type == 128)) {
                label = "echo request (ping)";
            } else if ((packet->family == 4 && packet->icmp_type == 0) ||
                (packet->family == 6 && packet->icmp_type == 129)) {
                label = "echo reply (ping)";
            }
            if (label != NULL) {
                fprintf(out, " %s", label);
            }
            fprintf(out, " type %u code %u", (unsigned)packet->icmp_type,
                (unsigned)packet->icmp_code);
        }
        if (packet->fragmented) {
            fputs(" | fragment", out);
        }
    }
    if (packet->note != NULL) {
        fprintf(out, " | %s", packet->note);
    }
}
