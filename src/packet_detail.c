#include "packet_detail.h"

#include <stdio.h>
#include <string.h>

typedef struct {
    PacketDetail *detail;
    const uint8_t *data;
    size_t captured;
    size_t layer;
} Builder;

static uint32_t big_endian(const uint8_t *bytes, size_t width)
{
    uint32_t value = 0;
    for (size_t i = 0; i < width; ++i) {
        value = (value << 8) | bytes[i];
    }
    return value;
}

static void note(Builder *b, const char *message, size_t offset)
{
    PacketDetail *d = b->detail;
    if (d->note_count < sizeof d->notes / sizeof d->notes[0]) {
        d->notes[d->note_count] = message;
        d->note_offsets[d->note_count] = offset;
        ++d->note_count;
    }
}

static size_t start_layer(Builder *b, const char *name, size_t offset)
{
    PacketDetail *d = b->detail;
    DetailLayer *layer;
    if (d->layer_count == PACKET_DETAIL_MAX_LAYERS) {
        return PACKET_DETAIL_MAX_LAYERS;
    }
    layer = &d->layers[d->layer_count];
    layer->name = name;
    layer->offset = offset;
    layer->length = 0;
    layer->first_field = d->field_count;
    layer->field_count = 0;
    b->layer = d->layer_count;
    return d->layer_count++;
}

/* Add a field of the given full width. Returns false when no byte of it was captured. */
static bool add_field(Builder *b, const char *name, const char *explanation,
                      size_t offset, size_t width, const char *value)
{
    PacketDetail *d = b->detail;
    DetailField *field;
    size_t present;
    if (d->field_count == PACKET_DETAIL_MAX_FIELDS || b->layer >= d->layer_count) {
        return false;
    }
    if (offset >= b->captured) {
        return false;
    }
    present = b->captured - offset;
    if (present > width) {
        present = width;
    }
    field = &d->fields[d->field_count++];
    field->name = name;
    field->explanation = explanation;
    field->offset = offset;
    field->length = present;
    field->width = width;
    (void)snprintf(field->value, sizeof field->value, "%s", value);
    ++d->layers[b->layer].field_count;
    if (offset + present > d->layers[b->layer].offset + d->layers[b->layer].length) {
        d->layers[b->layer].length = offset + present - d->layers[b->layer].offset;
    }
    return present == width;
}

static bool read_number(Builder *b, size_t offset, size_t width, uint32_t *value)
{
    if (offset > b->captured || width > b->captured - offset) {
        return false;
    }
    *value = big_endian(b->data + offset, width);
    return true;
}

static void format_partial(char *out, size_t size, const uint8_t *bytes, size_t present)
{
    size_t used = 0;
    used += (size_t)snprintf(out, size, "partial:");
    for (size_t i = 0; i < present && used + 4 < size; ++i) {
        used += (size_t)snprintf(out + used, size - used, " %02x", (unsigned)bytes[i]);
    }
}

static void number_field(Builder *b, const char *name, const char *explanation,
                         size_t offset, size_t width, const char *suffix)
{
    char value[PACKET_DETAIL_VALUE_SIZE];
    uint32_t number;
    if (read_number(b, offset, width, &number)) {
        (void)snprintf(value, sizeof value, "%lu (0x%0*lx)%s", (unsigned long)number,
                       (int)(width * 2u), (unsigned long)number, suffix != NULL ? suffix : "");
    } else if (offset < b->captured) {
        format_partial(value, sizeof value, b->data + offset, b->captured - offset);
    } else {
        return;
    }
    (void)add_field(b, name, explanation, offset, width, value);
}

static void mac_field(Builder *b, const char *name, const char *explanation, size_t offset)
{
    char value[PACKET_DETAIL_VALUE_SIZE];
    if (offset + 6u <= b->captured) {
        const uint8_t *m = b->data + offset;
        (void)snprintf(value, sizeof value, "%02x:%02x:%02x:%02x:%02x:%02x",
                       (unsigned)m[0], (unsigned)m[1], (unsigned)m[2],
                       (unsigned)m[3], (unsigned)m[4], (unsigned)m[5]);
    } else if (offset < b->captured) {
        format_partial(value, sizeof value, b->data + offset, b->captured - offset);
    } else {
        return;
    }
    (void)add_field(b, name, explanation, offset, 6u, value);
}

static void ipv4_text(char *out, size_t size, const uint8_t *ip)
{
    (void)snprintf(out, size, "%u.%u.%u.%u", (unsigned)ip[0], (unsigned)ip[1],
                   (unsigned)ip[2], (unsigned)ip[3]);
}

static void ipv4_field(Builder *b, const char *name, const char *explanation, size_t offset)
{
    char value[PACKET_DETAIL_VALUE_SIZE];
    if (offset + 4u <= b->captured) {
        ipv4_text(value, sizeof value, b->data + offset);
    } else if (offset < b->captured) {
        format_partial(value, sizeof value, b->data + offset, b->captured - offset);
    } else {
        return;
    }
    (void)add_field(b, name, explanation, offset, 4u, value);
}

static void ipv6_field(Builder *b, const char *name, const char *explanation, size_t offset)
{
    char value[PACKET_DETAIL_VALUE_SIZE];
    if (offset + 16u <= b->captured) {
        size_t used = 0;
        for (size_t word = 0; word < 8; ++word) {
            uint32_t part = big_endian(b->data + offset + word * 2u, 2u);
            used += (size_t)snprintf(value + used, sizeof value - used, "%s%lx",
                                     word == 0 ? "" : ":", (unsigned long)part);
        }
    } else if (offset < b->captured) {
        format_partial(value, sizeof value, b->data + offset, b->captured - offset);
    } else {
        return;
    }
    (void)add_field(b, name, explanation, offset, 16u, value);
}

static const char *protocol_name(uint32_t protocol)
{
    switch (protocol) {
    case 1: return " (ICMP)";
    case 6: return " (TCP)";
    case 17: return " (UDP)";
    case 58: return " (ICMPv6)";
    case 0: return " (Hop-by-hop options)";
    case 43: return " (Routing)";
    case 44: return " (Fragment)";
    case 60: return " (Destination options)";
    default: return "";
    }
}

static const char *ethertype_name(uint32_t type)
{
    switch (type) {
    case 0x0800: return " (IPv4)";
    case 0x86dd: return " (IPv6)";
    case 0x0806: return " (ARP)";
    case 0x8100: return " (VLAN tag)";
    case 0x88a8: return " (stacked VLAN tag)";
    default: return "";
    }
}

static void bytes_field(Builder *b, const char *name, const char *explanation,
                        size_t offset, size_t width)
{
    char value[PACKET_DETAIL_VALUE_SIZE];
    size_t present;
    if (offset >= b->captured || width == 0) {
        return;
    }
    present = b->captured - offset;
    if (present > width) {
        present = width;
    }
    (void)snprintf(value, sizeof value, "%zu byte%s", present, present == 1 ? "" : "s");
    (void)add_field(b, name, explanation, offset, width, value);
}

static void decode_dns(Builder *b, size_t offset, size_t length);
static void decode_transport(Builder *b, size_t offset, size_t length, uint32_t protocol,
                             unsigned family, bool later_fragment);

static void decode_tcp(Builder *b, size_t offset, size_t length)
{
    uint32_t flags = 0;
    uint32_t header = 0;
    char value[PACKET_DETAIL_VALUE_SIZE];
    size_t header_bytes = 20;
    start_layer(b, "Transmission Control Protocol (TCP)", offset);
    number_field(b, "Source port", "The port number of the program that sent this segment.",
                 offset, 2, NULL);
    number_field(b, "Destination port", "The port number of the program this segment is meant for.",
                 offset + 2, 2, NULL);
    number_field(b, "Sequence number", "Position of the first data byte in this segment within the sender's stream.",
                 offset + 4, 4, NULL);
    number_field(b, "Acknowledgment number", "The next byte the sender expects to receive from the other side.",
                 offset + 8, 4, NULL);
    if (read_number(b, offset + 12, 1, &header)) {
        header_bytes = (size_t)(header >> 4) * 4u;
        (void)snprintf(value, sizeof value, "%lu bytes", (unsigned long)header_bytes);
        (void)add_field(b, "Header length", "Size of the TCP header, including any options.",
                        offset + 12, 1, value);
    } else {
        number_field(b, "Header length", "Size of the TCP header, including any options.",
                     offset + 12, 1, NULL);
    }
    if (read_number(b, offset + 13, 1, &flags)) {
        static const char *const names[] = {"FIN", "SYN", "RST", "PSH", "ACK", "URG", "ECE", "CWR"};
        size_t used = (size_t)snprintf(value, sizeof value, "0x%02lx", (unsigned long)flags);
        const char *separator = " [";
        for (unsigned bit = 0; bit < 8; ++bit) {
            if ((flags & (1u << bit)) != 0 && used < sizeof value) {
                used += (size_t)snprintf(value + used, sizeof value - used, "%s%s", separator, names[bit]);
                separator = ", ";
            }
        }
        if (separator[0] == ',' && used < sizeof value) {
            (void)snprintf(value + used, sizeof value - used, "]");
        }
        (void)add_field(b, "Flags", "Control bits: SYN starts a connection, ACK confirms received data, FIN closes, RST resets.",
                        offset + 13, 1, value);
    } else {
        number_field(b, "Flags", "Control bits: SYN starts a connection, ACK confirms received data, FIN closes, RST resets.",
                     offset + 13, 1, NULL);
    }
    number_field(b, "Window size", "How many more bytes the sender is willing to receive before waiting for an acknowledgment.",
                 offset + 14, 2, NULL);
    number_field(b, "Checksum", "Error check over the TCP header, data, and parts of the IP header.",
                 offset + 16, 2, NULL);
    number_field(b, "Urgent pointer", "Offset of urgent data, only meaningful when the URG flag is set.",
                 offset + 18, 2, NULL);
    if (header_bytes < 20) {
        note(b, "invalid TCP header length", offset + 12);
        return;
    }
    if (header_bytes > 20) {
        size_t options = header_bytes - 20u;
        if (options > length - (length > 20 ? 20 : length) && length >= 20) {
            options = length - 20u;
        }
        bytes_field(b, "Options", "Optional TCP settings such as the maximum segment size or window scaling.",
                    offset + 20, options);
    }
    if (length > header_bytes) {
        size_t payload = length - header_bytes;
        uint32_t sport = 0;
        uint32_t dport = 0;
        (void)read_number(b, offset, 2, &sport);
        (void)read_number(b, offset + 2, 2, &dport);
        if ((sport == 53 || dport == 53) && payload > 2) {
            decode_dns(b, offset + header_bytes + 2u, payload - 2u);
        } else {
            start_layer(b, "Data", offset + header_bytes);
            bytes_field(b, "Payload", "Application data carried by this segment, shown as raw bytes below.",
                        offset + header_bytes, payload);
        }
    }
}

static void decode_udp(Builder *b, size_t offset, size_t length)
{
    uint32_t declared = 0;
    uint32_t sport = 0;
    uint32_t dport = 0;
    size_t payload;
    start_layer(b, "User Datagram Protocol (UDP)", offset);
    number_field(b, "Source port", "The port number of the program that sent this datagram.",
                 offset, 2, NULL);
    number_field(b, "Destination port", "The port number of the program this datagram is meant for.",
                 offset + 2, 2, NULL);
    number_field(b, "Length", "Size of the UDP header plus its data, in bytes.",
                 offset + 4, 2, " bytes");
    number_field(b, "Checksum", "Error check over the UDP header, data, and parts of the IP header.",
                 offset + 6, 2, NULL);
    if (length <= 8) {
        return;
    }
    payload = length - 8u;
    if (read_number(b, offset + 4, 2, &declared) && declared >= 8 && declared - 8u < payload) {
        payload = declared - 8u;
    }
    (void)read_number(b, offset, 2, &sport);
    (void)read_number(b, offset + 2, 2, &dport);
    if (sport == 53 || dport == 53) {
        decode_dns(b, offset + 8u, payload);
    } else {
        start_layer(b, "Data", offset + 8u);
        bytes_field(b, "Payload", "Application data carried by this datagram, shown as raw bytes below.",
                    offset + 8u, payload);
    }
}

static const char *icmp_type_name(uint32_t type, bool v6)
{
    if (!v6) {
        switch (type) {
        case 0: return " (echo reply)";
        case 3: return " (destination unreachable)";
        case 8: return " (echo request)";
        case 11: return " (time exceeded)";
        default: return "";
        }
    }
    switch (type) {
    case 1: return " (destination unreachable)";
    case 2: return " (packet too big)";
    case 3: return " (time exceeded)";
    case 128: return " (echo request)";
    case 129: return " (echo reply)";
    case 133: return " (router solicitation)";
    case 134: return " (router advertisement)";
    case 135: return " (neighbor solicitation)";
    case 136: return " (neighbor advertisement)";
    default: return "";
    }
}

static void decode_icmp(Builder *b, size_t offset, size_t length, bool v6)
{
    uint32_t type = 0;
    bool have_type = read_number(b, offset, 1, &type);
    bool echo;
    char value[PACKET_DETAIL_VALUE_SIZE];
    start_layer(b, v6 ? "Internet Control Message Protocol v6 (ICMPv6)" :
                        "Internet Control Message Protocol (ICMP)", offset);
    if (have_type) {
        (void)snprintf(value, sizeof value, "%lu%s", (unsigned long)type, icmp_type_name(type, v6));
        (void)add_field(b, "Type", "The kind of control message, such as a ping request or an error report.",
                        offset, 1, value);
    } else {
        number_field(b, "Type", "The kind of control message, such as a ping request or an error report.",
                     offset, 1, NULL);
    }
    number_field(b, "Code", "A subtype that gives more detail about the message type.", offset + 1, 1, NULL);
    number_field(b, "Checksum", "Error check over the whole control message.", offset + 2, 2, NULL);
    echo = have_type && ((!v6 && (type == 0 || type == 8)) || (v6 && (type == 128 || type == 129)));
    if (echo) {
        number_field(b, "Identifier", "Matches replies with the ping request that caused them.", offset + 4, 2, NULL);
        number_field(b, "Sequence number", "Counts ping requests so replies can be paired and timed.", offset + 6, 2, NULL);
        if (length > 8) {
            start_layer(b, "Data", offset + 8u);
            bytes_field(b, "Ping data", "Optional filler bytes sent with the ping.", offset + 8u, length - 8u);
        }
    } else if (length > 4) {
        bytes_field(b, "Message body", "Type-specific information, often part of the packet that caused an error.",
                    offset + 4u, length - 4u);
    }
}

static void decode_transport(Builder *b, size_t offset, size_t length, uint32_t protocol,
                             unsigned family, bool later_fragment)
{
    if (length == 0 || offset >= b->captured) {
        return;
    }
    if (later_fragment) {
        note(b, "later fragment; transport header is in the first fragment", offset);
        start_layer(b, "Fragment data", offset);
        bytes_field(b, "Fragment bytes", "Continuation of a fragmented packet.", offset, length);
        return;
    }
    if ((family == 4 && protocol == 1) || (family == 6 && protocol == 58)) {
        decode_icmp(b, offset, length, family == 6);
    } else if (protocol == 6) {
        decode_tcp(b, offset, length);
    } else if (protocol == 17) {
        decode_udp(b, offset, length);
    } else {
        start_layer(b, "Data", offset);
        bytes_field(b, "Payload", "Data for a protocol Wiretap does not decode further.", offset, length);
    }
}

static void decode_dns_name(Builder *b, size_t *position, size_t end, size_t *start, size_t *span,
                            char *text, size_t text_size)
{
    size_t used = 0;
    size_t p = *position;
    *start = p;
    text[0] = '\0';
    while (p < end && p < b->captured) {
        uint8_t label = b->data[p];
        if (label == 0) {
            ++p;
            break;
        }
        if ((label & 0xc0u) == 0xc0u) {
            p += 2;
            if (used + 4 < text_size) {
                used += (size_t)snprintf(text + used, text_size - used, "%s(pointer)", used ? " " : "");
            }
            break;
        }
        ++p;
        if (used != 0 && used + 1 < text_size) {
            text[used++] = '.';
        }
        for (uint8_t i = 0; i < label && p < b->captured && p < end; ++i, ++p) {
            uint8_t ch = b->data[p];
            if (used + 1 < text_size) {
                text[used++] = (ch > 32 && ch < 127) ? (char)ch : '?';
            }
        }
        text[used] = '\0';
    }
    if (used == 0) {
        (void)snprintf(text, text_size, "(root)");
    }
    text[text_size - 1] = '\0';
    if (p > end) {
        p = end;
    }
    *span = p - *start;
    *position = p;
}

static const char *dns_type_name(uint32_t type)
{
    switch (type) {
    case 1: return " (A, IPv4 address)";
    case 2: return " (NS, name server)";
    case 5: return " (CNAME, alias)";
    case 12: return " (PTR, reverse lookup)";
    case 15: return " (MX, mail server)";
    case 16: return " (TXT, text)";
    case 28: return " (AAAA, IPv6 address)";
    default: return "";
    }
}

static void decode_dns(Builder *b, size_t offset, size_t length)
{
    uint32_t flags = 0;
    uint32_t questions = 0;
    uint32_t answers = 0;
    char value[PACKET_DETAIL_VALUE_SIZE];
    size_t end = offset + length;
    size_t position;
    start_layer(b, "Domain Name System (DNS)", offset);
    if (offset >= b->captured) {
        return;
    }
    if (end > b->captured) {
        end = b->captured;
    }
    number_field(b, "Transaction ID", "Matches a DNS response with the query that asked for it.", offset, 2, NULL);
    if (read_number(b, offset + 2, 2, &flags)) {
        (void)snprintf(value, sizeof value, "0x%04lx (%s, opcode %lu, %s)", (unsigned long)flags,
                       (flags & 0x8000u) ? "response" : "query", (unsigned long)((flags >> 11) & 15u),
                       (flags & 0x8000u) ? ((flags & 15u) == 0 ? "no error" : "error reported") :
                       ((flags & 0x0100u) ? "recursion desired" : "recursion not requested"));
        (void)add_field(b, "Flags", "Says whether this is a query or a response and how it should be handled.",
                        offset + 2, 2, value);
    } else {
        number_field(b, "Flags", "Says whether this is a query or a response and how it should be handled.",
                     offset + 2, 2, NULL);
    }
    number_field(b, "Questions", "How many names this message asks about.", offset + 4, 2, NULL);
    number_field(b, "Answer records", "How many answers this message carries.", offset + 6, 2, NULL);
    number_field(b, "Authority records", "How many name server records this message carries.", offset + 8, 2, NULL);
    number_field(b, "Additional records", "How many extra records this message carries.", offset + 10, 2, NULL);
    (void)read_number(b, offset + 4, 2, &questions);
    (void)read_number(b, offset + 6, 2, &answers);
    position = offset + 12u;
    for (uint32_t q = 0; q < questions && q < 4 && position < end; ++q) {
        size_t start;
        size_t span;
        char name[PACKET_DETAIL_VALUE_SIZE];
        decode_dns_name(b, &position, end, &start, &span, name, sizeof name);
        if (span != 0) {
            (void)add_field(b, "Query name", "The domain name being looked up.", start, span, name);
        }
        if (read_number(b, position, 2, &flags)) {
            (void)snprintf(value, sizeof value, "%lu%s", (unsigned long)flags, dns_type_name(flags));
            (void)add_field(b, "Query type", "The kind of record requested, such as an IPv4 or IPv6 address.",
                            position, 2, value);
        }
        number_field(b, "Query class", "The address family of the question, almost always 1 for Internet.",
                     position + 2, 2, NULL);
        position += 4u;
    }
    for (uint32_t a = 0; a < answers && a < 8 && position < end; ++a) {
        size_t start;
        size_t span;
        size_t rdata;
        uint32_t type = 0;
        uint32_t rdlength = 0;
        char name[PACKET_DETAIL_VALUE_SIZE];
        decode_dns_name(b, &position, end, &start, &span, name, sizeof name);
        if (span != 0) {
            (void)add_field(b, "Answer name", "The domain name this answer belongs to.", start, span, name);
        }
        (void)read_number(b, position, 2, &type);
        if (read_number(b, position, 2, &type)) {
            (void)snprintf(value, sizeof value, "%lu%s", (unsigned long)type, dns_type_name(type));
            (void)add_field(b, "Answer type", "The kind of record in this answer.", position, 2, value);
        }
        number_field(b, "Answer class", "The address family of the answer, almost always 1 for Internet.",
                     position + 2, 2, NULL);
        number_field(b, "Time to live", "How many seconds the answer may be cached.", position + 4, 4, " seconds");
        number_field(b, "Data length", "Size of the answer data in bytes.", position + 8, 2, " bytes");
        (void)read_number(b, position + 8, 2, &rdlength);
        rdata = position + 10u;
        position = rdata + rdlength;
        if (rdlength == 0) {
            continue;
        }
        if (type == 1 && rdlength == 4) {
            ipv4_field(b, "Answer address", "The IPv4 address returned for the name.", rdata);
        } else if (type == 28 && rdlength == 16) {
            ipv6_field(b, "Answer address", "The IPv6 address returned for the name.", rdata);
        } else if (type == 5 || type == 2 || type == 12) {
            size_t name_position = rdata;
            size_t name_end = rdata + rdlength;
            decode_dns_name(b, &name_position, name_end, &start, &span, name, sizeof name);
            if (span != 0) {
                (void)add_field(b, "Answer name target", "The domain name returned as the answer.", rdata, rdlength, name);
            }
        } else {
            bytes_field(b, "Answer data", "Record data shown as raw bytes below.", rdata, rdlength);
        }
    }
}

static void decode_arp(Builder *b, size_t offset, size_t length)
{
    uint32_t oper = 0;
    char value[PACKET_DETAIL_VALUE_SIZE];
    (void)length;
    start_layer(b, "Address Resolution Protocol (ARP)", offset);
    number_field(b, "Hardware type", "The link layer address format, 1 for Ethernet.", offset, 2, NULL);
    number_field(b, "Protocol type", "The network protocol address format, 0x0800 for IPv4.", offset + 2, 2, NULL);
    number_field(b, "Hardware address length", "Size of each hardware address in bytes.", offset + 4, 1, " bytes");
    number_field(b, "Protocol address length", "Size of each protocol address in bytes.", offset + 5, 1, " bytes");
    if (read_number(b, offset + 6, 2, &oper)) {
        (void)snprintf(value, sizeof value, "%lu%s", (unsigned long)oper,
                       oper == 1 ? " (request)" : oper == 2 ? " (reply)" : "");
        (void)add_field(b, "Operation", "1 asks who has a protocol address, 2 answers with the hardware address.",
                        offset + 6, 2, value);
    } else {
        number_field(b, "Operation", "1 asks who has a protocol address, 2 answers with the hardware address.",
                     offset + 6, 2, NULL);
    }
    mac_field(b, "Sender hardware address", "The MAC address of the device that sent this ARP message.", offset + 8);
    ipv4_field(b, "Sender protocol address", "The IP address of the device that sent this ARP message.", offset + 14);
    mac_field(b, "Target hardware address", "The MAC address being asked about, often empty in a request.", offset + 18);
    ipv4_field(b, "Target protocol address", "The IP address whose MAC address is being requested.", offset + 24);
}

static void decode_ipv4(Builder *b, size_t offset, size_t length)
{
    uint32_t first = 0;
    uint32_t total = 0;
    uint32_t frag = 0;
    uint32_t protocol = 0;
    size_t header_bytes = 20;
    size_t body;
    char value[PACKET_DETAIL_VALUE_SIZE];
    bool later = false;
    start_layer(b, "Internet Protocol version 4 (IPv4)", offset);
    if (read_number(b, offset, 1, &first)) {
        (void)snprintf(value, sizeof value, "%lu", (unsigned long)(first >> 4));
        (void)add_field(b, "Version", "IP version number, 4 for IPv4.", offset, 1, value);
        header_bytes = (size_t)(first & 15u) * 4u;
        (void)snprintf(value, sizeof value, "%lu (%lu bytes)", (unsigned long)(first & 15u),
                       (unsigned long)header_bytes);
        (void)add_field(b, "Header length", "Size of the IPv4 header in 32-bit words, at least 5 (20 bytes).",
                        offset, 1, value);
    } else {
        bytes_field(b, "Version and header length", "IP version and header size share this byte.", offset, 1);
    }
    number_field(b, "Differentiated services", "Traffic priority and congestion markings.", offset + 1, 1, NULL);
    number_field(b, "Total length", "Size of the IP header plus its payload, in bytes.", offset + 2, 2, " bytes");
    number_field(b, "Identification", "Identifies fragments that belong to the same original packet.", offset + 4, 2, NULL);
    if (read_number(b, offset + 6, 2, &frag)) {
        (void)snprintf(value, sizeof value, "0x%04lx [%s%s] offset %lu", (unsigned long)frag,
                       (frag & 0x4000u) ? "DF" : "-", (frag & 0x2000u) ? ", MF" : "",
                       (unsigned long)((frag & 0x1fffu) * 8u));
        (void)add_field(b, "Flags and fragment offset", "DF means do not fragment, MF means more fragments follow; the offset places this fragment.",
                        offset + 6, 2, value);
        later = (frag & 0x1fffu) != 0;
    } else {
        number_field(b, "Flags and fragment offset", "DF means do not fragment, MF means more fragments follow; the offset places this fragment.",
                     offset + 6, 2, NULL);
    }
    number_field(b, "Time to live", "Hop limit that drops by one at each router, so packets cannot loop forever.",
                 offset + 8, 1, NULL);
    if (read_number(b, offset + 9, 1, &protocol)) {
        (void)snprintf(value, sizeof value, "%lu%s", (unsigned long)protocol, protocol_name(protocol));
        (void)add_field(b, "Protocol", "The protocol carried inside, such as TCP, UDP, or ICMP.", offset + 9, 1, value);
    } else {
        number_field(b, "Protocol", "The protocol carried inside, such as TCP, UDP, or ICMP.", offset + 9, 1, NULL);
    }
    number_field(b, "Header checksum", "Error check over the IPv4 header.", offset + 10, 2, NULL);
    ipv4_field(b, "Source address", "The IP address of the sender.", offset + 12);
    ipv4_field(b, "Destination address", "The IP address of the intended receiver.", offset + 16);
    if (header_bytes < 20) {
        note(b, "invalid IPv4 header length", offset);
        return;
    }
    if (header_bytes > 20) {
        bytes_field(b, "Options", "Optional IPv4 header settings.", offset + 20, header_bytes - 20u);
    }
    if (offset + 20u > b->captured) {
        note(b, "truncated IPv4 header", b->captured);
        return;
    }
    body = length > header_bytes ? length - header_bytes : 0;
    if (!b->detail->truncated && read_number(b, offset + 2, 2, &total) && length < total) {
        note(b, "truncated IPv4 packet; the header declares more bytes than were captured", b->captured);
    }
    if (read_number(b, offset + 2, 2, &total) && total >= header_bytes && total - header_bytes < body) {
        body = total - header_bytes;
    }
    decode_transport(b, offset + header_bytes, body, protocol, 4, later);
}

static bool ipv6_extension(uint32_t protocol)
{
    return protocol == 0 || protocol == 43 || protocol == 44 || protocol == 60;
}

static void decode_ipv6(Builder *b, size_t offset, size_t length)
{
    uint32_t word = 0;
    uint32_t payload = 0;
    uint32_t next = 0;
    char value[PACKET_DETAIL_VALUE_SIZE];
    size_t position = offset + 40u;
    size_t remaining;
    bool later = false;
    unsigned extensions = 0;
    start_layer(b, "Internet Protocol version 6 (IPv6)", offset);
    if (read_number(b, offset, 4, &word)) {
        (void)snprintf(value, sizeof value, "%lu", (unsigned long)(word >> 28));
        (void)add_field(b, "Version", "IP version number, 6 for IPv6.", offset, 1, value);
        (void)snprintf(value, sizeof value, "%lu", (unsigned long)((word >> 20) & 0xffu));
        (void)add_field(b, "Traffic class", "Traffic priority and congestion markings.", offset, 2, value);
        (void)snprintf(value, sizeof value, "%lu", (unsigned long)(word & 0xfffffu));
        (void)add_field(b, "Flow label", "Marks packets of one flow so routers can treat them alike.", offset + 1, 3, value);
    }
    number_field(b, "Payload length", "Size of everything after the 40-byte IPv6 header, in bytes.", offset + 4, 2, " bytes");
    if (read_number(b, offset + 6, 1, &next)) {
        (void)snprintf(value, sizeof value, "%lu%s", (unsigned long)next, protocol_name(next));
        (void)add_field(b, "Next header", "The type of header that follows, such as TCP, UDP, ICMPv6, or an extension.",
                        offset + 6, 1, value);
    } else {
        number_field(b, "Next header", "The type of header that follows, such as TCP, UDP, ICMPv6, or an extension.",
                     offset + 6, 1, NULL);
    }
    number_field(b, "Hop limit", "Hop limit that drops by one at each router, so packets cannot loop forever.",
                 offset + 7, 1, NULL);
    ipv6_field(b, "Source address", "The IPv6 address of the sender.", offset + 8);
    ipv6_field(b, "Destination address", "The IPv6 address of the intended receiver.", offset + 24);
    if (offset + 40u > b->captured) {
        note(b, "truncated IPv6 header", b->captured);
        return;
    }
    remaining = length > 40u ? length - 40u : 0;
    if (!b->detail->truncated && read_number(b, offset + 4, 2, &payload) && remaining < payload) {
        note(b, "truncated IPv6 packet; the header declares more bytes than were captured", b->captured);
    }
    if (read_number(b, offset + 4, 2, &payload) && payload < remaining) {
        remaining = payload;
    }
    while (ipv6_extension(next) && extensions++ < 8) {
        size_t ext_length;
        uint32_t following = 0;
        start_layer(b, next == 44 ? "IPv6 fragment header" : "IPv6 extension header", position);
        if (read_number(b, position, 1, &following)) {
            (void)snprintf(value, sizeof value, "%lu%s", (unsigned long)following, protocol_name(following));
            (void)add_field(b, "Next header", "The type of header that follows this extension header.", position, 1, value);
        }
        if (next == 44) {
            uint32_t frag = 0;
            ext_length = 8;
            number_field(b, "Reserved", "Reserved byte, sent as zero.", position + 1, 1, NULL);
            if (read_number(b, position + 2, 2, &frag)) {
                (void)snprintf(value, sizeof value, "offset %lu bytes, %s fragments",
                               (unsigned long)(frag & 0xfff8u), (frag & 1u) ? "more" : "no more");
                (void)add_field(b, "Fragment offset and flag", "Where this fragment starts in the original packet.",
                                position + 2, 2, value);
                later = (frag & 0xfff8u) != 0;
            }
            number_field(b, "Identification", "Identifies fragments of the same original packet.", position + 4, 4, NULL);
        } else {
            uint32_t len = 0;
            (void)read_number(b, position + 1, 1, &len);
            ext_length = ((size_t)len + 1u) * 8u;
            number_field(b, "Header length", "Length of this extension header in 8-byte units, not counting the first 8 bytes.",
                         position + 1, 1, NULL);
            bytes_field(b, "Options", "Extension header options.", position + 2, ext_length - 2u);
        }
        if (position + ext_length > b->captured || ext_length > remaining) {
            note(b, "truncated IPv6 extension header", b->captured);
            return;
        }
        next = following;
        position += ext_length;
        remaining -= ext_length;
        if (later) {
            break;
        }
    }
    decode_transport(b, position, remaining, next, 6, later);
}

static void decode_ethernet(Builder *b, size_t length)
{
    size_t offset = 14;
    uint32_t type = 0;
    char value[PACKET_DETAIL_VALUE_SIZE];
    unsigned tags = 0;
    start_layer(b, "Ethernet", 0);
    mac_field(b, "Destination MAC", "Hardware address of the device on this network that should receive the frame.", 0);
    mac_field(b, "Source MAC", "Hardware address of the device on this network that sent the frame.", 6);
    if (read_number(b, 12, 2, &type)) {
        (void)snprintf(value, sizeof value, "0x%04lx%s", (unsigned long)type, ethertype_name(type));
        (void)add_field(b, "EtherType", "Identifies the protocol inside the frame, such as IPv4, IPv6, or ARP.", 12, 2, value);
    } else {
        number_field(b, "EtherType", "Identifies the protocol inside the frame, such as IPv4, IPv6, or ARP.", 12, 2, NULL);
        if (b->captured < 14) {
            note(b, "truncated Ethernet header", b->captured);
        }
        return;
    }
    while (type == 0x8100u || type == 0x88a8u) {
        uint32_t tci = 0;
        if (tags++ == 2) {
            note(b, "more than two VLAN tags; inner packet not decoded", offset);
            return;
        }
        start_layer(b, "VLAN tag", offset);
        if (read_number(b, offset, 2, &tci)) {
            (void)snprintf(value, sizeof value, "VLAN %lu, priority %lu", (unsigned long)(tci & 0xfffu),
                           (unsigned long)(tci >> 13));
            (void)add_field(b, "Tag control", "The VLAN number and priority of this frame.", offset, 2, value);
        }
        if (read_number(b, offset + 2, 2, &type)) {
            (void)snprintf(value, sizeof value, "0x%04lx%s", (unsigned long)type, ethertype_name(type));
            (void)add_field(b, "Inner EtherType", "Identifies the protocol that follows this tag.", offset + 2, 2, value);
        } else {
            note(b, "truncated VLAN tag", b->captured);
            return;
        }
        offset += 4u;
    }
    if (length < offset) {
        return;
    }
    if (type == 0x0800u) {
        decode_ipv4(b, offset, length - offset);
    } else if (type == 0x86ddu) {
        decode_ipv6(b, offset, length - offset);
    } else if (type == 0x0806u) {
        decode_arp(b, offset, length - offset);
    } else if (length > offset) {
        start_layer(b, "Data", offset);
        bytes_field(b, "Payload", "Data for an EtherType Wiretap does not decode further.", offset, length - offset);
    }
}

PacketDetail packet_detail_decode(const uint8_t *data, size_t captured,
                                  size_t original, uint32_t linktype)
{
    PacketDetail detail;
    Builder b;
    uint32_t type = linktype & 0xffffu;
    memset(&detail, 0, sizeof detail);
    detail.data = data;
    detail.captured = captured;
    detail.original = original > captured ? original : captured;
    detail.linktype = linktype;
    detail.truncated = original > captured;
    b.detail = &detail;
    b.data = data;
    b.captured = captured;
    b.layer = PACKET_DETAIL_MAX_LAYERS;
    if (detail.truncated) {
        note(&b, "packet truncated by the capture; bytes after the cut were not saved", captured);
    }
    if (type == 1u) {
        decode_ethernet(&b, captured);
    } else if (type == 101u || type == 228u || type == 229u) {
        unsigned version = captured != 0 ? data[0] >> 4 : 0;
        if ((type == 101u && version == 4) || type == 228u) {
            decode_ipv4(&b, 0, captured);
        } else if ((type == 101u && version == 6) || type == 229u) {
            decode_ipv6(&b, 0, captured);
        } else {
            note(&b, "raw IP packet has no supported IP header", 0);
        }
    } else {
        note(&b, "unsupported link type; showing raw bytes only", 0);
    }
    return detail;
}
