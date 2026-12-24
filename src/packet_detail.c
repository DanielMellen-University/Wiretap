#include "packet_detail.h"
#include <inttypes.h>
#include <stdio.h>

DetailRange packet_detail_range(size_t offset, size_t width, size_t captured)
{
    DetailRange range = {offset, 0};
    if (offset < captured) {
        size_t available = captured - offset;
        range.length = width < available ? width : available;
    }
    return range;
}


typedef enum { FIELD_DECIMAL, FIELD_HEX, FIELD_MAC, FIELD_IPV4, FIELD_IPV6 } FieldKind;

typedef struct {
    size_t offset;
    size_t width;
    const char *name;
    const char *explanation;
    FieldKind kind;
    uint32_t mask;
    unsigned shift;
    unsigned scale;
} FieldSpec;

#define NUMBER(at, width, name, why) {at, width, name, why, FIELD_DECIMAL, UINT32_MAX, 0, 1}
#define HEX(at, width, name, why) {at, width, name, why, FIELD_HEX, UINT32_MAX, 0, 1}
#define BITS(at, width, name, why, mask, shift, scale) {at, width, name, why, FIELD_DECIMAL, mask, shift, scale}
#define MAC(at, name, why) {at, 6, name, why, FIELD_MAC, 0, 0, 0}
#define ARRAY_LENGTH(array) (sizeof (array) / sizeof *(array))

static void add_note(PacketDetail *detail, size_t offset, const char *message)
{
    if (detail->note_count < PACKET_DETAIL_MAX_NOTES) {
        detail->notes[detail->note_count++] = (DetailNote){message, offset};
    }
}

static DetailLayer *add_layer(PacketDetail *detail, const char *name, size_t offset)
{
    if (detail->layer_count == PACKET_DETAIL_MAX_LAYERS) {
        return NULL;
    }
    DetailLayer *layer = &detail->layers[detail->layer_count++];
    *layer = (DetailLayer){name, offset, detail->field_count, 0};
    return layer;
}

static unsigned address_group(const uint8_t *p)
{
    return ((unsigned)p[0] << 8) | (unsigned)p[1];
}

static void format_field(DetailField *field, const uint8_t *data,
                         size_t limit, const FieldSpec *spec)
{
    uint32_t value;
    if (!field->complete) {
        (void)snprintf(field->value, sizeof field->value, "not available");
        return;
    }
    if (spec->kind == FIELD_MAC) {
        const uint8_t *p = data + field->range.offset;
        (void)snprintf(field->value, sizeof field->value, "%02X:%02X:%02X:%02X:%02X:%02X",
                       (unsigned)p[0], (unsigned)p[1], (unsigned)p[2],
                       (unsigned)p[3], (unsigned)p[4], (unsigned)p[5]);
        return;
    }
    if (spec->kind == FIELD_IPV4) {
        const uint8_t *p = data + field->range.offset;
        (void)snprintf(field->value, sizeof field->value, "%u.%u.%u.%u",
                       (unsigned)p[0], (unsigned)p[1], (unsigned)p[2], (unsigned)p[3]);
        return;
    }
    if (spec->kind == FIELD_IPV6) {
        const uint8_t *p = data + field->range.offset;
        (void)snprintf(field->value, sizeof field->value, "%x:%x:%x:%x:%x:%x:%x:%x",
                       address_group(p), address_group(p + 2), address_group(p + 4), address_group(p + 6),
                       address_group(p + 8), address_group(p + 10), address_group(p + 12), address_group(p + 14));
        return;
    }
    if (!packet_detail_read_uint(data, limit, field->range.offset, spec->width, &value)) {
        field->complete = false;
        (void)snprintf(field->value, sizeof field->value, "not available");
        return;
    }
    value = ((value & spec->mask) >> spec->shift) * spec->scale;
    if (spec->kind == FIELD_HEX) {
        (void)snprintf(field->value, sizeof field->value, "0x%0*" PRIX32,
                       (int)(spec->width * 2u), value);
    } else {
        (void)snprintf(field->value, sizeof field->value, "%" PRIu32, value);
    }
}

static DetailLayer *add_fields(PacketDetail *detail, const uint8_t *data, size_t limit,
                       const char *name, size_t offset, const FieldSpec *specs, size_t count)
{
    DetailLayer *layer = add_layer(detail, name, offset);
    if (layer == NULL) {
        return NULL;
    }
    for (size_t index = 0; index < count && detail->field_count < PACKET_DETAIL_MAX_FIELDS; ++index) {
        const FieldSpec *spec = &specs[index];
        DetailField *field = &detail->fields[detail->field_count++];
        size_t start = spec->offset > SIZE_MAX - offset ? SIZE_MAX : offset + spec->offset;
        field->name = spec->name;
        field->explanation = spec->explanation;
        field->range = packet_detail_range(start, spec->width, limit);
        field->complete = field->range.length == spec->width && data != NULL;
        format_field(field, data, limit, spec);
        ++layer->field_count;
    }
    return layer;
}

static void add_opaque(PacketDetail *detail, DetailLayer *layer, size_t offset,
                       size_t width, size_t limit, const char *name, const char *why)
{
    if (layer == NULL || width == 0 || detail->field_count == PACKET_DETAIL_MAX_FIELDS) {
        return;
    }
    DetailField *field = &detail->fields[detail->field_count++];
    field->name = name;
    field->explanation = why;
    field->range = packet_detail_range(offset, width, limit);
    field->complete = field->range.length == width;
    if (field->complete) {
        (void)snprintf(field->value, sizeof field->value, "%zu bytes", width);
    } else {
        (void)snprintf(field->value, sizeof field->value, "%zu of %zu bytes",
                       field->range.length, width);
    }
    ++layer->field_count;
}

static const FieldSpec ethernet_fields[] = {
    MAC(0, "Destination MAC", "The hardware address the frame was sent to on this link."),
    MAC(6, "Source MAC", "The hardware address that sent the frame on this link."),
    HEX(12, 2, "EtherType", "Identifies the format of the next header or the VLAN tag."),
};

static const FieldSpec vlan_fields[] = {
    BITS(0, 2, "Priority", "Relative traffic priority on this VLAN.", 0xe000u, 13, 1),
    BITS(0, 2, "Drop eligible", "Indicates whether a switch may drop the frame first under congestion.", 0x1000u, 12, 1),
    BITS(0, 2, "VLAN ID", "Identifies the logical network on this physical link.", 0x0fffu, 0, 1),
    HEX(2, 2, "Encapsulated EtherType", "Identifies the next header inside the VLAN tag."),
};

static bool is_vlan(uint32_t type)
{
    return type == 0x8100u || type == 0x88a8u;
}

static const FieldSpec udp_fields[] = {
    NUMBER(0, 2, "Source port", "Identifies the sender's UDP service or socket."),
    NUMBER(2, 2, "Destination port", "Identifies the receiving UDP service or socket."),
    NUMBER(4, 2, "Datagram length", "Declared bytes in this UDP header and its payload."),
    HEX(6, 2, "Checksum", "Integrity value for UDP; not verified here."),
};

static bool transport_minimum(PacketDetail *detail, size_t offset, size_t visible_end,
                              size_t declared_end, size_t minimum, bool fragmented,
                              const char *malformed, const char *truncated)
{
    if (!fragmented && declared_end - offset < minimum) {
        add_note(detail, offset, malformed);
        return false;
    }
    if (visible_end - offset < minimum) {
        add_note(detail, visible_end, truncated);
        return false;
    }
    return true;
}

static void decode_udp(PacketDetail *detail, const uint8_t *data, size_t offset,
                       size_t visible_end, size_t declared_end, bool fragmented)
{
    uint32_t length;
    add_fields(detail, data, visible_end, "UDP", offset, udp_fields, ARRAY_LENGTH(udp_fields));
    if (!transport_minimum(detail, offset, visible_end, declared_end, 8, fragmented,
                           "UDP header cannot fit in the declared IP payload", "Truncated UDP header")) {
        return;
    }
    if (!packet_detail_read_uint(data, visible_end, offset + 4, 2, &length) ||
        length < 8 || (!fragmented && (size_t)length > declared_end - offset)) {
        add_note(detail, offset + 4, "Malformed UDP datagram length");
    } else if (!fragmented && (size_t)length > visible_end - offset) {
        add_note(detail, visible_end, "UDP datagram ends before its declared length");
    }
}

static const FieldSpec tcp_fields[] = {
    NUMBER(0, 2, "Source port", "Identifies the sender's TCP service or socket."),
    NUMBER(2, 2, "Destination port", "Identifies the receiving TCP service or socket."),
    NUMBER(4, 4, "Sequence number", "Position of the first byte carried by this TCP segment."),
    NUMBER(8, 4, "Acknowledgment number", "With ACK set, the next sequence number expected."),
    BITS(12, 1, "Header length", "Number of TCP header bytes, including options.", 0xf0u, 4, 4),
    HEX(13, 1, "Flags", "Connection controls such as SYN, ACK, FIN and RST."),
    NUMBER(14, 2, "Window", "Advertised number of bytes the sender is willing to receive."),
    HEX(16, 2, "Checksum", "Integrity value for TCP; not verified here."),
    NUMBER(18, 2, "Urgent pointer", "With URG set, points to urgent data in the byte stream."),
};

static void decode_tcp(PacketDetail *detail, const uint8_t *data, size_t offset,
                       size_t visible_end, size_t declared_end, bool fragmented)
{
    size_t header_length;
    DetailLayer *layer = add_fields(detail, data, visible_end, "TCP", offset,
                                   tcp_fields, ARRAY_LENGTH(tcp_fields));
    if (!transport_minimum(detail, offset, visible_end, declared_end, 20, fragmented,
                           "TCP header cannot fit in the declared IP payload", "Truncated TCP fixed header")) {
        return;
    }
    header_length = (size_t)(data[offset + 12] >> 4) * 4u;
    if (header_length < 20 || (!fragmented && header_length > declared_end - offset)) {
        add_note(detail, offset + 12, "Malformed TCP header length");
        return;
    }
    add_opaque(detail, layer, offset + 20, header_length - 20, visible_end,
               "TCP options", "Optional TCP header bytes; individual options are not decoded.");
    if (header_length > visible_end - offset) {
        add_note(detail, visible_end, "Truncated TCP options");
    }
}

#define ICMP_BASE \
    NUMBER(0, 1, "Type", "Identifies the kind of control message."), \
    NUMBER(1, 1, "Code", "Further describes the message type."), \
    HEX(2, 2, "Checksum", "Integrity value for this control message; not verified here.")

static const FieldSpec icmp_fields[] = { ICMP_BASE };
static const FieldSpec echo_fields[] = {
    ICMP_BASE,
    NUMBER(4, 2, "Echo identifier", "Can match an echo reply to the request that sent it."),
    NUMBER(6, 2, "Echo sequence", "Helps distinguish successive echo requests."),
};
#undef ICMP_BASE

static void decode_icmp(PacketDetail *detail, const uint8_t *data, size_t offset,
                        size_t visible_end, size_t declared_end, unsigned family, bool fragmented)
{
    const char *name = family == 6u ? "ICMPv6" : "ICMP";
    bool echo = false;
    if (visible_end - offset >= 2 && data[offset + 1] == 0) {
        uint8_t type = data[offset];
        echo = family == 6u ? type == 128u || type == 129u : type == 0u || type == 8u;
    }
    add_fields(detail, data, visible_end, name, offset,
               echo ? echo_fields : icmp_fields,
               echo ? ARRAY_LENGTH(echo_fields) : ARRAY_LENGTH(icmp_fields));
    (void)transport_minimum(detail, offset, visible_end, declared_end, echo ? 8u : 4u,
                            fragmented, "ICMP header cannot fit in the declared IP payload",
                            echo ? "Truncated ICMP echo fields" : "Truncated ICMP header");
}

static void decode_transport(PacketDetail *detail, const uint8_t *data, size_t offset,
                             size_t visible_end, size_t declared_end, uint32_t protocol,
                             unsigned family, bool fragmented)
{
    if ((family == 4u && protocol == 1u) || (family == 6u && protocol == 58u)) {
        decode_icmp(detail, data, offset, visible_end, declared_end, family, fragmented);
    } else if (protocol == 17u) {
        decode_udp(detail, data, offset, visible_end, declared_end, fragmented);
    } else if (protocol == 6u) {
        decode_tcp(detail, data, offset, visible_end, declared_end, fragmented);
    }
}

static const FieldSpec ipv4_fields[] = {
    BITS(0, 1, "Version", "Identifies the IP header format.", 0xf0u, 4, 1),
    BITS(0, 1, "Header length", "Number of bytes in this IPv4 header, including options.", 0x0fu, 0, 4),
    BITS(1, 1, "Traffic class", "Differentiated services code used to classify traffic.", 0xfcu, 2, 1),
    BITS(1, 1, "Congestion marks", "Explicit congestion notification bits.", 0x03u, 0, 1),
    NUMBER(2, 2, "Total length", "Number of bytes in this IPv4 header and its payload."),
    NUMBER(4, 2, "Identification", "Value shared by fragments of the same datagram."),
    BITS(6, 2, "Do not fragment", "Requests that routers not split this datagram.", 0x4000u, 14, 1),
    BITS(6, 2, "More fragments", "Indicates further pieces follow this fragment.", 0x2000u, 13, 1),
    BITS(6, 2, "Fragment offset", "Position of this piece in eight-byte units; nonzero is not a transport header.", 0x1fffu, 0, 1),
    NUMBER(8, 1, "Time to live", "Remaining hop limit for this datagram."),
    NUMBER(9, 1, "Protocol", "Numeric identifier for the header carried by IPv4."),
    HEX(10, 2, "Header checksum", "Integrity value for IPv4 header bytes; not verified here."),
    {12, 4, "Source address", "The IPv4 address listed as the sender.", FIELD_IPV4, 0, 0, 0},
    {16, 4, "Destination address", "The IPv4 address listed as the recipient.", FIELD_IPV4, 0, 0, 0},
};

static void decode_ipv4(PacketDetail *detail, const uint8_t *data, size_t captured, size_t offset)
{
    uint32_t total;
    size_t header_length;
    DetailLayer *layer = add_fields(detail, data, captured, "IPv4", offset,
                                   ipv4_fields, ARRAY_LENGTH(ipv4_fields));
    if (captured - offset < 20) {
        add_note(detail, captured, "Truncated IPv4 fixed header");
        return;
    }
    header_length = (size_t)(data[offset] & 15u) * 4u;
    if (!packet_detail_read_uint(data, captured, offset + 2, 2, &total) ||
        (data[offset] >> 4) != 4u || header_length < 20 || total < header_length) {
        add_note(detail, offset, "Malformed IPv4 version, header length or total length");
        return;
    }
    add_opaque(detail, layer, offset + 20, header_length - 20, captured,
               "IPv4 options", "Optional header bytes; individual options are not decoded.");
    if (captured - offset < header_length) {
        add_note(detail, captured, "Truncated IPv4 options");
        return;
    }
    if (captured - offset < (size_t)total) {
        add_note(detail, captured, "IPv4 packet ends before its declared total length");
    }
    if ((data[offset + 6] & 0x1fu) != 0 || data[offset + 7] != 0) {
        add_note(detail, offset + header_length, "Later IPv4 fragment; no transport header is assumed");
        return;
    }
    size_t next = offset + header_length;
    size_t declared_end = offset + (size_t)total;
    size_t visible_end = captured < declared_end ? captured : declared_end;
    if (next < visible_end) {
        decode_transport(detail, data, next, visible_end, declared_end, data[offset + 9], 4u,
                         (data[offset + 6] & 0x20u) != 0);
    }
}

static const FieldSpec ipv6_fields[] = {
    BITS(0, 1, "Version", "Identifies the IP header format.", 0xf0u, 4, 1),
    BITS(0, 4, "Traffic class", "Traffic handling and congestion bits.", 0x0ff00000u, 20, 1),
    BITS(0, 4, "Flow label", "Value intended to identify packets in the same flow.", 0x000fffffu, 0, 1),
    NUMBER(4, 2, "Payload length", "Declared bytes after the fixed IPv6 header."),
    NUMBER(6, 1, "Next header", "Identifier for the following extension or transport header."),
    NUMBER(7, 1, "Hop limit", "Remaining hop limit for this packet."),
    {8, 16, "Source address", "The IPv6 address listed as the sender.", FIELD_IPV6, 0, 0, 0},
    {24, 16, "Destination address", "The IPv6 address listed as the recipient.", FIELD_IPV6, 0, 0, 0},
};

static const FieldSpec extension_fields[] = {
    NUMBER(0, 1, "Next header", "Identifies what follows this extension."),
    NUMBER(1, 1, "Header length units", "Extra header length in eight-byte units after the initial eight bytes."),
};

static const FieldSpec fragment_fields[] = {
    NUMBER(0, 1, "Next header", "Identifies the header following the fragmentation information."),
    BITS(2, 2, "Fragment offset", "Offset of this piece in units of eight bytes.", 0xfff8u, 3, 1),
    BITS(2, 2, "More fragments", "Indicates that more pieces of this packet follow.", 1u, 0, 1),
    NUMBER(4, 4, "Identification", "Value shared by fragments of the same IPv6 packet."),
};

static const char *extension_name(uint32_t protocol)
{
    switch (protocol) {
    case 0: return "IPv6 Hop-by-Hop Options";
    case 43: return "IPv6 Routing";
    case 44: return "IPv6 Fragment";
    case 60: return "IPv6 Destination Options";
    default: return NULL;
    }
}

/* Both limits are absolute and independent: Ethernet padding is outside declared_end. */
static bool ipv6_extension_chain(PacketDetail *detail, const uint8_t *data, size_t *offset,
                                 size_t visible_end, size_t declared_end, uint32_t *protocol,
                                 bool *fragmented)
{
    unsigned count = 0;
    bool seen_fragment = false;
    const char *name;
    while ((name = extension_name(*protocol)) != NULL) {
        size_t at = *offset;
        size_t width;
        DetailLayer *layer;
        bool fragment = *protocol == 44u;
        if (count++ == 8) {
            add_note(detail, at, "More than eight IPv6 extensions; further headers are not decoded");
            return false;
        }
        layer = fragment
            ? add_fields(detail, data, visible_end, name, at, fragment_fields, ARRAY_LENGTH(fragment_fields))
            : add_fields(detail, data, visible_end, name, at, extension_fields, ARRAY_LENGTH(extension_fields));
        if (declared_end - at < 8) {
            add_note(detail, at, "IPv6 extension cannot fit in the declared payload");
            return false;
        }
        if (visible_end - at < 2) {
            add_note(detail, visible_end, "Truncated IPv6 extension prefix");
            return false;
        }
        width = fragment ? 8u : ((size_t)data[at + 1] + 1u) * 8u;
        if (width > declared_end - at) {
            add_note(detail, at + 1, "IPv6 extension length exceeds the declared payload");
            return false;
        }
        if (!fragment) {
            add_opaque(detail, layer, at + 2, width - 2, visible_end,
                       "Extension data", "Extension contents are not interpreted.");
        }
        if (width > visible_end - at) {
            add_note(detail, visible_end, "Truncated IPv6 extension data");
            return false;
        }
        if (fragment) {
            if (seen_fragment) {
                add_note(detail, at, "More than one IPv6 fragment header");
                return false;
            }
            seen_fragment = true;
            if (data[at + 2] != 0 || (data[at + 3] & 0xf8u) != 0) {
                add_note(detail, at + width, "Later IPv6 fragment; no transport header is assumed");
                return false;
            }
            *fragmented = (data[at + 3] & 1u) != 0;
        }
        *protocol = data[at];
        *offset += width;
    }
    return true;
}

static void decode_ipv6(PacketDetail *detail, const uint8_t *data, size_t captured, size_t offset)
{
    uint32_t declared;
    add_fields(detail, data, captured, "IPv6", offset, ipv6_fields, ARRAY_LENGTH(ipv6_fields));
    if (captured - offset < 40) {
        add_note(detail, captured, "Truncated IPv6 fixed header");
        return;
    }
    if ((data[offset] >> 4) != 6u ||
        !packet_detail_read_uint(data, captured, offset + 4, 2, &declared)) {
        add_note(detail, offset, "Malformed IPv6 version");
        return;
    }

    size_t next = offset + 40;
    size_t declared_end = next + (size_t)declared;
    size_t visible_end = captured < declared_end ? captured : declared_end;
    uint32_t protocol = data[offset + 6];
    bool fragmented = false;
    if (visible_end < declared_end) {
        add_note(detail, visible_end, "IPv6 packet ends before its declared payload length");
    }
    if (declared != 0 &&
        ipv6_extension_chain(detail, data, &next, visible_end, declared_end, &protocol, &fragmented) &&
        next < visible_end) {
        decode_transport(detail, data, next, visible_end, declared_end, protocol, 6u, fragmented);
    }
}

#define ARP_BASE \
    NUMBER(0, 2, "Hardware type", "Identifies the type of local network addresses."), \
    HEX(2, 2, "Protocol type", "Identifies the network protocol whose address is being resolved."), \
    NUMBER(4, 1, "Hardware length", "Byte length of each hardware address."), \
    NUMBER(5, 1, "Protocol length", "Byte length of each network-layer address."), \
    NUMBER(6, 2, "Operation", "One is a request and two is a reply.")

static const FieldSpec arp_fields[] = { ARP_BASE };
static const FieldSpec arp_ethernet_ipv4_fields[] = {
    ARP_BASE,
    MAC(8, "Sender MAC", "Hardware address advertised by the sender."),
    {14, 4, "Sender IPv4", "IPv4 address advertised by the sender.", FIELD_IPV4, 0, 0, 0},
    MAC(18, "Target MAC", "Hardware address listed for the target; it may be unknown in a request."),
    {24, 4, "Target IPv4", "IPv4 address that the message is about.", FIELD_IPV4, 0, 0, 0},
};
#undef ARP_BASE

static void decode_arp(PacketDetail *detail, const uint8_t *data, size_t captured, size_t offset)
{
    size_t available = captured - offset;
    bool ethernet_ipv4 = available >= 8 && data[offset] == 0 && data[offset + 1] == 1 &&
        data[offset + 2] == 8 && data[offset + 3] == 0 &&
        data[offset + 4] == 6 && data[offset + 5] == 4;
    add_fields(detail, data, captured, "ARP", offset,
               ethernet_ipv4 ? arp_ethernet_ipv4_fields : arp_fields,
               ethernet_ipv4 ? ARRAY_LENGTH(arp_ethernet_ipv4_fields) : ARRAY_LENGTH(arp_fields));
    if (available < 8 || (ethernet_ipv4 && available < 28)) {
        add_note(detail, captured, "Truncated ARP fields");
    } else if (!ethernet_ipv4) {
        add_note(detail, offset, "Only ARP with Ethernet and IPv4 addresses is decoded");
    }
}

static void decode_ethernet(PacketDetail *detail, const uint8_t *data, size_t captured)
{
    uint32_t type;
    size_t offset = 14;
    unsigned tags = 0;
    add_fields(detail, data, captured, "Ethernet", 0, ethernet_fields, ARRAY_LENGTH(ethernet_fields));
    if (!packet_detail_read_uint(data, captured, 12, 2, &type)) {
        add_note(detail, captured, "Truncated Ethernet header");
        return;
    }
    while (is_vlan(type)) {
        if (tags++ == 2) {
            add_note(detail, offset, "Further VLAN tags are not decoded");
            return;
        }
        add_fields(detail, data, captured, "VLAN", offset, vlan_fields, ARRAY_LENGTH(vlan_fields));
        if (!packet_detail_read_uint(data, captured, offset + 2, 2, &type)) {
            add_note(detail, captured, "Truncated VLAN tag");
            return;
        }
        offset += 4;
    }
    if (type == 0x0800u) {
        decode_ipv4(detail, data, captured, offset);
    } else if (type == 0x86ddu) {
        decode_ipv6(detail, data, captured, offset);
    } else if (type == 0x0806u) {
        decode_arp(detail, data, captured, offset);
    }
}

PacketDetail packet_detail_decode(const uint8_t *data, size_t captured,
                                  size_t original, uint32_t linktype)
{
    PacketDetail detail = {0};
    detail.captured = captured;
    detail.original = original;
    detail.linktype = linktype;
    uint32_t type = linktype & 0xffffu;
    if (data == NULL && captured != 0) {
        add_note(&detail, 0, "Packet bytes are unavailable");
    } else if (type == 1u) {
        decode_ethernet(&detail, data, captured);
    } else if (type == 228u || (type == 101u && captured != 0 && (data[0] >> 4) == 4u)) {
        decode_ipv4(&detail, data, captured, 0);
    } else if (type == 229u || (type == 101u && captured != 0 && (data[0] >> 4) == 6u)) {
        decode_ipv6(&detail, data, captured, 0);
    } else if (type == 101u) {
        add_note(&detail, 0, "Raw IP version is missing or unsupported");
    } else {
        add_note(&detail, 0, "Unsupported saved link type; headers are not guessed");
    }
    return detail;
}

bool packet_detail_read_uint(const uint8_t *data, size_t captured, size_t offset,
                             size_t width, uint32_t *value)
{
    uint32_t result = 0;
    if (data == NULL || value == NULL || width == 0 || width > 4 ||
        packet_detail_range(offset, width, captured).length != width) {
        return false;
    }
    for (size_t index = 0; index < width; ++index) {
        result = (result << 8) | data[offset + index];
    }
    *value = result;
    return true;
}
