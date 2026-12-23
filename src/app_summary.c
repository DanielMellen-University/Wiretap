#include "app_summary.h"

enum { DNS_NAME_CAP = 254 };

static uint16_t big16(const uint8_t *p)
{
    return (uint16_t)((unsigned)p[0] * 256u + p[1]);
}

static bool label_byte(uint8_t byte)
{
    return (byte >= 'A' && byte <= 'Z') || (byte >= 'a' && byte <= 'z') ||
        (byte >= '0' && byte <= '9') || byte == '-' || byte == '_';
}

static bool dns_name(const uint8_t *data, size_t length, size_t *pos, char *out)
{
    size_t used = 0;
    while (*pos < length) {
        size_t label = data[(*pos)++];
        if (label == 0) {
            out[used] = '\0';
            return true;
        }
        if (label > 63 || label > length - *pos ||
            label + (used != 0 ? 1u : 0u) >= DNS_NAME_CAP - used) {
            return false;
        }
        if (used != 0) {
            out[used++] = '.';
        }
        for (size_t i = 0; i < label; ++i) {
            uint8_t byte = data[(*pos)++];
            if (!label_byte(byte)) {
                return false;
            }
            out[used++] = (char)byte;
        }
    }
    return false;
}

static bool dns_print(FILE *out, const uint8_t *data, size_t length)
{
    char name[DNS_NAME_CAP];
    size_t pos = 12;
    uint16_t type;
    if (length < pos || (big16(data + 2) & 0xf84fu) != 0 ||
        big16(data + 4) != 1 || big16(data + 6) != 0 ||
        big16(data + 8) != 0 || big16(data + 10) != 0 ||
        !dns_name(data, length, &pos, name) || name[0] == '\0' ||
        length - pos != 4 || big16(data + pos + 2) != 1) {
        return false;
    }
    type = big16(data + pos);
    if (type == 1 || type == 28) {
        fprintf(out, "The sender asked DNS for the address of %s.", name);
    } else {
        fprintf(out, "The sender asked DNS for records about %s.", name);
    }
    return true;
}

bool app_print_summary(FILE *out, const Packet *packet)
{
    return packet->application != NULL && packet->has_ports &&
        packet->ip_protocol == 17 &&
        (packet->source_port == 53 || packet->destination_port == 53) &&
        dns_print(out, packet->application, packet->application_length);
}
