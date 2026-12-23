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
    size_t cursor = *pos;
    unsigned jumps = 0;
    while (cursor < length) {
        size_t label = data[cursor++];
        if ((label & 0xc0u) == 0xc0u) {
            size_t target;
            if (cursor == length || jumps == 16) {
                return false;
            }
            target = ((label & 0x3fu) << 8) | data[cursor];
            if (target < 12 || target >= cursor - 1) {
                return false;
            }
            if (jumps == 0) {
                *pos = cursor + 1;
            }
            ++jumps;
            cursor = target;
            continue;
        }
        if (label == 0) {
            if (jumps == 0) {
                *pos = cursor;
            }
            out[used] = '\0';
            return true;
        }
        if (label > 63 || label > length - cursor ||
            label + (used != 0 ? 1u : 0u) >= DNS_NAME_CAP - used) {
            return false;
        }
        if (used != 0) {
            out[used++] = '.';
        }
        for (size_t i = 0; i < label; ++i) {
            uint8_t byte = data[cursor++];
            if (!label_byte(byte)) {
                return false;
            }
            out[used++] = (char)byte;
        }
    }
    return false;
}

static bool dns_records(const uint8_t *data, size_t length, size_t *pos, unsigned count)
{
    char ignored[DNS_NAME_CAP];
    for (unsigned i = 0; i < count; ++i) {
        uint16_t bytes;
        if (!dns_name(data, length, pos, ignored) || length - *pos < 10) {
            return false;
        }
        bytes = big16(data + *pos + 8);
        *pos += 10;
        if (bytes > length - *pos) {
            return false;
        }
        *pos += bytes;
    }
    return true;
}

static bool dns_print(FILE *out, const uint8_t *data, size_t length)
{
    char name[DNS_NAME_CAP];
    size_t pos = 12;
    uint16_t flags;
    uint16_t answers;
    uint16_t type;
    if (length < pos) {
        return false;
    }
    flags = big16(data + 2);
    answers = big16(data + 6);
    if ((flags & 0x784fu) != 0 || big16(data + 4) != 1 ||
        big16(data + 8) != 0 || big16(data + 10) != 0 ||
        !dns_name(data, length, &pos, name) || name[0] == '\0' ||
        length - pos < 4 || big16(data + pos + 2) != 1) {
        return false;
    }
    type = big16(data + pos);
    pos += 4;
    if ((flags & 0x8000u) != 0) {
        if (answers == 0 || answers > 128 || !dns_records(data, length, &pos, answers) ||
            pos != length) {
            return false;
        }
        fprintf(out, "A DNS server returned %u %s for %s.", (unsigned)answers,
                answers == 1 ? "answer" : "answers", name);
    } else {
        if (answers != 0 || pos != length) {
            return false;
        }
        if (type == 1 || type == 28) {
            fprintf(out, "The sender asked DNS for the address of %s.", name);
        } else {
            fprintf(out, "The sender asked DNS for records about %s.", name);
        }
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
