#include "app_summary.h"
#include "app_tls.h"

#include <string.h>

enum { DNS_NAME_CAP = APP_DNS_NAME_LENGTH };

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
    uint16_t authorities;
    uint16_t additional;
    if (length < pos) {
        return false;
    }
    flags = big16(data + 2);
    answers = big16(data + 6);
    authorities = big16(data + 8);
    additional = big16(data + 10);
    if ((flags & 0x7840u) != 0 || big16(data + 4) != 1 ||
        (unsigned long)answers + authorities + additional > 128u ||
        !dns_name(data, length, &pos, name) || name[0] == '\0' ||
        length - pos < 4 || big16(data + pos + 2) != 1) {
        return false;
    }
    type = big16(data + pos);
    pos += 4;
    if (!dns_records(data, length, &pos, answers) ||
        !dns_records(data, length, &pos, authorities) ||
        !dns_records(data, length, &pos, additional) || pos != length) {
        return false;
    }
    if ((flags & 0x8000u) != 0) {
        unsigned code = flags & 0x0fu;
        if ((flags & 0x0200u) != 0) {
            fprintf(out, "A DNS server sent an incomplete reply for %s.", name);
        } else if (code == 3u) {
            fprintf(out, "A DNS server reported that %s does not exist.", name);
        } else if (code != 0) {
            fprintf(out, "A DNS server could not answer the request for %s.", name);
        } else {
            fprintf(out, "A DNS server returned %u %s for %s.", (unsigned)answers,
                    answers == 1 ? "answer" : "answers", name);
        }
    } else {
        if (answers != 0 || authorities != 0 || (flags & 0x020fu) != 0) {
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

static char lower_ascii(char ch)
{
    return ch >= 'A' && ch <= 'Z' ? (char)(ch - 'A' + 'a') : ch;
}

static bool dns_host_equal(const char *a, const char *b)
{
    while (*a != '\0' && *b != '\0') {
        if (lower_ascii(*a++) != lower_ascii(*b++)) {
            return false;
        }
    }
    return *a == *b;
}

void app_saved_dns_addresses(const Packet *packet, AppSavedDnsAddress answer, void *state)
{
    const uint8_t *data = packet->application;
    size_t length = packet->application_length;
    size_t pos = 12;
    size_t first_answer;
    uint16_t flags, answers, authorities, additional, question_type;
    char question[DNS_NAME_CAP];

    if (answer == NULL || data == NULL || !packet->has_ports || packet->fragmented ||
        packet->note != NULL || packet->source_port != 53 || packet->destination_port == 53) {
        return;
    }
    if (packet->ip_protocol == 6) {
        if (length < 2u || big16(data) != length - 2u) {
            return;
        }
        data += 2;
        length -= 2;
    } else if (packet->ip_protocol != 17) {
        return;
    }
    if (length < pos || length > 4096u) {
        return;
    }
    flags = big16(data + 2);
    answers = big16(data + 6);
    authorities = big16(data + 8);
    additional = big16(data + 10);
    if ((flags & 0x8000u) == 0 || (flags & 0x7a4fu) != 0 || big16(data + 4) != 1 ||
        answers == 0 || (unsigned long)answers + authorities + additional > 128u ||
        !dns_name(data, length, &pos, question) || question[0] == '\0' ||
        length - pos < 4 || big16(data + pos + 2) != 1) {
        return;
    }
    question_type = big16(data + pos);
    if (question_type != 1 && question_type != 28) {
        return;
    }
    pos += 4;
    first_answer = pos;
    if (!dns_records(data, length, &pos, answers) ||
        !dns_records(data, length, &pos, authorities) ||
        !dns_records(data, length, &pos, additional) || pos != length) {
        return;
    }
    for (size_t i = 0; question[i] != '\0'; ++i) {
        question[i] = lower_ascii(question[i]);
    }
    pos = first_answer;
    for (unsigned i = 0; i < answers; ++i) {
        char owner[DNS_NAME_CAP];
        uint16_t type, class_id, size;
        if (!dns_name(data, length, &pos, owner) || length - pos < 10u) {
            return;
        }
        type = big16(data + pos);
        class_id = big16(data + pos + 2);
        size = big16(data + pos + 8);
        pos += 10;
        if (size > length - pos) {
            return;
        }
        if (class_id == 1 && type == question_type && dns_host_equal(owner, question) &&
            ((type == 1 && size == 4) || (type == 28 && size == 16))) {
            answer(state, type == 1 ? 4u : 6u, data + pos, question);
        }
        pos += size;
    }
}

/* HTTP/1 start-line shape (RFC 9112); never render the request target. */
static size_t http_line_length(const uint8_t *data, size_t length)
{
    size_t limited = length < 8192u ? length : 8192u;
    for (size_t i = 0; i + 1 < limited; ++i) {
        if (data[i] == '\r' && data[i + 1] == '\n') {
            return i;
        }
        if (data[i] == '\r' || data[i] == '\n' || data[i] == 0) {
            return 0;
        }
    }
    return 0;
}

static bool http_version(const uint8_t *data, size_t length)
{
    return length == 8 && memcmp(data, "HTTP/1.", 7) == 0 &&
        (data[7] == '0' || data[7] == '1');
}

static bool http_request(FILE *out, const uint8_t *data, size_t line)
{
    static const char *const methods[] = {
        "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"
    };
    const uint8_t *first = memchr(data, ' ', line);
    const uint8_t *target;
    const uint8_t *separator;
    size_t method;
    if (first == NULL) {
        return false;
    }
    method = (size_t)(first - data);
    target = first + 1;
    separator = memchr(target, ' ', line - method - 1);
    if (separator == NULL || separator == target ||
        !http_version(separator + 1, line - (size_t)(separator + 1 - data))) {
        return false;
    }
    for (const uint8_t *part = target; part < separator; ++part) {
        if (*part < '!' || *part > '~') {
            return false;
        }
    }
    for (size_t i = 0; i < sizeof methods / sizeof methods[0]; ++i) {
        if (strlen(methods[i]) == method && memcmp(data, methods[i], method) == 0) {
            fprintf(out, "The sender made an HTTP %s request.", methods[i]);
            return true;
        }
    }
    return false;
}

static const char *http_status_meaning(unsigned code)
{
    switch (code) {
    case 200: return "the request succeeded";
    case 201: return "something was created";
    case 204: return "the request succeeded with no content";
    case 304: return "the requested copy has not changed";
    case 400: return "the request was not accepted";
    case 401: return "sign-in is required";
    case 403: return "access was denied";
    case 404: return "the requested item was not found";
    case 429: return "too many requests were sent";
    case 500: return "the server reported a problem";
    case 503: return "the server is temporarily unavailable";
    default: break;
    }
    switch (code / 100u) {
    case 1: return "more information from the server";
    case 2: return "the request succeeded";
    case 3: return "the server indicated a redirect";
    case 4: return "the server reported a request problem";
    default: return "the server reported a problem";
    }
}

static bool http_response(FILE *out, const uint8_t *data, size_t line)
{
    unsigned code;
    if (line < 13 || !http_version(data, 8) || data[8] != ' ' ||
        data[9] < '1' || data[9] > '5' || data[10] < '0' || data[10] > '9' ||
        data[11] < '0' || data[11] > '9' || data[12] != ' ') {
        return false;
    }
    for (size_t i = 13; i < line; ++i) {
        if ((data[i] < ' ' && data[i] != '\t') || data[i] == 0x7fu) {
            return false;
        }
    }
    code = (unsigned)(data[9] - '0') * 100u + (unsigned)(data[10] - '0') * 10u +
        (unsigned)(data[11] - '0');
    fprintf(out, "An HTTP server replied with status %u (%s).", code, http_status_meaning(code));
    return true;
}

bool app_print_summary(FILE *out, const Packet *packet)
{
    const uint8_t *data = packet->application;
    size_t length = packet->application_length;
    if (data == NULL || !packet->has_ports) {
        return false;
    }
    if (packet->source_port == 53 || packet->destination_port == 53) {
        if (packet->ip_protocol == 6) {
            if (length < 2 || big16(data) != length - 2) {
                return false; /* No TCP reassembly or ambiguous multiple messages. */
            }
            data += 2;
            length -= 2;
        } else if (packet->ip_protocol != 17) {
            return false;
        }
        return dns_print(out, data, length);
    }
    if (packet->ip_protocol != 6 || length == 0) {
        return false;
    }
    if (data[0] == 22) {
        return tls_print_summary(out, data, length);
    }
    if (data[0] >= 'A' && data[0] <= 'Z') {
        size_t line = http_line_length(data, length);
        return http_response(out, data, line) || http_request(out, data, line);
    }
    return false;
}
