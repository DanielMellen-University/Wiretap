#include "app_tls.h"

typedef struct {
    const uint8_t *data;
    size_t length;
} Span;

static unsigned big16(const uint8_t *p)
{
    return (unsigned)p[0] * 256u + p[1];
}

static size_t big24(const uint8_t *p)
{
    return (size_t)p[0] * 65536u + (size_t)p[1] * 256u + p[2];
}

static bool take(Span *input, size_t count, Span *value)
{
    if (count > input->length) {
        return false;
    }
    if (value != NULL) {
        *value = (Span){input->data, count};
    }
    input->data += count;
    input->length -= count;
    return true;
}

static bool take_vector(Span *input, size_t prefix, Span *value)
{
    size_t count;
    if (input->length < prefix) {
        return false;
    }
    count = prefix == 1 ? input->data[0] : big16(input->data);
    return take(input, prefix, NULL) && take(input, count, value);
}

static bool hello_extensions(const uint8_t *data, size_t length, Span *extensions)
{
    size_t record_length;
    Span hello;
    Span field;
    if (length < 9 || data[0] != 22 || data[1] != 3 || data[2] < 1 || data[2] > 3 ||
        data[5] != 1) {
        return false;
    }
    record_length = big16(data + 3);
    if (record_length < 4 || record_length > 16384u || record_length > length - 5 ||
        big24(data + 6) != record_length - 4) {
        return false;
    }
    hello = (Span){data + 9, record_length - 4};
    if (!take(&hello, 34, &field) || field.data[0] != 3 ||
        field.data[1] < 1 || field.data[1] > 3 ||
        !take_vector(&hello, 1, &field) || field.length > 32u ||
        !take_vector(&hello, 2, &field) || field.length < 2 || field.length % 2 != 0 ||
        !take_vector(&hello, 1, &field) || field.length == 0) {
        return false;
    }
    *extensions = (Span){hello.data, 0};
    return hello.length == 0 ||
        (take_vector(&hello, 2, extensions) && hello.length == 0);
}

static bool hostname(Span name)
{
    size_t label = 0;
    bool nonnumeric = false;
    if (name.length == 0 || name.length > 253) {
        return false;
    }
    for (size_t i = 0; i < name.length; ++i) {
        uint8_t byte = name.data[i];
        bool letter = (byte >= 'a' && byte <= 'z') || (byte >= 'A' && byte <= 'Z');
        if (byte == '.') {
            if (label == 0 || name.data[i - 1] == '-') {
                return false;
            }
            label = 0;
        } else {
            if ((!letter && !(byte >= '0' && byte <= '9') && byte != '-') ||
                (label == 0 && byte == '-') || ++label > 63) {
                return false;
            }
            nonnumeric |= letter || byte == '-';
        }
    }
    return label != 0 && name.data[name.length - 1] != '-' && nonnumeric;
}

/* This known TLS extension carries exactly one advertised host name (RFC 6066). */
static bool sni_hostname(Span extension, Span *name)
{
    Span list;
    if (!take_vector(&extension, 2, &list) || extension.length != 0 ||
        list.length == 0 || list.data[0] != 0 || !take(&list, 1, NULL) ||
        !take_vector(&list, 2, name) || list.length != 0) {
        return false;
    }
    return hostname(*name);
}

bool tls_print_summary(FILE *out, const uint8_t *data, size_t length)
{
    Span extensions;
    Span name = {NULL, 0};
    bool seen_sni = false;
    bool encrypted_hello = false;
    if (!hello_extensions(data, length, &extensions)) {
        return false;
    }
    while (extensions.length != 0) {
        Span header;
        Span value;
        if (!take(&extensions, 4, &header) ||
            !take(&extensions, big16(header.data + 2), &value)) {
            return false;
        }
        if (big16(header.data) == 0) {
            if (seen_sni || !sni_hostname(value, &name)) {
                return false;
            }
            seen_sni = true;
        } else if (big16(header.data) == 0xfe0du) {
            encrypted_hello = true; /* An outer name may only be a cover name. */
        }
    }
    if (encrypted_hello) {
        fputs("The sender requested a secure connection, but the site name is uncertain.", out);
    } else if (seen_sni) {
        fprintf(out, "The sender requested a secure connection and advertised %.*s as its site.",
                (int)name.length, (const char *)name.data);
    } else {
        fputs("The sender requested a secure connection (TLS ClientHello).", out);
    }
    return true;
}
