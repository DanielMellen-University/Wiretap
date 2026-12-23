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

bool tls_print_summary(FILE *out, const uint8_t *data, size_t length)
{
    Span extensions;
    if (!hello_extensions(data, length, &extensions)) {
        return false;
    }
    while (extensions.length != 0) {
        Span header;
        if (!take(&extensions, 4, &header) ||
            !take(&extensions, big16(header.data + 2), NULL)) {
            return false;
        }
    }
    fputs("The sender requested a secure connection (TLS ClientHello).", out);
    return true;
}
