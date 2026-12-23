#include "conversation_text.h"

#include <string.h>

#define LINE_INSPECTION_LIMIT 256u

static size_t line_length(const uint8_t *data, size_t length)
{
    if (length > LINE_INSPECTION_LIMIT) {
        length = LINE_INSPECTION_LIMIT;
    }
    for (size_t i = 0; i < length; ++i) {
        if (data[i] == '\r' && i + 1u < length && data[i + 1u] == '\n') {
            return i;
        }
        if (data[i] < 0x20u || data[i] > 0x7eu) {
            return 0;
        }
    }
    return 0;
}

static bool version(const uint8_t *data, size_t length)
{
    return length == 8u && memcmp(data, "HTTP/1.", 7) == 0 &&
        (data[7] == '0' || data[7] == '1');
}

static bool http_text(const uint8_t *data, size_t length, ConversationText *text)
{
    static const char *const methods[] = {
        "GET", "HEAD", "POST", "PUT", "DELETE", "CONNECT", "OPTIONS", "TRACE", "PATCH"
    };
    if (length >= 12u && version(data, 8) && data[8] == ' ' &&
        data[9] >= '1' && data[9] <= '5' && data[10] >= '0' && data[10] <= '9' &&
        data[11] >= '0' && data[11] <= '9' && (length == 12u || data[12] == ' ')) {
        (void)snprintf(text->line, sizeof text->line, "HTTP/1.%c %c%c%c [reason hidden]",
                       (int)data[7], (int)data[9], (int)data[10], (int)data[11]);
        return true;
    }
    if (length < 14u || !version(data + length - 8u, 8) || data[length - 9u] != ' ') {
        return false;
    }
    for (size_t i = 0; i < sizeof methods / sizeof methods[0]; ++i) {
        size_t method = strlen(methods[i]);
        if (method + 10u < length && data[method] == ' ' &&
            memcmp(data, methods[i], method) == 0 &&
            memchr(data + method + 1u, ' ', length - method - 10u) == NULL) {
            (void)snprintf(text->line, sizeof text->line, "%s [target hidden] HTTP/1.%c",
                           methods[i], (int)data[length - 1u]);
            return true;
        }
    }
    return false;
}

static bool mail_port(uint16_t port)
{
    return port == 25 || port == 587;
}

static bool control_text(const Packet *packet, const uint8_t *data, size_t length,
                         ConversationText *text)
{
    static const char *const smtp[] = {"EHLO", "HELO", "NOOP", "RSET", "QUIT", "STARTTLS"};
    static const char *const ftp[] = {"FEAT", "NOOP", "QUIT", "SYST"};
    bool smtp_server = mail_port(packet->source_port);
    bool smtp_client = mail_port(packet->destination_port);
    bool ftp_server = packet->source_port == 21;
    bool ftp_client = packet->destination_port == 21;
    const char *protocol;
    if (!packet->has_ports || (unsigned)smtp_server + (unsigned)smtp_client +
        (unsigned)ftp_server + (unsigned)ftp_client != 1u) {
        return false;
    }
    protocol = smtp_server || smtp_client ? "SMTP" : "FTP";
    if (smtp_server || ftp_server) {
        if (length >= 3u && data[0] >= '2' && data[0] <= '5' &&
            data[1] >= '0' && data[1] <= '9' && data[2] >= '0' && data[2] <= '9' &&
            (length == 3u || data[3] == ' ' || data[3] == '-')) {
            (void)snprintf(text->line, sizeof text->line, "%s %c%c%c [reply text hidden]",
                           protocol, (int)data[0], (int)data[1], (int)data[2]);
            return true;
        }
    } else {
        const char *const *allowed = smtp_client ? smtp : ftp;
        size_t count = smtp_client ? sizeof smtp / sizeof smtp[0] : sizeof ftp / sizeof ftp[0];
        for (size_t i = 0; i < count; ++i) {
            size_t verb = strlen(allowed[i]);
            if (length >= verb && memcmp(data, allowed[i], verb) == 0 &&
                (length == verb || data[verb] == ' ')) {
                (void)snprintf(text->line, sizeof text->line, "%s %s%s", protocol,
                               allowed[i], length == verb ? "" : " [arguments hidden]");
                return true;
            }
        }
    }
    return false;
}

void conversation_text(const Packet *packet, ConversationText *text)
{
    const uint8_t *data = packet->application;
    size_t length;
    text->line[0] = '\0';
    if (data == NULL || packet->application_length == 0) {
        return;
    }
    length = line_length(data, packet->application_length);
    if (packet->ip_protocol == 6 && length != 0 &&
        (http_text(data, length, text) || control_text(packet, data, length, text))) {
        return;
    }
    (void)snprintf(text->line, sizeof text->line, "[Non-text or unrecognized payload hidden]");
}
