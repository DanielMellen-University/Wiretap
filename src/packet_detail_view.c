#include "packet_detail_view.h"
#include "packet_detail_render.h"
#include "help_text.h"

#include <inttypes.h>

static PacketDetail current_detail(const DetailView *view)
{
    const DetailPacket *packet = &view->capture->packets[view->packet];
    return packet_detail_decode(packet->data, packet->captured, packet->original,
                                view->capture->linktype);
}

void detail_view_init(DetailView *view, const DetailCapture *capture, size_t packet, size_t field)
{
    view->capture = capture;
    view->packet = packet < capture->count ? packet : 0;
    view->field = field;
    view->scroll = 0;
    view->quit = false;
    view->help_visible = false;
    if (capture->count != 0) {
        PacketDetail detail = current_detail(view);
        if (view->field > detail.field_count) {
            view->field = detail.field_count;
        }
    }
}

static void move_packet(DetailView *view, bool forward)
{
    PacketDetail detail;
    if (forward && view->packet + 1u < view->capture->count) {
        ++view->packet;
    } else if (!forward && view->packet > 0) {
        --view->packet;
    } else {
        return;
    }
    detail = current_detail(view);
    if (view->field > detail.field_count) {
        view->field = detail.field_count;
    }
    view->scroll = 0;
}

bool detail_view_key(DetailView *view, TerminalKey key, unsigned char character)
{
    PacketDetail detail;
    /* The terminal's generic n/N means decline elsewhere; only this
       view interprets an actual typed n/N as packet navigation. */
    if (key == KEY_QUIT && (character == 'n' || character == 'N')) {
        key = KEY_TEXT;
    }
    if (view->capture->count == 0) {
        if (key == KEY_QUIT || key == KEY_ENTER) {
            view->quit = true;
        }
        return false;
    }
    detail = current_detail(view);
    if (key == KEY_HELP) {
        view->help_visible = !view->help_visible;
        return true;
    }
    if (key == KEY_ESCAPE && view->help_visible) {
        view->help_visible = false;
        return true;
    }
    if (view->help_visible && key != KEY_QUIT) {
        /* Help is modal: field, packet, and scroll keys stay hidden
           behind the overlay and must not change state. */
        return false;
    }
    if (key == KEY_QUIT || key == KEY_ESCAPE) {
        view->quit = true;
        return false;
    }
    if (key == KEY_DOWN || key == KEY_ENTER) {
        if (view->field < detail.field_count) {
            ++view->field;
        }
        return true;
    }
    if (key == KEY_UP) {
        if (view->field > 0) {
            --view->field;
        }
        return true;
    }
    if (key == KEY_SPACE) {
        move_packet(view, true);
        return true;
    }
    if (key == KEY_TEXT) {
        switch (character) {
        case 'n':
        case 'N':
            move_packet(view, true);
            return true;
        case 'p':
        case 'P':
            move_packet(view, false);
            return true;
        case 'j':
            if (view->field < detail.field_count) {
                ++view->field;
            }
            return true;
        case 'k':
            if (view->field > 0) {
                --view->field;
            }
            return true;
        case ']':
            ++view->scroll;
            return true;
        case '[':
            if (view->scroll > 0) {
                --view->scroll;
            }
            return true;
        default:
            return false;
        }
    }
    return false;
}

void detail_view_draw_width(FILE *out, const DetailView *view, bool ansi, unsigned width)
{
    DetailRenderOptions options;
    PacketDetail detail;
    if (view->capture->count == 0) {
        packet_detail_render_line(out, width, "Packet detail view");
        packet_detail_render_line(out, width, "This capture contains no packets.");
        help_key_bar_print(out, HELP_VIEW_DETAIL, width);
        return;
    }
    detail = current_detail(view);
    {
        char title[96];
        char fitted[160];
        snprintf(title, sizeof title, "Packet detail view | packet %zu of %zu",
                 view->packet + 1u, view->capture->count);
        help_fit_line(title, fitted, sizeof fitted, width);
        fprintf(out, "%s\n", fitted);
    }
    if (view->help_visible) {
        help_print(out, width);
        help_key_bar_print(out, HELP_VIEW_DETAIL, width);
        return;
    }
    options.number = (uint64_t)view->packet + 1u;
    options.selected_field = view->field;
    options.ansi = ansi;
    options.max_byte_lines = 0;
    options.width = width;
    packet_detail_render(out, &detail, &options);
    if (view->capture->limited) {
        packet_detail_render_line(out, width,
            "Note: only the first part of this capture was loaded.");
    }
    help_key_bar_print(out, HELP_VIEW_DETAIL, width);
}

void detail_view_draw(FILE *out, const DetailView *view, bool ansi)
{
    detail_view_draw_width(out, view, ansi, terminal_columns());
}

int packet_detail_view_run(const char *path, size_t packet, size_t field)
{
    DetailCapture capture;
    DetailView view;
    Terminal terminal = {0};
    const char *error = packet_detail_load(path, &capture);
    if (error != NULL) {
        fprintf(stderr, "Wiretap: %s\n", error);
        return 1;
    }
    if (packet >= capture.count && capture.count != 0) {
        fprintf(stderr, "Wiretap: packet %zu does not exist; this capture has %zu packets.\n",
                packet + 1u, capture.count);
        packet_detail_free(&capture);
        return 1;
    }
    detail_view_init(&view, &capture, packet, field);
    if (!terminal_available() || !terminal_start(&terminal)) {
        detail_view_draw(stdout, &view, false);
        packet_detail_free(&capture);
        return ferror(stdout) ? 1 : 0;
    }
    (void)terminal_screen_start(&terminal);
    while (!view.quit) {
        TerminalKey key;
        (void)terminal_screen_clear(&terminal);
        detail_view_draw_width(stdout, &view, true, terminal_columns());
        if (fflush(stdout) != 0) {
            break;
        }
        key = terminal_poll(&terminal, 250);
        (void)detail_view_key(&view, key, terminal.keys.character);
    }
    terminal_screen_stop(&terminal);
    terminal_stop(&terminal);
    packet_detail_free(&capture);
    return 0;
}
