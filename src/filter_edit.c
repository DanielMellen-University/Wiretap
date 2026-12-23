#include "filter_edit.h"

#include <string.h>

bool filter_edit_key(FilterEditor *edit, TerminalKey key, unsigned char character)
{
    if (key == KEY_ESCAPE) {
        bool present = edit->open || edit->active.count != 0;
        *edit = (FilterEditor){0};
        return present;
    }
    if (!edit->open) {
        if (key != KEY_FILTER) {
            return false;
        }
        edit->open = true;
        edit->error = NULL;
        edit->length = strlen(edit->applied);
        memcpy(edit->draft, edit->applied, edit->length + 1);
        return true;
    }
    if (key == KEY_TEXT && character >= 32u && character <= 126u) {
        if (edit->length == FILTER_TEXT_LIMIT) {
            edit->overflow = true;
            edit->error = "The filter is too long. Backspace to edit or Esc to clear.";
        } else {
            edit->draft[edit->length++] = (char)character;
            edit->draft[edit->length] = '\0';
            edit->error = NULL;
        }
        return true;
    }
    if (key == KEY_BACKSPACE && edit->length != 0) {
        edit->draft[--edit->length] = '\0';
        edit->overflow = false;
        edit->error = NULL;
        return true;
    }
    if (key == KEY_ENTER) {
        if (edit->overflow) {
            return false;
        }
        edit->error = filter_parse(&edit->active, edit->draft);
        if (edit->error == NULL) {
            memcpy(edit->applied, edit->draft, edit->length + 1);
            edit->open = false;
        }
        return true;
    }
    return false;
}

void filter_edit_print(FILE *out, const FilterEditor *edit)
{
    fprintf(out, "Filter: %s\n", edit->active.count == 0 ? "(none)" : edit->applied);
    if (edit->open) {
        fprintf(out, "Edit filter: %s\n", edit->draft);
        if (edit->error != NULL) {
            fprintf(out, "%s Try: dns, 192.168.1.5, or tcp port 443.\n", edit->error);
        } else {
            fputs("Enter applies. Esc clears. Example: tcp port 443.\n", out);
        }
    }
}
