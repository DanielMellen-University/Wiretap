#include "filter_edit.h"

#include <string.h>

bool filter_edit_key(FilterEditor *edit, TerminalKey key, unsigned char character)
{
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
            edit->error = "The filter is too long.";
        } else {
            edit->draft[edit->length++] = (char)character;
            edit->draft[edit->length] = '\0';
            edit->error = NULL;
        }
        return true;
    }
    if (key == KEY_BACKSPACE && edit->length != 0) {
        edit->draft[--edit->length] = '\0';
        edit->error = NULL;
        return true;
    }
    if (key == KEY_ENTER) {
        edit->error = filter_parse(&edit->active, edit->draft);
        if (edit->error == NULL) {
            memcpy(edit->applied, edit->draft, edit->length + 1);
            edit->open = false;
        }
        return true;
    }
    return false;
}
