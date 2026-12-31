// SPDX-License-Identifier: MPL-2.0
#include <CoreServices/CoreServices.h>

// kLSSharedFileListItemLast is a sentinel, not an object. Keep it in C so
// Swift ARC never tries to retain it when passing it to the insert call.
static inline bool PuddleAppendFavorite(LSSharedFileListRef list, CFURLRef folder) {
    LSSharedFileListItemRef item = LSSharedFileListInsertItemURL(
        list, kLSSharedFileListItemLast, CFSTR("Puddle"), NULL, folder, NULL, NULL);
    if (!item) return false;
    CFRelease(item);
    return true;
}
