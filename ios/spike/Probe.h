// SPDX-License-Identifier: MPL-2.0
#pragma once
#include <stdint.h>

char * _Nullable kfs_ios_spike(const char * _Nonnull directory);
void kfs_ios_spike_free(char * _Nullable error);

char * _Nullable kfs_memory_prepare(const char * _Nonnull directory);
char * _Nullable kfs_memory_step(const char * _Nonnull directory, uint32_t kind,
    uint32_t workers, uint32_t files, void * _Nullable context,
    void (* _Nonnull checkpoint)(void * _Nullable));
