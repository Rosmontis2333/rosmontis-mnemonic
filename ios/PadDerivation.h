#ifndef ROSMONTIS_PAD_DERIVATION_H
#define ROSMONTIS_PAD_DERIVATION_H

#include "derive.h"
#include "wallet.h"
#include <stdatomic.h>

typedef struct {
    uint32_t memory_kib, iterations, lanes;
    _Atomic uint32_t completed;
    _Atomic uint32_t stage;
    double argon_start;
    size_t input_len, passphrase_len;
    char input[INPUT_CAP];
    char passphrase[WALLET_PASSPHRASE_MAX];
    char mnemonic[WALLET_MNEMONIC_CAP];
    wallet_public wallet;
} PadDerivation;

typedef enum {
    PAD_OK, PAD_MEMORY_UNAVAILABLE, PAD_ARGON_FAILED, PAD_WALLET_FAILED
} PadStatus;

void *pad_derive(void *context);

#endif
