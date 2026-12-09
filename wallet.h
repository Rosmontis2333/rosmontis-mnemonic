#ifndef ROSMONTIS_WALLET_H
#define ROSMONTIS_WALLET_H
#include <stddef.h>
#define WALLET_PASSPHRASE_MAX 1000U
typedef struct { char evm[43]; char zpub[113]; } wallet_public;
int wallet_from_mnemonic(const char *,const char *,size_t,wallet_public *);
int wallet_from_entropy(const unsigned char[32],const char *,size_t,wallet_public *);
#endif
