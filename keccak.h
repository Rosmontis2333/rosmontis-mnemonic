#ifndef ROSMONTIS_KECCAK_H
#define ROSMONTIS_KECCAK_H
#include <stddef.h>
void keccak256(const void *,size_t,unsigned char[32]);
void sha3_256(const void *,size_t,unsigned char[32]);
void sha3_512(const void *,size_t,unsigned char[64]);
#endif
