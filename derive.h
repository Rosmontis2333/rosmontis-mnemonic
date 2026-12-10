#ifndef ROSMONTIS_DERIVE_H
#define ROSMONTIS_DERIVE_H

#include "keccak.h"
#include "platform.h"
#include "sha2.h"
#include <argon2.h>
#include <string.h>

#define ROSMONTIS_MEMORY_KIB (4U * 1024U * 1024U)
#define ROSMONTIS_ITERATIONS 256U
#define ROSMONTIS_LANES 4U

typedef void (*rosmontis_hash)(const void *,size_t,unsigned char *);

static inline void rosmontis_hash_rounds(const void *input,size_t len,rosmontis_hash hash512,
                                         rosmontis_hash hash256,unsigned char out[32]) {
    unsigned char current[64],next[64];
    hash512(input,len,current);
    for(int i=1;i<233;i++) { hash512(current,64,next); memcpy(current,next,64); }
    hash256(current,64,next); memcpy(current,next,32);
    for(int i=1;i<233;i++) { hash256(current,32,next); memcpy(current,next,32); }
    memcpy(out,current,32);
    wipe(current,sizeof(current)); wipe(next,sizeof(next));
}

static inline int rosmontis_argon2d(unsigned char pre[32],uint32_t memory_kib,uint32_t iterations,
                                    uint32_t lanes,allocate_fptr allocate,deallocate_fptr release,
                                    unsigned char derived[32]) {
    unsigned char salt[32];
    sha256("rosmontis",9,salt);
    argon2_context ctx={0};
    ctx.out=derived; ctx.outlen=32; ctx.pwd=pre; ctx.pwdlen=32;
    ctx.salt=salt; ctx.saltlen=32;
    ctx.m_cost=memory_kib; ctx.t_cost=iterations; ctx.lanes=lanes; ctx.threads=lanes;
    ctx.version=ARGON2_VERSION_13; ctx.flags=ARGON2_FLAG_CLEAR_PASSWORD;
    ctx.allocate_cbk=allocate; ctx.free_cbk=release;
    int rc=argon2_ctx(&ctx,Argon2_d);
    wipe(salt,sizeof(salt));
    return rc;
}
#endif
