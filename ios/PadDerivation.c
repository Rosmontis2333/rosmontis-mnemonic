#include "PadDerivation.h"
#include <TargetConditionals.h>
#if TARGET_OS_IPHONE
#include <os/proc.h>
#endif

static _Thread_local PadDerivation *current_job;
static _Thread_local unsigned char *arena;
static _Thread_local size_t arena_size;

void rosmontis_argon_progress(uint32_t completed,uint32_t total) {
    (void)total;
    atomic_store_explicit(&current_job->completed,completed,memory_order_relaxed);
}

static int use_arena(uint8_t **out,size_t size) {
    if(size>arena_size)return -1;
    *out=arena;
    return 0;
}

static void release_argon_blocks(uint8_t *out,size_t size) {
    (void)out;
    (void)size;
    /* The owner clears and releases the full reservation after Argon2. */
}

void *pad_derive(void *context) {
    PadDerivation *job=context;
    unsigned char pre[32],derived[32],entropy[32];
    PadStatus status=PAD_MEMORY_UNAVAILABLE;
    arena_size=(size_t)job->memory_kib*1024;
#if TARGET_OS_IPHONE
    const size_t headroom=32U*1024U*1024U+(size_t)job->lanes*STACK_BYTES;
    if(os_proc_available_memory()<arena_size+headroom)goto done;
#endif
    arena=locked_alloc(arena_size);
    if(!arena)goto done;

    atomic_store(&job->stage,1);
    rosmontis_hash_rounds(job->input,job->input_len,sha512,sha256,pre);
    wipe(job->input,sizeof(job->input));

    job->argon_start=monotonic_seconds();
    atomic_store(&job->stage,2);
    current_job=job;
    int rc=rosmontis_argon2d(pre,job->memory_kib,job->iterations,job->lanes,
                            use_arena,release_argon_blocks,derived);
    current_job=NULL;
    locked_free(arena,arena_size);
    arena=NULL;
    if(rc!=ARGON2_OK) {
        status=rc==ARGON2_MEMORY_ALLOCATION_ERROR ? PAD_MEMORY_UNAVAILABLE : PAD_ARGON_FAILED;
        goto done;
    }

    atomic_store(&job->stage,3);
    rosmontis_hash_rounds(derived,sizeof(derived),sha3_512,sha3_256,entropy);
    wallet_mnemonic_from_entropy(entropy,job->mnemonic);
    status=wallet_from_mnemonic(job->mnemonic,job->passphrase,job->passphrase_len,&job->wallet)
        ? PAD_OK : PAD_WALLET_FAILED;

done:
    wipe(job->input,sizeof(job->input));
    wipe(job->passphrase,sizeof(job->passphrase));
    wipe(pre,sizeof(pre)); wipe(derived,sizeof(derived)); wipe(entropy,sizeof(entropy));
    return (void *)(intptr_t)status;
}
