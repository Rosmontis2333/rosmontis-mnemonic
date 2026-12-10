#include "platform.h"
#include "sha2.h"
#include "wallet.h"
#include "keccak.h"
#include <argon2.h>
#include <stdio.h>
#include <string.h>
#include <stdint.h>
#include "vectors.h"
#include "wallet_vectors.h"
static unsigned callbacks;
void rosmontis_argon_progress(uint32_t done,uint32_t total) { if(total==3 && done==callbacks+1) callbacks++; }
static int alloc_cb(uint8_t **p,size_t n) { *p=locked_alloc(n); return *p?0:-1; }
static void free_cb(uint8_t *p,size_t n) { locked_free(p,n); }
static int matches(const unsigned char *bytes,size_t n,const char *expected) {
    const char digits[]="0123456789abcdef";
    for(size_t i=0;i<n;i++) if(expected[i*2]!=digits[bytes[i]>>4] || expected[i*2+1]!=digits[bytes[i]&15]) return 0;
    return 1;
}
static void *tests(void *arg) {
    (void)arg;
    unsigned char input[1024],out[64],salt[32];
    for(size_t i=0;i<sizeof(input);i++) input[i]=(unsigned char)i;
    for(size_t i=0;i<sizeof(vectors)/sizeof(vectors[0]);i++) {
        sha256(input,vectors[i].n,out); if(!matches(out,32,vectors[i].s256)) return (void *)1;
        sha512(input,vectors[i].n,out); if(!matches(out,64,vectors[i].s512)) return (void *)2;
    }
    unsigned char password[]="public test vector";
    sha256("rosmontis",9,salt);
    argon2_context ctx={0};ctx.out=out;ctx.outlen=32;ctx.pwd=password;ctx.pwdlen=sizeof(password)-1;
    ctx.salt=salt;ctx.saltlen=32;ctx.t_cost=3;ctx.m_cost=64;ctx.lanes=8;ctx.threads=8;ctx.version=19;
    ctx.allocate_cbk=alloc_cb;ctx.free_cbk=free_cb;ctx.flags=ARGON2_FLAG_CLEAR_PASSWORD;
    int rc=argon2_ctx(&ctx,Argon2_d);
    if(rc || callbacks!=3 || !matches(out,32,argon_expected)) return (void *)3;
    for(size_t i=0;i<sizeof(password)-1;i++) if(password[i]) return (void *)4;
    keccak256("",0,out);
    if(!matches(out,32,"c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470"))return (void *)5;
    /* Empty input and the byte before/at each SHA-3 absorption boundary. */
    static const struct { size_t n; const char *s256, *s512; } sha3_vectors[]={
        {0,"a7ffc6f8bf1ed76651c14756a061d662f580ff4de43b49fa82d80a4b80f8434a",
           "a69f73cca23a9ac5c8b567dc185a756e97c982164fe25859e0d1dcc1475c80a615b2123af1f5f94c11e3e9402c3ac558f500199d95b6d3e301758586281dcd26"},
        {71,"881ad9ffbd7f090efa51cbdfe93da23a0401f4446f7adf150d1c226851cbfff2",
            "3ccc850d53a1287af7b4560b2ef0d43eb5d9a80d62a0e9cf1dbc040135921104d4395168e90bfc871773ebb34bca1bd67056e1cc7dc7a48ff7c3167d389f117c"},
        {72,"fe58866b2893c6c40ee832ce40fb6eb4c70ff7c4794380d95c2ebeec62decd31",
            "5d63f2bbe971a983ac6847480106e4e1264ee3a0befd79954914e1d86e795b2e18238f12fc5e46cb9cc78efdec610a93647cc04e1c23d8caaa6a58c21dd26c07"},
        {135,"fded8fd9d6551c601eeb3b7c6bc5e5cfd8aad1d015b7e9aaa9c9b9475231d5e2",
             "d942df0df09ac042cd3b641144c98d8fda0980bb037fc5c0e7f2e9a073b073dc4bb8a8c1f4cb5b45f5805c6523741ed0571d6779b15829b2faa280fc60b50645"},
        {136,"cf3ccff92480a29160c2d38317c430e14749bfee1788106957dfe73f8c4930e5",
             "ad8edff4f1b7aa1c63bbe49728ab9b165f7245b3d7102e6f99c261fc15d2d0bf6afef6a491720454a1349fbf5d848854875ac83a1156fd7f6e2a37af26c07fb2"},
    };
    for(size_t i=0;i<sizeof(sha3_vectors)/sizeof(sha3_vectors[0]);i++) {
        sha3_256(input,sha3_vectors[i].n,out);
        if(!matches(out,32,sha3_vectors[i].s256))return (void *)15;
        sha3_512(input,sha3_vectors[i].n,out);
        if(!matches(out,64,sha3_vectors[i].s512))return (void *)16;
    }
    wallet_public wallet;
    const char *phrase="abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about";
    if(!wallet_from_mnemonic(phrase,NULL,0,&wallet))return (void *)6;
    if(strcmp(wallet.evm,"0x9858EfFD232B4033E47d90003D41EC34EcaEda94"))return (void *)7;
    if(strcmp(wallet.zpub,"zpub6rFR7y4Q2AijBEqTUquhVz398htDFrtymD9xYYfG1m4wAcvPhXNfE3EfH1r1ADqtfSdVCToUG868RvUUkgDKf31mGDtKsAYz2oz2AGutZYs"))return (void *)8;
    for(size_t i=0;i<sizeof(wallet_vectors)/sizeof(wallet_vectors[0]);i++) {
        if(!wallet_from_entropy(wallet_vectors[i].entropy,NULL,0,&wallet))return (void *)9;
        if(strcmp(wallet.evm,wallet_vectors[i].evm)||strcmp(wallet.zpub,wallet_vectors[i].zpub))return (void *)10;
    }
    /* Public passphrase vectors checked with ethers and @scure/bip39 + bip32. */
    if(!wallet_from_mnemonic(phrase,"TREZOR",6,&wallet)
       || strcmp(wallet.evm,"0x9c32F71D4DB8Fb9e1A58B0a80dF79935e7256FA6")
       || strcmp(wallet.zpub,"zpub6rXDN3yuixCtvAyzKn3uWLDr8qXKEQ2orduEL5AAysdHZmuPVUL2vbMQDEhp8L9hRsgM8J8idDNPdZjrob8R5e7x7UoYXVdfjDG96TLa7La"))return (void *)11;
    const char composed[]="中文Ａé", decomposed[]="中文Ae\xcc\x81";
    wallet_public equivalent;
    if(!wallet_from_mnemonic(phrase,composed,sizeof(composed)-1,&wallet)
       || !wallet_from_mnemonic(phrase,decomposed,sizeof(decomposed)-1,&equivalent)
       || strcmp(wallet.evm,equivalent.evm) || strcmp(wallet.zpub,equivalent.zpub)
       || strcmp(wallet.evm,"0xd9694D890e9142D1Cc5FD4AC8524e0cBDa2118E0")
       || strcmp(wallet.zpub,"zpub6r3jfDuUZrK6DwcdVcV9gBkeA2VuGqHjNcorvcajH4ZvYEBDSFUKWhqgRi5XwNYRiikL7hDkUA8mmhrwRRyHUxpiCrYDVJQMaPAyP3wrn8r"))return (void *)12;
    char long_passphrase[WALLET_PASSPHRASE_MAX+1];
    memset(long_passphrase,'x',sizeof(long_passphrase));
    if(!wallet_from_mnemonic(phrase,long_passphrase,WALLET_PASSPHRASE_MAX,&wallet)
       || strcmp(wallet.evm,"0x09C4F85072fF17010c5b7cF0B78Dd2Cf48c9576c")
       || strcmp(wallet.zpub,"zpub6qra2GsgCjp8uNXBNcy1HFg2dUFhudxaEwnvF7yMen1XUMoNYvQxskiLYaVrj9xR8jvdhnAnosw3sCmJ7ePHKQXqr2DQeXwAiqVgBUDxt93"))return (void *)13;
    if(wallet_from_mnemonic(phrase,long_passphrase,sizeof(long_passphrase),&wallet)
       || wallet_from_mnemonic(phrase,"\xc3",1,&wallet))return (void *)14;
    wipe(&equivalent,sizeof(equivalent));
    wipe(&wallet,sizeof(wallet));
    wipe(input,sizeof(input));wipe(out,sizeof(out));wipe(salt,sizeof(salt)); return NULL;
}
int main(void) {
    if(platform_init(64*1024)) { puts("Security initialization failed"); return 1; }
    secure_thread *t;void *result=NULL;
    int rc=secure_thread_create(&t,tests,NULL);
    if(!rc) rc=secure_thread_join(t,&result);
    platform_shutdown();
    if(rc || result) { printf("Self-test failed: thread=%d vector=%d\n",rc,(int)(intptr_t)result); return 1; }
    puts("PASS: SHA-2, SHA-3 and Keccak vectors, Argon2d eight lanes/threads, progress, password clearing, locked stacks, BIP39 passphrase, BIP84 zpub and EVM vectors"); return 0;
}
