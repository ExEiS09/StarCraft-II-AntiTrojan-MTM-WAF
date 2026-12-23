#include <assert.h>
#include <stdio.h>
#include <openssl/sha.h>
#include "selftest.h"
#include "proxy.h"
#include "cache_core.h"
#include "receipt.h"
static Receipt receipt;
static int h(const U8*b,U32 n,U8*d){return SHA256(b,n,d)!=0;}
int main(void){
    U32 t=0;
    assert(cache_gate_ok(1,0,0,0,0,0));t++;
    for(U32 i=0;i<5;i++){U32 f[5]={0};f[i]=1;assert(!cache_gate_ok(1,f[0],f[1],f[2],f[3],f[4]));t++;}
    assert(!cache_gate_ok(0,0,0,0,0,0));t++;
    U16 name[]={'.','s','2','m','v',0};
    U8 buf[128]={0};
    assert(cache_header_flags(name,0,buf,0)==0);t++;
    assert(cache_header_flags(name,CAP+1,buf,0)==CACHE_OVERSIZE);t++;
    buf[0]='M';buf[1]='Z';
    assert((cache_header_flags(name,128,buf,128)&CACHE_EXEC)!=0);t++;
    assert((cache_header_flags(name,128,buf,128)&CACHE_BAD_PREVIEW)!=0);t++;
    for(U32 j=0;j<4;j++){
        for(U32 i=0;i<128;i++)buf[i]=0;
        for(U32 i=0;i<32;i++)buf[96+i]=iocbyte(j,i);
        assert(cache_ref_ioc(buf,128));t++;
        assert(!cache_ref_ioc(buf,127));t++;
        for(U32 i=0;i<64;i++)buf[64+i]=(U8)iocs[j][i];
        assert(cache_ref_ioc(buf,128));t++;
        buf[127]^=1;assert(!cache_ref_ioc(buf,128));t++;
    }
    U8 data[]={1,2,3,4},digest[32];assert(h(data,4,digest));
    Channel down={0,receipt_send,&receipt};assert(http_sink(data,4,&down));t++;
    assert(receipt_verify(&receipt,digest,4,h));t++;
    receipt.data[receipt.used-1]^=1;assert(!receipt_verify(&receipt,digest,4,h));t++;
    receipt.data[receipt.used-1]^=1;receipt.used--;assert(!receipt_verify(&receipt,digest,4,h));t++;
    printf("cache/receipt %u/%u\n",t,t);
}
