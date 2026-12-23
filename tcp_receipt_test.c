#include <stdio.h>
#include <stdlib.h>
#include <assert.h>
#include <pthread.h>
#include <time.h>
#include <openssl/sha.h>
#include "selftest.h"
#include "proxy.h"
#include "route.h"
#include "quarantine_candidate.h"
#include "shadow_tga.h"
#include "live_policy.h"
#include "receipt.h"
typedef pthread_t *HANDLE;
static U64 GetTickCount64(void){struct timespec ts;clock_gettime(CLOCK_MONOTONIC,&ts);return (U64)ts.tv_sec*1000+ts.tv_nsec/1000000;}
static void wipe(void*p,U32 n){volatile U8*b=p;while(n--)*b++=0;}
typedef struct{U32(*fn)(void*);void*arg;} Task;
static void*runner(void*arg){Task*t=arg;t->fn(t->arg);free(t);return 0;}
static HANDLE CreateThread(void*a,U64 b,U32(*fn)(void*),void*arg,U32 c,U32*d){
    (void)a;(void)b;(void)c;(void)d;HANDLE h=malloc(sizeof(*h));Task*t=malloc(sizeof(*t));
    if(!h||!t)abort();
    *t=(Task){fn,arg};if(pthread_create(h,0,runner,t))abort();return h;
}
static U32 WaitForSingleObject(HANDLE h,U32 ms){(void)ms;return pthread_join(*h,0);}
static void CloseHandle(HANDLE h){free(h);}
static void ExitProcess(U32 n){exit(n);}
#include "tcp_receipt.h"
static Receipt receipt;
static U8 large[262272];
static int h(const U8*b,U32 n,U8*d){return SHA256(b,n,d)!=0;}
int main(void){
    U8 digest[32];U32 t=0;
    assert(tcp_receipt_selftest(&receipt,h));t+=2;
    for(U32 i=0;i<sizeof(large);i++)large[i]=(U8)i;
    assert(h(large,sizeof(large),digest));
    assert(tcp_receipt_deliver(&receipt,LIVE_ALLOW,large,sizeof(large),digest,h));t++;
    digest[0]^=1;assert(!tcp_receipt_deliver(&receipt,LIVE_ALLOW,large,sizeof(large),digest,h));t++;digest[0]^=1;
    for(U32 i=LIVE_DENY_EXTENSION;i<=LIVE_DENY_STOP;i++){assert(tcp_receipt_deliver(&receipt,i,large,sizeof(large),digest,h));t++;}
    receipt.used=0;LazyReceipt lazy={.out=&receipt};
    assert(lazy_receipt_close(&lazy)&&!receipt.used);t++;
    Channel ch={0,lazy_receipt_send,&lazy};
    assert(live_deliver(LIVE_ALLOW,1,&ch,large,sizeof(large))==1&&lazy_receipt_close(&lazy)&&receipt_verify(&receipt,digest,sizeof(large),h));t++;
    printf("TCP receipt %u/%u\n",t,t);
}
