#include <assert.h>
#include <stdio.h>
#include <openssl/sha.h>
#include "selftest.h"
#include "proxy.h"
#include "route.h"
#include "quarantine_candidate.h"
#include "shadow_tga.h"
#include "live_policy.h"
#include "reference_fixture.h"
static U32 sent,limit,calls,allow_calls;
static int enabled(void){return ++calls<=allow_calls;}
static int counted_sink(void*ctx,const U8*b,U32 n){(void)ctx;(void)b;
    if(sent>=limit)return -1;
    if(n>limit-sent)n=limit-sent;
    sent+=n;return n;
}
static void reset(U32 cap,U32 checks){sent=calls=0;limit=cap;allow_calls=checks;}
int main(void){
    U32 t=0;Candidate c={0};LiveReceipt r;
    Channel ch={0,counted_sink,0};
    U32 n=sizeof(png_fixture);U8 h[128];U32 hn=response_header(h,n);
    assert(ref_candidate(ref_ids[1],&c)&&live_pinned(&c));t++;
    c.digest[0]^=1;assert(!live_pinned(&c));t++;
    assert(ref_candidate(ref_ids[0],&c)&&!live_pinned(&c));t++;
    assert(ref_candidate(ref_ids[2],&c)&&!live_pinned(&c));t++;
    assert(ref_candidate(ref_ids[1],&c));c.path[69]='a';assert(!live_pinned(&c));t++;
    reset(~0u,~0u);assert(live_deliver_counted(LIVE_ALLOW,&ch,png_fixture,n,enabled,&r)==1&&r.header==hn&&r.body==n&&r.complete&&sent==hn+n);t++;
    reset(hn+2,~0u);assert(live_deliver_counted(LIVE_ALLOW,&ch,png_fixture,n,enabled,&r)==2&&r.header==hn&&r.body==2&&!r.complete);t++;
    reset(2,~0u);assert(live_deliver_counted(LIVE_ALLOW,&ch,png_fixture,n,enabled,&r)==2&&r.header==2&&!r.body&&!r.complete);t++;
    reset(~0u,2);assert(live_deliver_counted(LIVE_ALLOW,&ch,png_fixture,n,enabled,&r)==2&&r.header==hn&&!r.body&&!r.complete);t++;
    reset(~0u,0);assert(!live_deliver_counted(LIVE_ALLOW,&ch,png_fixture,n,enabled,&r)&&!sent&&!r.body&&!r.header);t++;
    for(U32 d=LIVE_DENY_EXTENSION;d<=LIVE_DENY_STOP;d++){reset(~0u,~0u);assert(!live_deliver_counted(d,&ch,png_fixture,n,enabled,&r)&&!sent&&!r.complete);t++;}
    assert(png_check(png_fixture,n)==ALLOW);t++;
    assert(tga_check(tga_fixture,sizeof(tga_fixture))==ALLOW);t++;
    assert(png_check(png_fixture,n-1)!=ALLOW);t++;
    printf("pinned/receipt %u/%u\n",t,t);
}
