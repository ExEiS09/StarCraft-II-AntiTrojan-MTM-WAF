#include <assert.h>
#include <stdio.h>
#include "selftest.h"
#include "proxy.h"
#include "route.h"
#include "quarantine_candidate.h"
#include "shadow_tga.h"
#include "live_policy.h"
static U32 written;
static int live_sink(void*ctx,const U8*b,U32 n){(void)ctx;(void)b;written+=n;return (int)n;}
static int fail_sink(void*ctx,const U8*b,U32 n){(void)ctx;(void)b;(void)n;return -1;}
int main(void){
    U32 t=0;
    Candidate c={0};
    const char *ext=".s2mv";
    for(U32 i=0;i<6;i++)c.path[65+i]=ext[i];
    assert(is_preview(&c));t++;
    for(U32 magic=0;magic<10;magic++)for(U32 structure=0;structure<=DENY_SINK;structure++)for(U32 sh=0;sh<=SH_FOOTER;sh++){
        enum LiveDecision v=live_decision(&c,1,1,0,1,magic,structure,sh);
        assert((v==LIVE_ALLOW)==(((magic==5||magic==6)&&structure==ALLOW)||(magic==8&&(structure==ALLOW||sh==SH_PROFILE_MATCH))));t++;
    }
    assert(live_decision(&c,0,1,0,1,5,ALLOW,0)==LIVE_DENY_INCOMPLETE);t++;
    assert(live_decision(&c,1,2,0,1,5,ALLOW,0)==LIVE_DENY_HASH);t++;
    assert(live_decision(&c,1,1,1,1,5,ALLOW,0)==LIVE_DENY_IOC);t++;
    assert(live_decision(&c,1,1,0,0,5,ALLOW,0)==LIVE_DENY_AMSI);t++;
    assert(live_decision(&c,1,1,0,2,5,ALLOW,0)==LIVE_DENY_AMSI);t++;
    c.path[69]='a';assert(live_decision(&c,1,1,0,1,5,ALLOW,0)==LIVE_DENY_EXTENSION);t++;
    Channel down={0,live_sink,0}; U8 b[]={1,2,3};
    for(U32 i=LIVE_DENY_EXTENSION;i<=LIVE_DENY_STOP;i++){written=0;assert(!live_deliver(i,1,&down,b,3)&&!written);t++;}
    written=0;assert(!live_deliver(LIVE_ALLOW,0,&down,b,3)&&!written);t++;
    assert(live_deliver(LIVE_ALLOW,1,&down,b,3)==1&&written>3);t++;
    down.send=fail_sink;assert(live_deliver(LIVE_ALLOW,1,&down,b,3)==2);t++;
    printf("live policy %u/%u\n",t,t);
}
