#include <assert.h>
#include <stdio.h>
#include "selftest.h"
#include "proxy.h"
#include "route.h"
#include "quarantine_candidate.h"
#include "wows_core.h"
int main(void){
    U32 t=0,n;U8 req[REQ_MAX],d[32],hex[64];Candidate c={0};
    for(U32 i=0;i<32;i++)d[i]=(U8)(i+1);
    n=request_fixture(req,d);U32 p=sizeof("GET http://" HOST "/")-1+64;
    const char *ext=".wows";for(U32 i=0;i<5;i++)req[p+i]=ext[i];
    assert(candidate(req,n,&c)&&wows_candidate(&c));t++;
    assert(wows_filename(c.path+1,&c));t++;
    for(U32 i=0;i<64;i++)hex[i]=(U8)c.path[1+i];
    assert(wows_reference(d,32,&c)==1);t++;
    assert(wows_reference(hex,64,&c)==2);t++;
    assert(wows_reference(d,31,&c)==0);t++;
    assert(wows_reference(hex,63,&c)==0);t++;
    U8 both[96];for(U32 i=0;i<32;i++)both[i]=d[i];for(U32 i=0;i<64;i++)both[32+i]=hex[i];
    assert(wows_reference(both,96,&c)==3);t++;
    c.digest[0]^=1;assert(!wows_candidate(&c)&&!wows_reference(both,96,&c));t++;
    c.digest[0]^=1;c.path[69]='x';assert(!wows_candidate(&c));t++;
    c.path[69]='s';c.path[1]='/';assert(!wows_candidate(&c));t++;
    printf("wows correlation %u/%u\n",t,t);
}
