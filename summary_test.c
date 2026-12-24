#include <assert.h>
#include <stdio.h>
#include <string.h>
#define crc32 zlib_crc32_unused
#include <zlib.h>
#undef crc32
#include "selftest.h"
#include "proxy.h"
#include "route.h"
#include "quarantine_candidate.h"
#include "raster_probe.h"
#include "summary_probe.h"
int main(void){
    U8 req[REQ_MAX],d[32];Candidate c={0};
    for(U32 i=0;i<32;i++)d[i]=(U8)(i+1);
    U32 n=request_fixture(req,d), off=sizeof("GET http://" HOST "/")-1+64;
    memcpy(req+off,".s2gs",5);
    assert(candidate(req,n,&c)&&summary_candidate(&c));
    c.digest[0]^=1;assert(!summary_candidate(&c));c.digest[0]^=1;
    c.path[69]='x';assert(!summary_candidate(&c));c.path[69]='s';
    assert(!summary_zheader(0,0,16));
    U8 body[128]={0}, compressed[256]={0};unsigned long len=sizeof(compressed)-16;
    for(U32 i=0;i<sizeof(body);i++)body[i]=(U8)i;
    assert(compress2(compressed+16,&len,body,sizeof(body),1)==Z_OK);
    SummaryProbe p=summary_probe(compressed,(U32)len+16);
    assert(p.result[0]==R_UNTESTED&&p.result[1]==R_MATCH&&p.bytes[1]==sizeof(body));
    p=summary_probe(compressed+16,(U32)len);assert(p.result[0]==R_MATCH&&p.bytes[0]==sizeof(body));
    p=summary_probe(compressed+16,(U32)len-1);assert(p.result[0]!=R_MATCH);
    compressed[len+15]^=1;p=summary_probe(compressed,(U32)len+16);assert(p.result[1]==R_ADLER);
    p=summary_probe(compressed,17);assert(p.result[1]==R_UNTESTED);
    const U8 typed[]={5,2,0,6,42};len=sizeof(compressed)-16;
    assert(compress2(compressed+16,&len,typed,sizeof(typed),1)==Z_OK);
    p=summary_probe(compressed,(U32)len+16);
    assert(p.result[1]==R_MATCH&&p.shape.result==GS_OK&&p.shape.roots==1&&p.shape.nodes==2&&p.shape.offset==sizeof(typed));
    puts("summary candidate, zlib and integrated structure 12/12");
}
