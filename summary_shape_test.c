#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "gate.h"
#include "summary_shape.h"
static U32 r(const U8*b,U32 n){return summary_shape(b,n).result;}
int main(void){
    const U8 all[]={5,4,0,0,4,6,7,9,3,2,2,6,1,2,3,1,18,1,2,3,0,6,1,4,1,7,0,0,0,0,8,0,0,0,0,0,0,0,0,4,0};
    SummaryShape s=summary_shape(all,sizeof(all));
    assert(s.result==GS_OK&&s.tags==1023&&s.roots==6&&s.depth==3&&s.blob_max==3);
    const U8 invalid[]={10};assert(r(invalid,sizeof(invalid))==GS_TAG);
    const U8 trunc[]={2,4,1};assert(r(trunc,sizeof(trunc))==GS_TRUNC);
    const U8 negative[]={0,3};assert(r(negative,sizeof(negative))==GS_LIMIT);
    const U8 opt[]={4,2};assert(r(opt,sizeof(opt))==GS_TAG);
    const U8 num[]={9,128,128,128,128,128,128,128,128,128,128,128,0};assert(r(num,sizeof(num))==GS_NUMBER);
    const U8 bit[]={1,18,0};assert(r(bit,sizeof(bit))==GS_TRUNC);
    const U8 key[]={5,2,128};assert(r(key,sizeof(key))==GS_TRUNC);
    const U8 zero[]={0,0};assert(r(zero,sizeof(zero))==GS_OK);
    U8 deep[80];for(U32 i=0;i<39;i++){deep[2*i]=4;deep[2*i+1]=1;}deep[78]=6;deep[79]=0;
    assert(r(deep,sizeof(deep))==GS_LIMIT);
    U8 many[258];for(U32 i=0;i<129;i++){many[i*2]=6;many[i*2+1]=0;}
    assert(r(many,sizeof(many))==GS_LIMIT);
    assert(r(0,0)==GS_EMPTY);
    U32 seed=13; U8 buf[128];
    for(U32 i=0;i<10000;i++){for(U32 j=0;j<sizeof(buf);j++){seed=seed*1664525u+1013904223u;buf[j]=seed>>24;}s=summary_shape(buf,(seed%128)+1);assert(s.result>0&&s.result<GS_REASON_COUNT&&s.offset<=128&&s.depth<=32);}
    puts("summary shape 12/12 + 10000 randomized inputs");
}
