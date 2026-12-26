#include <assert.h>
#include <stdio.h>
#include "wfp.h"
#include "strict_policy.h"
#include "ranked_policy.h"
static U32 v(const Value *x) {return x->type==UINT8_TYPE?x->v.u8:x->type==UINT16_TYPE?x->v.u16:x->v.u32;}
static int matches_one(Condition *c,U32 n,U32 proto,U32 port,U32 ip,U32 loop,int app){
    for(U32 i=0;i<n;i++){
        Condition *p=c+i;U32 actual;
        if(eq(&p->key,&appid,16)){if(!app)return 0;continue;}
        if(eq(&p->key,&protocol,16))actual=proto;
        else if(eq(&p->key,&remoteport,16))actual=port;
        else if(eq(&p->key,&rank_remote_ip,16))actual=ip;
        else if(eq(&p->key,&connflags,16))actual=loop;
        else {assert(0);return 0;}
        if(p->match==R_MATCH_RANGE){RankRange *r=p->value.v.ptr;if(actual<v(&r->lo)||actual>v(&r->hi))return 0;continue;}
        U32 wanted=v(&p->value);
        switch(p->match){
            case 0:if(actual!=wanted)return 0;break;
            case R_MATCH_GT:if(actual<=wanted)return 0;break;
            case R_MATCH_LT:if(actual>=wanted)return 0;break;
            case MATCH_NOT_EQUAL:if(actual==wanted)return 0;break;
            case MATCH_FLAGS_NONE:if(actual&wanted)return 0;break;
            default:assert(0);
        }
    }
    return 1;
}
int main(void){
    /* Independent SDK reference as little-endian GUID bytes (Windows x64 ABI). */
    const U8 sdk_remote_address[16]={0x9a,0xae,0x35,0xb2,0x64,0x1d,0xb8,0x49,0xa4,0x4c,0x5f,0xf3,0xd9,0x09,0x50,0x45};
    assert(eq(&rank_remote_ip,sdk_remote_address,16));
    U8 bytes[]={1,2,3,4};Blob b={4,bytes};
    Condition c[RANK_FILTER_COUNT][5];RankRange r[RANK_FILTER_COUNT];U32 n[RANK_FILTER_COUNT];
    for(U32 i=0;i<RANK_FILTER_COUNT;i++){
        n[i]=rank_conditions(c[i],r+i,&b,i);
        Filter f;zero(&f,sizeof(f));f.layer=i<8?layer4:layer6;f.sub=ownsub;f.action.type=BLOCK;f.count=n[i];f.cond=c[i];
        assert(rank_readback(&f,&b,i));f.action.type=0x1002;assert(!rank_readback(&f,&b,i));f.action.type=BLOCK;
        f.layer=i<8?layer6:layer4;assert(!rank_readback(&f,&b,i));f.layer=i<8?layer4:layer6;
        f.count--;assert(!rank_readback(&f,&b,i));f.count++;
        if(i==1){r[i].hi.v.u32--;assert(!rank_readback(&f,&b,i));n[i]=rank_conditions(c[i],r+i,&b,i);}
    }
    U32 ips[]={0,0x7f000001,RANK_IP_LOW-1,RANK_IP_LOW,0x18693952,0x18693959,0x186939d6,0x186939f0,RANK_IP_LOW+1,RANK_IP_HIGH-1,RANK_IP_HIGH,RANK_IP_HIGH+1,0xffffffff};
    U64 cases=0;
    for(U32 a=0;a<sizeof(ips)/sizeof(ips[0]);a++)
    for(U32 p=0;p<=65535;p++)
    for(U32 u=0;u<2;u++)
    for(U32 l=0;l<2;l++)
    for(U32 af=0;af<2;af++){
        U32 ip=ips[a],proto=u?17:6;int blocked=0;
        for(U32 j=af?8:0;j<(af?RANK_FILTER_COUNT:8);j++)blocked|=matches_one(c[j],n[j],proto,p,ip,l,1);
        int exception=!af&&p==3724&&((ip&0xffffff00u)==0x18693900u);
        int expected=u?!exception:(!l&&p!=1119&&!exception);
        assert(blocked==expected);cases++;
    }
    /* All IPv4 addresses of the selected /24 and both adjacent /24s, across critical ports. */
    const U32 ports[]={0,80,443,1118,1119,1120,3723,3724,3725,6135,65535};
    for(U32 ip=0x18693800;ip<0x18693b00;ip++)
    for(U32 j=0;j<sizeof(ports)/sizeof(ports[0]);j++)
    for(U32 u=0;u<2;u++){
        int blocked=0;U32 p=ports[j],proto=u?17:6;
        for(U32 k=0;k<8;k++)blocked|=matches_one(c[k],n[k],proto,p,ip,0,1);
        int allowed=p==3724&&((ip&0xffffff00u)==0x18693900u);
        assert(blocked==(u?!allowed:(!allowed&&p!=1119)));cases++;
    }
    for(U32 i=0;i<RANK_FILTER_COUNT;i++)assert(!matches_one(c[i],n[i],6,443,RANK_IP_LOW,0,0));
    assert(mib_ip4(0x52396918)==0x18693952);
    assert(mib_ip4(0x59396918)==0x18693959);
    assert(ranked_tcp_allowed(1,1,RANK_IP_HIGH,3724));
    assert(!ranked_tcp_allowed(0,1,RANK_IP_HIGH,3724));
    assert(!ranked_tcp_allowed(1,0,RANK_IP_HIGH,3724));
    assert(!ranked_tcp_allowed(1,1,RANK_IP_LOW-1,3724));
    assert(session_filter_count(1)==10&&session_filter_count(0)==4);
    printf("Ranked policy: %llu exhaustive port/boundary cases + readback checks passed\n",cases);
}
