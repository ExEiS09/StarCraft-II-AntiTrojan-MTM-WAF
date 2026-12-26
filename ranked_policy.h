#ifndef RANKED_POLICY_H
#define RANKED_POLICY_H
#include "ranked_route.h"
/* Denials only. Complement of one fixed IPv4 /24 and port exception.
 * No permit actions and no repeated field keys. */
/* FWPM_CONDITION_IP_REMOTE_ADDRESS, Windows SDK fwpmu.h. */
static const Guid rank_remote_ip={0xb235ae9a,0x1d64,0x49b8,{0xa4,0x4c,0x5f,0xf3,0xd9,0x09,0x50,0x45}};
enum {R_MATCH_GT=1,R_MATCH_LT=2,R_MATCH_RANGE=5,R_RANGE=0x102};
typedef struct {Value lo,hi;} RankRange;
_Static_assert(sizeof(RankRange)==32,"FWP_RANGE0 ABI");
static void rank_uint(Condition*c,const Guid*k,U32 match,U32 type,U32 value){
    c->key=*k;c->match=match;c->value.type=type;
    if(type==UINT16_TYPE)c->value.v.u16=(U16)value;else c->value.v.u32=value;
}
static void rank_range(Condition*c,const Guid*k,RankRange*r,U32 type,U32 lo,U32 hi){
    zero(r,sizeof(*r));r->lo.type=r->hi.type=type;
    if(type==UINT16_TYPE){r->lo.v.u16=(U16)lo;r->hi.v.u16=(U16)hi;}
    else {r->lo.v.u32=lo;r->hi.v.u32=hi;}
    c->key=*k;c->match=R_MATCH_RANGE;c->value.type=R_RANGE;c->value.v.ptr=r;
}
/* 0..4 TCP4, 5..7 UDP4, 8..9 unchanged IPv6. */
static U32 rank_conditions(Condition*c,RankRange*r,Blob*b,U32 rule){
    if(rule>=RANK_FILTER_COUNT)return 0;
    if(rule>=8)return strict_conditions(c,b,rule==8?STRICT_DIRECT:STRICT_UDP,1119,8573);
    zero(c,5*sizeof(*c));c[0].key=appid;c[0].value.type=BLOB_TYPE;c[0].value.v.blob=b;
    c[1].key=protocol;c[1].value.type=UINT8_TYPE;c[1].value.v.u8=rule<5?6:17;
    U32 n=2;
    if(rule==0)rank_uint(c+n++,&remoteport,R_MATCH_LT,UINT16_TYPE,1119);
    else if(rule==1)rank_range(c+n++,&remoteport,r,UINT16_TYPE,1120,3723);
    else if(rule==2)rank_uint(c+n++,&remoteport,R_MATCH_GT,UINT16_TYPE,3724);
    else if(rule==5)rank_uint(c+n++,&remoteport,MATCH_NOT_EQUAL,UINT16_TYPE,3724);
    else{
        rank_uint(c+n++,&remoteport,0,UINT16_TYPE,3724);
        U32 k=rule<5?rule-3:rule-6;
        if(k==0)rank_uint(c+n++,&rank_remote_ip,R_MATCH_LT,UINT32_TYPE,RANK_IP_LOW);
        else rank_uint(c+n++,&rank_remote_ip,R_MATCH_GT,UINT32_TYPE,RANK_IP_HIGH);
    }
    if(rule<5)rank_uint(c+n++,&connflags,MATCH_FLAGS_NONE,UINT32_TYPE,LOOPBACK_FLAG);
    return n;
}
static int rank_value_equal(const Value*a,const Value*b){
    if(a->type!=b->type)return 0;
    if(a->type!=R_RANGE)return strict_value_equal(a,b);
    const RankRange*x=a->v.ptr,*y=b->v.ptr;
    return x&&y&&strict_value_equal(&x->lo,&y->lo)&&strict_value_equal(&x->hi,&y->hi);
}
static int rank_readback(const Filter*f,Blob*b,U32 i){
    if(i>=8&&i<RANK_FILTER_COUNT)return strict_readback(f,&layer6,b,i==8?STRICT_DIRECT:STRICT_UDP,1119,8573);
    if(i>=8||!f||f->flags&~0x40u||f->action.type!=BLOCK||!eq(&f->layer,&layer4,16)||!eq(&f->sub,&ownsub,16)||!f->cond)return 0;
    Condition c[5];RankRange r;U32 n=rank_conditions(c,&r,b,i),seen=0;
    if(!n||f->count!=n)return 0;
    for(U32 j=0;j<n;j++){
        U32 k=0;for(;k<n;k++)if(eq(&f->cond[j].key,&c[k].key,16))break;
        if(k==n||(seen&(1u<<k))||f->cond[j].match!=c[k].match||!rank_value_equal(&f->cond[j].value,&c[k].value))return 0;
        seen|=1u<<k;
    }
    return seen==(1u<<n)-1;
}
static U32 rank_add_filter(HANDLE h,Blob*b,U32 i,U64*id){
    if(i>=8&&i<RANK_FILTER_COUNT)return strict_add(h,&layer6,b,i==8?STRICT_DIRECT:STRICT_UDP,1119,8573,id);
    if(i>=8)return 87;
    Filter f;Condition c[5];RankRange r;zero(&f,sizeof(f));
    f.display.name=W("TheSep Guard ranked restricted block");
    f.layer=layer4;f.sub=ownsub;f.count=rank_conditions(c,&r,b,i);f.cond=c;f.action.type=BLOCK;
    return FwpmFilterAdd0(h,&f,0,id);
}
#endif
