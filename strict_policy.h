#ifndef STRICT_POLICY_H
#define STRICT_POLICY_H
static const Guid connflags={0x632ce23b,0x5167,0x435c,{0x86,0xd7,0xe9,0x03,0x68,0x4a,0xa8,0x0c}};
#include "route_profiles.h"
enum {MATCH_FLAGS_ALL=6,MATCH_FLAGS_NONE=8,MATCH_NOT_EQUAL=10,UINT32_TYPE=3,LOOPBACK_FLAG=1};

static U32 strict_conditions(Condition c[4],Blob*b,U32 rule,U16 direct,U16 local){
    zero(c,4*sizeof(*c));
    c[0].key=appid;
    c[0].value.type=BLOB_TYPE;
    c[0].value.v.blob=b;
    c[1].key=protocol;
    c[1].value.type=UINT8_TYPE;
    c[1].value.v.u8=rule>=STRICT_UDP?17:6;
    if(rule==STRICT_UDP)return 2;
    if(rule==STRICT_UDP80||rule==STRICT_UDP443){
        c[2].key=remoteport;c[2].value.type=UINT16_TYPE;
        c[2].value.v.u16=rule==STRICT_UDP80?80:443;return 3;
    }
    c[2].key=remoteport;
    c[2].match=MATCH_NOT_EQUAL;
    c[2].value.type=UINT16_TYPE;
    c[2].value.v.u16=rule==STRICT_DIRECT?direct:local;
    c[3].key=connflags;
    c[3].match=rule==STRICT_DIRECT?MATCH_FLAGS_NONE:MATCH_FLAGS_ALL;
    c[3].value.type=UINT32_TYPE;
    c[3].value.v.u32=LOOPBACK_FLAG;
    return 4;
}
static int strict_value_equal(const Value*a,const Value*b){
    if(a->type!=b->type)return 0;
    if(a->type==UINT8_TYPE)return a->v.u8==b->v.u8;
    if(a->type==UINT16_TYPE)return a->v.u16==b->v.u16;
    if(a->type==UINT32_TYPE)return a->v.u32==b->v.u32;
    if(a->type==BLOB_TYPE)return a->v.blob&&b->v.blob&&a->v.blob->data&&b->v.blob->data&&
        a->v.blob->size==b->v.blob->size&&eq(a->v.blob->data,b->v.blob->data,a->v.blob->size);
    return 0;
}
static int strict_readback(const Filter*f,const Guid*layer,Blob*b,U32 rule,U16 direct,U16 local){
    if(!f||rule>STRICT_UDP443||f->flags&~0x40u||f->action.type!=BLOCK||
       !eq(&f->layer,layer,16)||!eq(&f->sub,&ownsub,16)||!f->cond)return 0;
    Condition expect[4];
    U32 count=strict_conditions(expect,b,rule,direct,local),seen=0;
    if(f->count!=count)return 0;
    for(U32 i=0;i<count;i++){
        U32 j=0;
        for(;j<count;j++)if(eq(&f->cond[i].key,&expect[j].key,16))break;
        if(j==count||(seen&(1u<<j))||f->cond[i].match!=expect[j].match||
           !strict_value_equal(&f->cond[i].value,&expect[j].value))return 0;
        seen|=1u<<j;
    }
    return seen==(1u<<count)-1;
}
static U32 strict_add(HANDLE h,const Guid*layer,Blob*b,U32 rule,U16 direct,U16 local,U64*id){
    Filter f;Condition c[4];zero(&f,sizeof(f));
    f.display.name=W("TheSep Guard strict route test");
    f.layer=*layer;f.sub=ownsub;f.count=strict_conditions(c,b,rule,direct,local);
    f.cond=c;f.action.type=BLOCK;
    return FwpmFilterAdd0(h,&f,0,id);
}
#endif
