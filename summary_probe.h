#ifndef SUMMARY_PROBE_H
#define SUMMARY_PROBE_H
#include "summary_shape.h"
static int summary_candidate(const Candidate*c){
    if(c->path[0]!='/'||c->path[65]!='.'||c->path[66]!='s'||c->path[67]!='2'||c->path[68]!='g'||c->path[69]!='s'||c->path[70])return 0;
    for(U32 i=0;i<32;i++){
        U16 a=c->path[1+2*i],b=c->path[2+2*i];
        if(a>127||b>127||!hexlower((U8)a)||!hexlower((U8)b)||c->digest[i]!=(U8)((hexval((char)a)<<4)|hexval((char)b)))return 0;
    }
    return !ioc_digest(c->digest);
}
static int summary_zheader(const U8*b,U32 n,U32 off){
    return b&&off<=n&&n-off>=2&&(b[off]&15)==8&&(b[off]>>4)<=7&&!(b[off+1]&32)&&!((b[off]*256u+b[off+1])%31);
}
typedef struct {U32 result[2],bytes[2];SummaryShape shape;U32 decoded_scan;} SummaryProbe;
static U8 summary_decoded[CAP];
static SummaryProbe summary_probe_scan(const U8*b,U32 n,int(*scan)(const U8*,U32)){
    SummaryProbe p={0};
    for(U32 i=0;i<2;i++){
        U32 offset=i*16;
        if(summary_zheader(b,n,offset)&&n-offset>=8&&n<=CAP){
            p.result[i]=rp_inflate_ex(b+offset,n-offset,0,CAP,i?summary_decoded:0,0);
            p.bytes[i]=rp_count;
            if(i){if(p.result[i]==R_MATCH){p.shape=summary_shape(summary_decoded,rp_count);if(scan&&p.shape.result==GS_OK)p.decoded_scan=scan(summary_decoded,rp_count)?1:2;}
                for(U32 j=0;j<rp_count;j++)((volatile U8*)summary_decoded)[j]=0;}
        }
    }
    return p;
}
static SummaryProbe summary_probe(const U8*b,U32 n){return summary_probe_scan(b,n,0);}
typedef struct {U8 digest[32];U32 size;} SummaryPin;
static int summary_profile(U32 size,U32 complete,U32 digest,U32 ioc,U32 amsi,U32 magic,SummaryProbe p){
    return complete&&digest==1&&!ioc&&amsi==1&&magic==7&&size>=24&&size<=262144&&
        p.result[0]==R_UNTESTED&&p.result[1]==R_MATCH&&p.bytes[1]&&p.bytes[1]<=1048576&&
        p.decoded_scan==1&&p.shape.result==GS_OK&&p.shape.offset==p.bytes[1]&&
        p.shape.roots&&p.shape.roots<=24&&p.shape.nodes<=100000&&p.shape.depth<=12&&
        !(p.shape.tags&~765u)&&p.shape.blob_max<=64;
}
static int summary_pin_match(const SummaryPin*p,const Candidate*c){
    return p&&p->size>=24&&p->size<=262144&&summary_candidate(c)&&bytes_eq(p->digest,c->digest,32);
}
static int summary_pin_release(const SummaryPin*p,const Candidate*c,U32 size,U32 complete,U32 digest,U32 ioc,U32 amsi,U32 magic,SummaryProbe probe){
    return summary_pin_match(p,c)&&p->size==size&&summary_profile(size,complete,digest,ioc,amsi,magic,probe);
}
#endif
