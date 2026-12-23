#ifndef GATE_H
#define GATE_H
#include "watch_core.h"
#define CAP (4u*1024u*1024u)
#define DIM_LIMIT 2048u
enum Verdict { HOLD=0, ALLOW=1, DENY_SIZE, DENY_STATE, DENY_INCOMPLETE, DENY_HASH, DENY_IOC, DENY_FORMAT, DENY_UNSUPPORTED, DENY_SINK };
enum Kind { TGA=1, PNG=2, DDS=3 };
typedef int (*HashFn)(const U8*,U32,U8*);
typedef int (*SinkFn)(const U8*,U32,void*);
typedef struct { U8 bytes[CAP], digest[32];
    U32 length,used;
    enum Kind kind;
    enum Verdict verdict;
    int released,started;
} Gate;
static int bytes_eq(const U8*a,const U8*b,U32 n){for(U32 i=0;i<n;i++)if(a[i]!=b[i])return 0;
    return 1;
}
static U32 be32(const U8*p){return ((U32)p[0]<<24)|((U32)p[1]<<16)|((U32)p[2]<<8)|p[3];
}
static U32 le16(const U8*p){return p[0]|((U32)p[1]<<8);
}
static U32 crc32(const U8*p,U32 n){U32 c=0xffffffffu;
    for(U32 i=0;i<n;i++){c^=p[i];
        for(U32 j=0;j<8;j++)c=(c>>1)^(0xedb88320u & (0u-(c&1u)));
    }return ~c;
}
static enum Verdict tga_check(const U8*b,U32 n){
    if(n<18)return DENY_FORMAT;
    if(b[0]||b[1]||b[2]!=2||b[16]!=24||(b[17]!=0&&b[17]!=32))return DENY_UNSUPPORTED;
    for(U32 i=3;i<12;i++)if(b[i])return DENY_UNSUPPORTED;
    U32 w=le16(b+12),h=le16(b+14);
    if(!w||!h||w>DIM_LIMIT||h>DIM_LIMIT)return DENY_SIZE;
    return (U64)n==18ULL+3ULL*w*h?ALLOW:DENY_FORMAT;
}
static enum Verdict dds_check(const U8*b,U32 n){
    if(n<128||le32(b)!=0x20534444u||le32(b+4)!=124||le32(b+76)!=32)return DENY_FORMAT;
    if(le32(b+8)!=0x81007u||le32(b+24)||le32(b+28)>1||le32(b+80)!=4||le32(b+108)!=0x1000)return DENY_UNSUPPORTED;
    U32 w=le32(b+16),h=le32(b+12),fourcc=le32(b+84),block;
    if(!w||!h||w>DIM_LIMIT||h>DIM_LIMIT)return DENY_SIZE;
    if(fourcc==0x31545844u)block=8;
    else if(fourcc==0x33545844u||fourcc==0x35545844u)block=16;
    else return DENY_UNSUPPORTED;
    for(U32 i=32;i<76;i++)if(b[i])return DENY_UNSUPPORTED;
    for(U32 i=88;i<108;i++)if(b[i])return DENY_UNSUPPORTED;
    for(U32 i=112;i<128;i++)if(b[i])return DENY_UNSUPPORTED;
    U64 size=(U64)((w+3)/4)*((h+3)/4)*block;
    return size==le32(b+20)&&size+128==n?ALLOW:DENY_FORMAT;
}
static enum Verdict stored_zlib(const U8*b,U32 n,U32 row,U32 height){
    if(n<11)return DENY_FORMAT;
    U32 cmf=b[0],flg=b[1];
    if((cmf&15)!=8||(cmf>>4)>7||((cmf*256+flg)%31)||(flg&32))return DENY_FORMAT;
    U32 end=n-4,off=2,used=0,a=1,c=0;
    U64 total=(U64)row*height;
    int last=0;
    while(!last){
        if(off>=end||end-off<5)return DENY_FORMAT;
        U8 control=b[off++];
        last=control&1;
        if(control&6)return DENY_UNSUPPORTED;
        if(control&0xf8)return DENY_UNSUPPORTED;
        U32 len=le16(b+off),inv=le16(b+off+2);
        off+=4;
        if((len^inv)!=65535u||len>end-off||(U64)used+len>total)return DENY_FORMAT;
        for(U32 i=0;i<len;i++){U8 x=b[off+i];
            if(used%row==0&&x>4)return DENY_FORMAT;
            used++;
            a=(a+x)%65521u;
            c=(c+a)%65521u;
        }
        off+=len;
    }
    return off==end&&(U64)used==total&&be32(b+end)==((c<<16)|a)?ALLOW:DENY_FORMAT;
}
static enum Verdict png_check(const U8*b,U32 n){
    static const U8 sig[]={137,80,78,71,13,10,26,10};
    if(n<57||!bytes_eq(b,sig,8))return DENY_FORMAT;
    U32 off=8,stage=0,w=0,h=0,channels=0;
    while(off<n){
        if(n-off<12)return DENY_FORMAT;
        U32 len=be32(b+off),type=be32(b+off+4);
        if(len>n-off-12)return DENY_FORMAT;
        const U8*d=b+off+8;
        if(crc32(b+off+4,len+4)!=be32(d+len))return DENY_FORMAT;
        if(stage==0){
            if(type!=0x49484452u||len!=13)return DENY_FORMAT;
            w=be32(d);
            h=be32(d+4);
            if(!w||!h||w>DIM_LIMIT||h>DIM_LIMIT||(U64)w*h*4>CAP)return DENY_SIZE;
            if(d[8]!=8||(d[9]!=2&&d[9]!=6)||d[10]||d[11]||d[12])return DENY_UNSUPPORTED;
            channels=d[9]==2?3:4;
        }else if(stage==1){
            if(type!=0x49444154u)return DENY_UNSUPPORTED;
            enum Verdict v=stored_zlib(d,len,1+w*channels,h);
            if(v!=ALLOW)return v;
        }else if(stage==2){
            if(type!=0x49454e44u||len||off+12!=n)return DENY_FORMAT;
            return ALLOW;
        }else return DENY_FORMAT;
        stage++;
        off+=len+12;
    }
    return DENY_INCOMPLETE;
}
static enum Verdict gate_begin(Gate*g,enum Kind k,U64 len,const U8*d){
    g->used=0;
    g->length=0;
    g->released=0;
    g->started=1;
    g->kind=k;
    g->verdict=HOLD;
    if(!d)return g->verdict=DENY_HASH;
    if(k!=PNG&&k!=TGA&&k!=DDS)return g->verdict=DENY_UNSUPPORTED;
    if(!len||len>CAP)return g->verdict=DENY_SIZE;
    g->length=(U32)len;
    for(U32 i=0;i<32;i++)g->digest[i]=d[i];
    if(ioc_digest(d))return g->verdict=DENY_IOC;
    return HOLD;
}
static enum Verdict gate_feed(Gate*g,const U8*b,U32 n){
    if(!g->started)return g->verdict=DENY_STATE;
    if(g->verdict!=HOLD)return g->verdict;
    if((n&&!b)||n>g->length-g->used)return g->verdict=DENY_SIZE;
    for(U32 i=0;i<n;i++)g->bytes[g->used+i]=b[i];
    g->used+=n;
    return HOLD;
}
static enum Verdict gate_commit(Gate*g,HashFn hash){
    if(!g->started)return g->verdict=DENY_STATE;
    if(g->verdict!=HOLD)return g->verdict;
    if(g->used!=g->length)return g->verdict=DENY_INCOMPLETE;
    U8 digest[32];
    if(!hash||!hash(g->bytes,g->used,digest))return g->verdict=DENY_HASH;
    if(ioc_digest(digest))return g->verdict=DENY_IOC;
    if(!bytes_eq(digest,g->digest,32))return g->verdict=DENY_HASH;
    enum Reason r=inspect_header((const U16[]){0},g->used,g->bytes,g->used);
    if(r!=NORMAL)return g->verdict=DENY_FORMAT;
    return g->verdict=(g->kind==PNG?png_check(g->bytes,g->used):g->kind==DDS?dds_check(g->bytes,g->used):tga_check(g->bytes,g->used));
}
static int gate_release(Gate*g,SinkFn sink,void*ctx){
    if(g->verdict!=ALLOW||g->released||!sink)return 0;
    g->released=1;
    if(!sink(g->bytes,g->used,ctx)){g->verdict=DENY_SINK;
        return 0;
    }
    return 1;
}
#endif
