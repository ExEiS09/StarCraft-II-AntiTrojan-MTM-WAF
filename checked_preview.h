#ifndef CHECKED_PREVIEW_H
#define CHECKED_PREVIEW_H
/* Narrow, bounded profiles; not proof of a safe game decoder. */
#include "shadow_tga.h"
#include "raster_probe.h"
#include "dds_profile.h"
#include "cache_core.h"
enum CheckedFormat {CP_REJECT,CP_PNG,CP_TGA,CP_DDS,CP_FORMATS};
enum {CP_MAX=8};
typedef struct {U8 digest[32];U32 size;} CheckedEntry;
typedef struct {CheckedEntry entries[CP_MAX];U32 count;} CheckedLedger;
/* Single writer (proxy); append-only entries published before sending. */
static int cp_find(const CheckedLedger*l,const U8*d,U32*size){
    U32 count=__atomic_load_n(&l->count,__ATOMIC_ACQUIRE);
    for(U32 i=0;i<count;i++)if(bytes_eq(l->entries[i].digest,d,32)){if(size)*size=l->entries[i].size;return 1;}
    return 0;
}
static int cp_register(CheckedLedger*l,const U8*d,U32 size){
    U32 existing=0,n=__atomic_load_n(&l->count,__ATOMIC_ACQUIRE);
    if(!size||size>CAP||ioc_digest(d))return 0;
    if(cp_find(l,d,&existing))return existing==size;
    if(n>=CP_MAX)return 0;
    for(U32 i=0;i<32;i++)l->entries[n].digest[i]=d[i];
    l->entries[n].size=size;
    __atomic_store_n(&l->count,n+1,__ATOMIC_RELEASE);
    return 1;
}
static int cp_name_digest(const U16*rel,U8*d){
    const U16*name=rel;
    for(const U16*p=rel;*p;p++)if(*p=='\\')name=p+1;
    if(length(name)!=69||!suffix(name,(const U16[]){'.','s','2','m','v',0}))return 0;
    for(U32 i=0;i<32;i++){
        U16 a=name[2*i],b=name[2*i+1];
        if(a>127||b>127||!hexlower((U8)a)||!hexlower((U8)b))return 0;
        d[i]=(U8)((hexval((char)a)<<4)|hexval((char)b));
    }
    return !ioc_digest(d);
}
static int cp_cache_match(const CheckedLedger*l,const U8*expected,const U8*b,U32 n,HashFn hf){
    U32 known=0;U8 actual[32];
    if(!b||!hf||!cp_find(l,expected,&known)||n!=known||!hf(b,n,actual))return 0;
    return bytes_eq(actual,expected,32)&&!ioc_digest(actual);
}
/* Additional legacy DDS profile: no mipmaps, no pitch, block-aligned dimensions,
   exact payload size, fixed DXT codecs and no reserved/extension fields. */
static enum DdsReason cp_dds_legacy(const U8*b,U32 n){
    if(!b||n<128||n>CAP||le32(b)!=0x20534444u||le32(b+4)!=124||le32(b+76)!=32)return DDS_HEADER;
    if(le32(b+8)!=0x1007u||le32(b+20)||le32(b+24)||le32(b+28)||le32(b+80)!=4||le32(b+108)!=0x1000u)return DDS_FLAGS;
    U32 w=le32(b+16),h=le32(b+12),fourcc=le32(b+84);
    if(!w||!h||w>DIM_LIMIT||h>DIM_LIMIT||(w&3)||(h&3))return DDS_DIM;
    U32 block=fourcc==0x31545844u?8:fourcc==0x33545844u||fourcc==0x35545844u?16:0;
    if(!block)return DDS_FOURCC;
    for(U32 i=32;i<76;i++)if(b[i])return DDS_RESERVED;
    for(U32 i=88;i<108;i++)if(b[i])return DDS_RESERVED;
    for(U32 i=112;i<128;i++)if(b[i])return DDS_RESERVED;
    U64 size=(U64)(w/4)*(h/4)*block+128;
    return size==n?DDS_OK:DDS_LENGTH;
}
typedef struct {U32 kind,w,h,reason,secondary,icc,flags,fourcc,pitch,mips,caps,legacy;} CPInfo;
static enum CheckedFormat cp_format_info(const U8*b,U32 n,CPInfo*d){
    *d=(CPInfo){0};
    if(!b||!n||n>CAP)return CP_REJECT;
    static const U8 png[]={137,80,78,71,13,10,26,10};
    if(n>=8&&bytes_eq(b,png,8)){
        d->kind=CP_PNG;
        if(n>=24&&be32(b+8)==13&&be32(b+12)==0x49484452u){d->w=be32(b+16);d->h=be32(b+20);}
        d->reason=png_check(b,n);
        if(d->reason==ALLOW)return CP_PNG;
        U32 icc=0;enum RasterResult r=rp_png(b,n,&icc);
        d->secondary=r;d->icc=icc;
        return rp_png_admit(b,n,r,icc)?CP_PNG:CP_REJECT;
    }
    if(n>=4&&bytes_eq(b,(const U8*)"DDS ",4)){
        d->kind=CP_DDS;
        if(n>=128){d->w=le32(b+16);d->h=le32(b+12);d->flags=le32(b+8);d->fourcc=le32(b+84);d->pitch=le32(b+20);d->mips=le32(b+28);d->caps=le32(b+108);}
        d->reason=dds_profile_check(b,n);
        if(d->reason==DDS_OK)return CP_DDS;
        d->legacy=1;d->secondary=cp_dds_legacy(b,n);
        return d->secondary==DDS_OK?CP_DDS:CP_REJECT;
    }
    if(n>=18&&b[1]==0&&(b[2]==2||b[2]==3||b[2]==10||b[2]==11)){
        d->kind=CP_TGA;d->w=le16(b+12);d->h=le16(b+14);d->flags=b[2];d->pitch=b[16];d->caps=b[17];
        d->reason=tga_check(b,n);d->secondary=shadow_check(b,n,1,0,1);
        return d->reason==ALLOW||d->secondary==SH_PROFILE_MATCH?CP_TGA:CP_REJECT;
    }
    if(n>=3&&b[0]==255&&b[1]==216&&b[2]==255)d->kind=4;
    return CP_REJECT;
}
static enum CheckedFormat cp_format(const U8*b,U32 n){CPInfo d;return cp_format_info(b,n,&d);}
static U32 cp_decide_info(const Candidate*c,const U8*b,U32 n,int hash_ok,int amsi,enum CheckedFormat*format,CPInfo*info){
    *format=CP_REJECT;*info=(CPInfo){0};
    if(np_kind(c)!=NP_PREVIEW)return NP_TYPE;
    if(!b||!n||n>CAP)return NP_LIMIT;
    if(ioc_digest(c->digest)||cache_ref_ioc(b,n))return NP_IOC;
    if(!hash_ok)return NP_HASH;
    if(np_header(b,n)==NP_HDR_EXEC)return NP_SIGNATURE;
    if(!amsi)return NP_AMSI;
    *format=cp_format_info(b,n,info);
    return *format==CP_REJECT?NP_IMAGE_MAGIC:NP_OK;
}
static U32 cp_decide(const Candidate*c,const U8*b,U32 n,int hash_ok,int amsi,enum CheckedFormat*format){
    CPInfo d;return cp_decide_info(c,b,n,hash_ok,amsi,format,&d);
}
static U32 cp_deliver(CheckedLedger*l,const Candidate*c,U32 decision,enum CheckedFormat fmt,Channel*down,const U8*b,U32 n,LiveActive active,LiveReceipt*r){
    *r=(LiveReceipt){0};
    if(np_kind(c)!=NP_PREVIEW||decision!=NP_OK||fmt==CP_REJECT||fmt>=CP_FORMATS||!active||!active()||!down||!down->send||!b||!n||n>CAP)return 0;
    if(!cp_register(l,c->digest,n))return 0;
    U8 header[128];U32 h=response_header(header,n);
    if(!np_write(down,header,h,&r->header,active)||!np_write(down,b,n,&r->body,active))return 2;
    r->complete=1;return 1;
}
#endif
