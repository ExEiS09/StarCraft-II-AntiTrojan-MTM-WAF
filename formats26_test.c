#include <assert.h>
#include <stdio.h>
#include <string.h>
#define crc32 zlib_crc32
#include <zlib.h>
#undef crc32
#include "raster_probe.h"
#include "dds_profile.h"
#include "icc_probe.h"
static U8 legacy[262273],dds[512],profile[256],zbuf[512],png[1024];
static void le(U8*p,U32 n){for(U32 i=0;i<4;i++)p[i]=(U8)(n>>(i*8));}
static void be(U8*p,U32 n){for(U32 i=0;i<4;i++)p[i]=(U8)(n>>(24-i*8));}
static U32 fixture(const U8*b,U32 n){
    unsigned long zn=sizeof(zbuf);assert(compress(zbuf,&zn,b,n)==Z_OK);
    memset(png,0,sizeof(png));
    U32 len=(U32)zn+3;be(png+8,len);memcpy(png+12,"iCCP",4);png[16]='p';
    memcpy(png+19,zbuf,zn);be(png+16+len,crc32(png+12,len+4));return 20+len;
}
int main(void){
    U32 t=0;assert(dds_profile_selftest());t++;
    le(dds,0x20534444);le(dds+4,124);le(dds+8,0x81007);le(dds+12,8);le(dds+16,8);le(dds+20,32);le(dds+76,32);le(dds+80,4);le(dds+84,0x31545844);le(dds+108,0x1000);
    assert(dds_profile_check(dds,160)==DDS_OK);t++;
    assert(dds_profile_check(dds,159)==DDS_LENGTH);t++;
    assert(dds_profile_check(dds,161)==DDS_LENGTH);t++;
    le(dds+8,0xa1007);le(dds+28,4);le(dds+108,0x401008);
    assert(dds_profile_check(dds,184)==DDS_OK);t++;
    le(dds+28,5);assert(dds_profile_check(dds,192)==DDS_MIPS);t++;
    le(dds+28,4);dds[32]=1;assert(dds_profile_check(dds,184)==DDS_RESERVED);t++;dds[32]=0;
    le(dds+84,0x30315844);assert(dds_profile_check(dds,184)==DDS_FOURCC);t++;
    le(legacy,0x20534444);le(legacy+4,124);le(legacy+8,0x1007);le(legacy+12,512);le(legacy+16,512);le(legacy+76,32);le(legacy+80,4);le(legacy+84,0x35545844);le(legacy+108,0x1000);
    assert(dds_profile_check(legacy,262272)==DDS_OK);t++;
    assert(dds_profile_check(legacy,262271)==DDS_LENGTH);t++;
    assert(dds_profile_check(legacy,262273)==DDS_LENGTH);t++;
    le(legacy+20,1);assert(dds_profile_check(legacy,262272)==DDS_FLAGS);t++;le(legacy+20,0);
    le(legacy+16,511);assert(dds_profile_check(legacy,262272)==DDS_FLAGS);t++;le(legacy+16,512);
    legacy[32]=1;assert(dds_profile_check(legacy,262272)==DDS_RESERVED);t++;legacy[32]=0;
    le(legacy+84,0x31545844);assert(dds_profile_check(legacy,262272)==DDS_FLAGS);t++;
    be(profile,160);memcpy(profile+16,"RGB ",4);memcpy(profile+36,"acsp",4);
    be(profile+128,1);be(profile+136,144);be(profile+140,16);
    U32 n=fixture(profile,160);assert(icc_probe(png,n,profile,160)==ICC_MATCH);t++;
    assert(icc_probe(png,n,0,0)==ICC_NO_BASE);t++;
    profile[159]=1;assert(icc_probe(png,n,profile,160)==ICC_DIFFERENT);t++;
    png[n-5]^=1;assert(icc_probe(png,n,profile,160)==ICC_ZLIB);t++;png[n-5]^=1;
    profile[139]=0;assert(!icc_header(profile,160));t++;
    n=fixture(profile,160);assert(icc_probe(png,n,0,0)==ICC_FORMAT);t++;
    printf("DDS/ICC %u/%u\n",t,t);
}
