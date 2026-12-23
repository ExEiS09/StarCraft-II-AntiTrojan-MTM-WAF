#ifndef SHADOW_TGA_H
#define SHADOW_TGA_H
#include "gate.h"
#define SHADOW_W 225u
#define SHADOW_H 150u
#define SHADOW_N (18u+4u*SHADOW_W*SHADOW_H+26u)
enum Shadow { SH_NOT_RUN=0,SH_PROFILE_MATCH,SH_UNVERIFIED,SH_IOC,SH_AMSI,SH_SIZE,SH_HEADER,SH_OFFSETS,SH_FOOTER };
static const U8 shadow_footer[]="TRUEVISION-XFILE.";
static enum Shadow shadow_check(const U8*b,U32 n,U32 digest_match,U32 ioc,U32 amsi){
    if(ioc)return SH_IOC;
    if(digest_match!=1)return SH_UNVERIFIED;
    if(amsi!=1)return SH_AMSI;
    if(!b||n!=SHADOW_N)return SH_SIZE;
    if(b[0]||b[1]||b[2]!=2||b[16]!=32||b[17]!=40)return SH_HEADER;
    for(U32 i=3;i<12;i++)if(b[i])return SH_HEADER;
    if(le16(b+12)!=SHADOW_W||le16(b+14)!=SHADOW_H)return SH_HEADER;
    for(U32 i=0;i<8;i++)if(b[n-26+i])return SH_OFFSETS;
    if(!bytes_eq(b+n-18,shadow_footer,sizeof(shadow_footer)))return SH_FOOTER;
    return SH_PROFILE_MATCH;
}
static U8 shadow_fixture[SHADOW_N+1];
static U32 shadow_ok,shadow_fail;
static void shadow_assert(int ok){if(ok)shadow_ok++;
    else shadow_fail++;
}
static void shadow_suite(void){
    U8*b=shadow_fixture;
    U32 n=SHADOW_N;
    shadow_ok=shadow_fail=0;
    for(U32 i=0;i<=n;i++)b[i]=0;
    b[2]=2;
    b[12]=225;
    b[14]=150;
    b[16]=32;
    b[17]=40;
    for(U32 i=0;i<sizeof(shadow_footer);i++)b[n-18+i]=shadow_footer[i];
    shadow_assert(shadow_check(b,n,1,0,1)==SH_PROFILE_MATCH);
    shadow_assert(shadow_check(b,n,0,0,1)==SH_UNVERIFIED);
    shadow_assert(shadow_check(b,n,2,0,1)==SH_UNVERIFIED);
    shadow_assert(shadow_check(b,n,1,1,1)==SH_IOC);
    shadow_assert(shadow_check(b,n,1,0,0)==SH_AMSI);
    shadow_assert(shadow_check(b,n,1,0,2)==SH_AMSI);
    shadow_assert(shadow_check(b,n-1,1,0,1)==SH_SIZE);
    shadow_assert(shadow_check(b,n+1,1,0,1)==SH_SIZE);
    shadow_assert(shadow_check(0,n,1,0,1)==SH_SIZE);
    b[0]=1;
    shadow_assert(shadow_check(b,n,1,0,1)==SH_HEADER);
    b[0]=0;
    b[1]=1;
    shadow_assert(shadow_check(b,n,1,0,1)==SH_HEADER);
    b[1]=0;
    b[2]=10;
    shadow_assert(shadow_check(b,n,1,0,1)==SH_HEADER);
    b[2]=2;
    b[8]=1;
    shadow_assert(shadow_check(b,n,1,0,1)==SH_HEADER);
    b[8]=0;
    b[12]=224;
    shadow_assert(shadow_check(b,n,1,0,1)==SH_HEADER);
    b[12]=225;
    b[15]=8;
    shadow_assert(shadow_check(b,n,1,0,1)==SH_HEADER);
    b[15]=0;
    b[16]=24;
    shadow_assert(shadow_check(b,n,1,0,1)==SH_HEADER);
    b[16]=32;
    b[17]=0;
    shadow_assert(shadow_check(b,n,1,0,1)==SH_HEADER);
    b[17]=40;
    b[n-26]=1;
    shadow_assert(shadow_check(b,n,1,0,1)==SH_OFFSETS);
    b[n-26]=0;
    b[n-19]=1;
    shadow_assert(shadow_check(b,n,1,0,1)==SH_OFFSETS);
    b[n-19]=0;
    b[n-18]^=1;
    shadow_assert(shadow_check(b,n,1,0,1)==SH_FOOTER);
    b[n-18]^=1;
    b[n-1]=1;
    shadow_assert(shadow_check(b,n,1,0,1)==SH_FOOTER);
    b[n-1]=0;
    shadow_assert(tga_check(b,n)!=ALLOW);
    for(U32 i=0;i<=n;i++)b[i]=0;
}
#endif
