#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "profile.h"
#include "fixtures.h"
static void put32(U8*p,U32 v){p[0]=v>>24;
    p[1]=v>>16;
    p[2]=v>>8;
    p[3]=v;
}
static U32 chunk(U8*p,const char*t,const U8*d,U32 n){put32(p,n);
    memcpy(p+4,t,4);
    if(n)memcpy(p+8,d,n);
    put32(p+8+n,crc32(p+4,4+n));
    return n+12;
}
int main(void){
    U8 tga[48]={0};
    tga[2]=2;
    tga[12]=1;
    tga[14]=1;
    tga[16]=32;
    tga[17]=8;
    Profile p=profile_tga(tga,22);
    assert(p.w==1&&p.h==1&&p.depth==32&&p.nominal==22&&!p.trail&&!p.footer&&!p.issues);
    memcpy(tga+30,"TRUEVISION-XFILE.",18);
    p=profile_tga(tga,48);
    assert(p.footer&&p.trail==26&&!p.ext&&!p.dev);
    tga[22]=1;
    p=profile_tga(tga,48);
    assert(p.ext&&!p.dev);
    tga[22]=0;
    assert(profile_tga(tga,17).issues==P_TRUNC);
    assert(profile_tga(tga,18).issues&P_TRUNC);
    assert(tga_check(tga,48)!=ALLOW);
    p=profile_png(png_fixture,sizeof(png_fixture));
    assert(p.chunks==3&&p.idats==1&&!p.issues&&!p.crc_bad&&p.deflate==0);
    U8 a[256];
    memcpy(a,png_fixture,8);
    U8 ihdr[13]={0,0,0,1,0,0,0,1,8,2,0,0,0};
    U8 z[]={0x78,0x9c,0x05,0,0,0,0},x[]={1};
    U32 n=8;
    n+=chunk(a+n,"IHDR",ihdr,13);
    n+=chunk(a+n,"tEXt",x,1);
    n+=chunk(a+n,"IDAT",z,1);
    n+=chunk(a+n,"IDAT",z+1,6);
    n+=chunk(a+n,"IEND",0,0);
    p=profile_png(a,n);
    assert(!p.issues&&p.idats==2&&p.ancillary==1&&p.ancmask==(1u<<5)&&!p.ancunknown&&p.deflate==2&&p.idat_bytes==7);
    assert(png_check(a,n)!=ALLOW);
    a[n]=0;
    p=profile_png(a,n+1);
    assert((p.issues&P_TRAIL)&&p.trail==1);
    a[20]^=1;
    p=profile_png(a,n);
    assert(p.crc_bad==1&&(p.issues&P_CRC));
    a[20]^=1;
    p=profile_png(a,n-1);
    assert(p.issues&P_TRUNC);
    a[8]=255;
    p=profile_png(a,n);
    assert(p.issues&P_TRUNC);
    a[8]=0;
    for(U32 i=0;i<n;i++){(void)profile_png(a,i);
        (void)profile_tga(a,i);
    }
    U32 state=1;
    for(U32 k=0;k<10000;k++){for(U32 i=0;i<sizeof(a);i++){state=1664525u*state+1013904223u;
            a[i]=state>>24;
        }memcpy(a,png_fixture,8);
        (void)profile_png(a,k%sizeof(a));
        (void)profile_tga(a,k%sizeof(a));
    }
    puts("12 profile scenarios + truncation sweep + 10000 randomized inputs passed");
}
