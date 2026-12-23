#include <assert.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#define crc32 zlib_crc32
#include <zlib.h>
#undef crc32
#include "raster_probe.h"
static U8 pix[1920600],z[CAP],png[CAP];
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
static U32 pack(U32 n,int level,int strategy){z_stream s={0};
    assert(deflateInit2(&s,level,Z_DEFLATED,15,8,strategy)==Z_OK);
    s.next_in=pix;
    s.avail_in=n;
    s.next_out=z;
    s.avail_out=sizeof(z);
    assert(deflate(&s,Z_FINISH)==Z_STREAM_END);
    U32 result=(U32)s.total_out;
    assert(deflateEnd(&s)==Z_OK);
    return result;
}
static U32 fixture(U32 zn,int icc){
    const U8 sig[]={137,80,78,71,13,10,26,10};
    memcpy(png,sig,8);
    U8 ih[]={0,0,3,32,0,0,2,88,8,6,0,0,0},phys[9]={0,0,14,196,0,0,14,196,1},ic[]={ 'p',0,0,1 };
    U32 n=8;
    n+=chunk(png+n,"IHDR",ih,13);
    n+=chunk(png+n,"pHYs",phys,9);
    if(icc)n+=chunk(png+n,"iCCP",ic,4);
    for(U32 i=0;i<zn;){U32 part=zn-i;
        if(part>16384)part=16384;
        n+=chunk(png+n,"IDAT",z+i,part);
        i+=part;
    }
    n+=chunk(png+n,"IEND",0,0);
    return n;
}
int main(void){rp_selftest();
    assert(rp_self_ok==8&&!rp_self_bad);
    U32 seed=1,icc=0;
    for(U32 i=0;i<sizeof(pix);i++){seed=seed*1664525u+1013904223u;
        pix[i]=(i%3201)?(seed>>24)%31:0;
    }
    int strategies[]={Z_DEFAULT_STRATEGY,Z_FIXED,Z_HUFFMAN_ONLY,Z_RLE};
    U32 scenarios=0;
    for(int l=0;l<=9;l+=3)for(U32 s=0;s<4;s++){
        U32 n=pack(sizeof(pix),l,strategies[s]);
        assert(rp_inflate(z,n,3201,600)==R_MATCH&&rp_count==sizeof(pix));
        scenarios++;
    }
    U32 zn=pack(sizeof(pix),6,Z_DEFAULT_STRATEGY);
    assert(rp_inflate(z,zn,3201,599)==R_SIZE);
    scenarios++;
    assert(rp_inflate(z,zn,3201,601)==R_SIZE);
    scenarios++;
    z[zn-1]^=1;
    assert(rp_inflate(z,zn,3201,600)==R_ADLER);
    z[zn-1]^=1;
    scenarios++;
    assert(rp_inflate(z,zn-1,3201,600)!=R_MATCH);
    scenarios++;
    z[zn]=0;
    assert(rp_inflate(z,zn+1,3201,600)!=R_MATCH);
    scenarios++;
    pix[0]=5;
    U32 bad=pack(sizeof(pix),6,0);
    assert(rp_inflate(z,bad,3201,600)==R_FILTER);
    scenarios++;
    pix[0]=0;
    zn=pack(sizeof(pix),6,0);
    U32 n=fixture(zn,1);
    assert(rp_png(png,n,&icc)==R_MATCH&&icc==1);
    assert(!rp_png_admit(png,n,R_MATCH,icc));scenarios++;
    scenarios++;
    png[n]=0;
    assert(rp_png(png,n+1,&icc)==R_ENVELOPE);
    scenarios++;
    png[20]^=1;
    assert(rp_png(png,n,&icc)==R_ENVELOPE);
    png[20]^=1;
    scenarios++;
    n=fixture(zn,0);
    assert(rp_png(png,n,&icc)==R_MATCH&&!icc);
    assert(rp_png_admit(png,n,R_MATCH,icc));scenarios++;
    assert(!rp_png_admit(png,n,R_STREAM,0));scenarios++;
    memset(png+41,0,8);put32(png+50,crc32(png+37,13));
    assert(rp_png(png,n,&icc)==R_MATCH&&!icc);
    assert(!rp_png_admit(png,n,R_MATCH,icc));scenarios++;
    scenarios++;
    for(U32 i=0;i<256;i++){
        U32 len=8+seed%256;
        seed=seed*1664525u+1013904223u;
        z[0]=0x78;
        z[1]=0x9c;
        for(U32 j=2;j<len;j++){seed=seed*1664525u+1013904223u;
            z[j]=seed>>24;
        }
        assert(rp_inflate(z,len,17,2)!=R_MATCH);
    }
    printf("raster: %u scenarios, 256 randomized malformed streams passed\n",scenarios);
}
