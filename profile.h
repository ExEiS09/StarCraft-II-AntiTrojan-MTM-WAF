#ifndef PROFILE_H
#define PROFILE_H
#include "gate.h"
typedef struct {
    U32 kind,w,h,depth,mode,desc,interlace,flags,footer,ext,dev;
    U32 chunks,idats,idat_bytes,ancillary,critical,crc_bad,issues,ancmask,ancunknown;
    U32 zbytes,zlib0,zlib1,deflate,trail;
    U64 nominal;
} Profile;
enum { P_TRUNC=1,P_HEADER=2,P_ORDER=4,P_CRC=8,P_TRAIL=16,P_LIMIT=32,P_ZLIB=64 };
static Profile profile_tga(const U8*b,U32 n){
    Profile p={0};
    p.kind=1;
    if(n<18||n>CAP){p.issues=P_TRUNC;
        return p;
    }
    p.w=le16(b+12);
    p.h=le16(b+14);
    p.depth=b[16];
    p.mode=b[2];
    p.desc=b[17];
    p.flags=(b[0]!=0?1u:0u)|(b[1]!=0?2u:0u);
    for(U32 i=3;i<12;i++)if(b[i])p.flags|=4;
    if(!p.w||!p.h||p.w>DIM_LIMIT||p.h>DIM_LIMIT)p.issues|=P_LIMIT;
    if(p.mode==2&&!p.flags&&(p.depth==24||p.depth==32))p.nominal=18ULL+(U64)p.w*p.h*(p.depth/8);
    static const U8 sig[]="TRUEVISION-XFILE.";
    if(n>=26&&bytes_eq(b+n-18,sig,18)){
        p.footer=1;
        p.ext=le32(b+n-26)!=0;
        p.dev=le32(b+n-22)!=0;
    }
    if(p.nominal&&p.nominal<=n)p.trail=n-(U32)p.nominal;
    else if(p.nominal>n)p.issues|=P_TRUNC;
    return p;
}
static Profile profile_png(const U8*b,U32 n){
    Profile p={0};
    p.kind=2;
    static const U8 sig[]={137,80,78,71,13,10,26,10};
    if(n<8||n>CAP||!bytes_eq(b,sig,8)){p.issues=P_HEADER;
        return p;
    }
    U32 off=8,seen_header=0,seen_end=0,idstate=0;
    while(off<n){
        if(p.chunks>=4096){p.issues|=P_LIMIT;
            break;
        }
        if(n-off<12){p.issues|=P_TRUNC;
            break;
        }
        U32 len=be32(b+off),type=be32(b+off+4);
        if(len>n-off-12){p.issues|=P_TRUNC;
            break;
        }
        const U8*d=b+off+8;
        p.chunks++;
        if(crc32(b+off+4,len+4)!=be32(d+len)){p.crc_bad++;
            p.issues|=P_CRC;
        }
        if(!seen_header&&type!=0x49484452u)p.issues|=P_ORDER;
        if(type==0x49484452u){
            if(seen_header||p.chunks!=1||len!=13)p.issues|=P_HEADER;
            else {p.w=be32(d);
                p.h=be32(d+4);
                p.depth=d[8];
                p.mode=d[9];
                p.interlace=d[12];
                if(!p.w||!p.h||p.w>DIM_LIMIT||p.h>DIM_LIMIT)p.issues|=P_LIMIT;
                if(d[10]||d[11]||p.interlace>1)p.issues|=P_HEADER;
            }
            seen_header=1;
        }else if(type==0x49444154u){
            if(idstate==2)p.issues|=P_ORDER;
            idstate=1;
            p.idats++;
            p.idat_bytes+=len;
            for(U32 j=0;j<len&&p.zbytes<3;j++){
                if(p.zbytes==0)p.zlib0=d[j];
                else if(p.zbytes==1)p.zlib1=d[j];
                else p.deflate=(d[j]>>1)&3;
                p.zbytes++;
            }
        }else if(type==0x49454e44u){
            if(len||!p.idats)p.issues|=P_ORDER;
            seen_end=1;
            off+=len+12;
            p.trail=n-off;
            if(p.trail)p.issues|=P_TRAIL;
            break;
        }else {
            if(type!=0x504c5445u){if(b[off+4]&32){
                    p.ancillary++;
                    const U32 known[]={0x67414d41u,0x73524742u,0x70485973u,0x6348524du,0x69434350u,0x74455874u,0x7a545874u,0x69545874u,0x74494d45u,0x624b4744u,0x73424954u,0x74524e53u};
                    U32 j=0;
                    for(;j<sizeof(known)/sizeof(known[0]);j++)if(type==known[j]){p.ancmask|=1u<<j;
                        break;
                    }
                    if(j==sizeof(known)/sizeof(known[0]))p.ancunknown++;
                }else p.critical++;
            }
            if(idstate==1)idstate=2;
        }
        off+=len+12;
    }
    if(!seen_header||!seen_end||!p.idats)p.issues|=P_ORDER;
    if(p.zbytes<3||(p.zlib0&15)!=8||(p.zlib0>>4)>7||((p.zlib0*256+p.zlib1)%31)||(p.zlib1&32)||p.deflate==3)p.issues|=P_ZLIB;
    return p;
}
#endif
