#ifndef RASTER_PROBE_H
#define RASTER_PROBE_H
#include "gate.h"
enum RasterResult { R_UNTESTED=0,R_MATCH,R_ENVELOPE,R_ZLIB,R_TREE,R_STREAM,R_SIZE,R_FILTER,R_ADLER,R_LIMIT };
typedef struct { const U8*b;
    U32 bit,end;
    int bad;
} RPBits;
typedef struct { U32 count[16],first[16],index[16];
    U16 symbols[288];
    U32 max;
} RPTree;
typedef struct { U32 produced,expected,row,adler_a,adler_b,window,blocks;
    U8 *dest;
} RPOutput;
static U8 rp_history[32768],rp_idat[CAP];
static U32 rp_count;
static U32 rp_bits(RPBits*b,U32 n){
    if(n>16||b->bit>b->end||n>b->end-b->bit){b->bad=1;
        return 0;
    }
    U32 v=0;
    for(U32 i=0;i<n;i++,b->bit++)v|=((b->b[b->bit>>3]>>(b->bit&7))&1u)<<i;
    return v;
}
static int rp_tree(RPTree*t,const U8*l,U32 n,int mode){
    if(n>288)return 0;
    t->max=0;
    for(U32 j=0;j<16;j++)t->count[j]=t->first[j]=t->index[j]=0;
    for(U32 j=0;j<n;j++){if(l[j]>15)return 0;
        if(l[j]){t->count[l[j]]++;
            if(l[j]>t->max)t->max=l[j];
        }}
    if(!t->max)return mode==2;
    U32 first=0,index=0;
    for(U32 k=1;k<=15;k++){first=(first+t->count[k-1])*2;
        t->first[k]=first;
        t->index[k]=index;
        if(first+t->count[k]>(1u<<k))return 0;
        for(U32 j=0;j<n;j++)if(l[j]==k)t->symbols[index++]=(U16)j;
    }
    if(first+t->count[15]!=(1u<<15)&&!(mode!=0&&index==1&&t->max==1))return 0;
    return 1;
}
static int rp_symbol(RPBits*b,const RPTree*t){
    U32 code=0;
    for(U32 k=1;k<=t->max;k++){code=code*2+rp_bits(b,1);
        if(b->bad)return -1;
        if(code>=t->first[k]&&code-t->first[k]<t->count[k])return t->symbols[t->index[k]+code-t->first[k]];
    }return -1;
}
static int rp_dynamic(RPBits*b,RPTree*lit,RPTree*dist){
    U32 nl=257+rp_bits(b,5),nd=1+rp_bits(b,5),nc=4+rp_bits(b,4);
    if(b->bad||nl>286||nd>32)return 0;
    static const U8 order[]={16,17,18,0,8,7,9,6,10,5,11,4,12,3,13,2,14,1,15};
    U8 cl[19]={0},len[318];
    RPTree ct;
    for(U32 i=0;i<nc;i++)cl[order[i]]=(U8)rp_bits(b,3);
    if(b->bad||!rp_tree(&ct,cl,19,0))return 0;
    U32 off=0;
    while(off<nl+nd){
        int s=rp_symbol(b,&ct);
        if(s<0)return 0;
        if(s<16){len[off++]=(U8)s;
            continue;
        }
        U32 count=0;
        U8 val=0;
        if(s==16){if(!off)return 0;
            val=len[off-1];
            count=3+rp_bits(b,2);
        }
        else if(s==17)count=3+rp_bits(b,3);
        else if(s==18)count=11+rp_bits(b,7);
        else return 0;
        if(b->bad||count>nl+nd-off)return 0;
        while(count--)len[off++]=val;
    }
    return len[256]&&rp_tree(lit,len,nl,1)&&rp_tree(dist,len+nl,nd,2);
}
static int rp_fixed(RPTree*lit,RPTree*dist){
    U8 l[288],d[32];
    for(U32 i=0;i<288;i++)l[i]=i<144?8:i<256?9:i<280?7:8;
    for(U32 i=0;i<32;i++)d[i]=5;
    return rp_tree(lit,l,288,1)&&rp_tree(dist,d,32,2);
}
static enum RasterResult rp_emit(RPOutput*o,U8 v){
    if(o->produced>=o->expected)return R_SIZE;
    if(o->row&&o->produced%o->row==0&&v>4)return R_FILTER;
    if(o->dest)o->dest[o->produced]=v;
    rp_history[o->produced&32767u]=v;
    o->produced++;
    o->adler_a=(o->adler_a+v)%65521u;
    o->adler_b=(o->adler_b+o->adler_a)%65521u;
    return R_MATCH;
}
static enum RasterResult rp_inflate_ex(const U8*b,U32 n,U32 row,U32 expected,U8*dest,int exact){
    rp_count=0;
    if(!b||n<8||n>CAP||!expected||expected>CAP)return R_SIZE;
    if((b[0]&15)!=8||(b[0]>>4)>7||((b[0]*256u+b[1])%31)||(b[1]&32))return R_ZLIB;
    RPBits br={b,16,(n-4)*8,0};
    RPOutput o={0,expected,row,1,0,1u<<((b[0]>>4)+8),0,dest};
    static const U16 lb[]={3,4,5,6,7,8,9,10,11,13,15,17,19,23,27,31,35,43,51,59,67,83,99,115,131,163,195,227,258};
    static const U8 le[]={0,0,0,0,0,0,0,0,1,1,1,1,2,2,2,2,3,3,3,3,4,4,4,4,5,5,5,5,0};
    static const U16 db[]={1,2,3,4,5,7,9,13,17,25,33,49,65,97,129,193,257,385,513,769,1025,1537,2049,3073,4097,6145,8193,12289,16385,24577};
    enum RasterResult r=R_STREAM;
    U32 last=0;
    while(!last){
        if(++o.blocks>4096){r=R_LIMIT;
            goto done;
        }
        last=rp_bits(&br,1);
        U32 type=rp_bits(&br,2);
        if(br.bad||type==3){r=R_STREAM;
            goto done;
        }
        if(type==0){
            br.bit=(br.bit+7)&~7u;
            U32 len=rp_bits(&br,16),inv=rp_bits(&br,16);
            if(br.bad||(len^inv)!=65535u){r=R_STREAM;
                goto done;
            }
            while(len--){U8 v=(U8)rp_bits(&br,8);
                if(br.bad){r=R_STREAM;
                    goto done;
                }r=rp_emit(&o,v);
                if(r!=R_MATCH)goto done;
            }
            continue;
        }
        RPTree lit,dist;
        if(!(type==1?rp_fixed(&lit,&dist):rp_dynamic(&br,&lit,&dist))){r=R_TREE;
            goto done;
        }
        for(;;){
            int s=rp_symbol(&br,&lit);
            if(s<0||s>285){r=R_STREAM;
                goto done;
            }
            if(s==256)break;
            if(s<256){r=rp_emit(&o,(U8)s);
                if(r!=R_MATCH)goto done;
                continue;
            }
            U32 idx=(U32)s-257,len=lb[idx]+rp_bits(&br,le[idx]);
            if(idx==27&&len==258){r=R_STREAM;
                goto done;
            }
            int ds=rp_symbol(&br,&dist);
            if(ds<0||ds>29||br.bad){r=R_STREAM;
                goto done;
            }
            U32 extra=ds<4?0:(U32)ds/2-1,distance=db[ds]+rp_bits(&br,extra);
            if(br.bad||distance>o.produced||distance>o.window||!distance){r=R_STREAM;
                goto done;
            }
            if(len>o.expected-o.produced){r=R_SIZE;
                goto done;
            }
            while(len--){r=rp_emit(&o,rp_history[(o.produced-distance)&32767u]);
                if(r!=R_MATCH)goto done;
            }
        }
    }
    if(br.bad||((br.bit+7)&~7u)!=br.end){r=R_STREAM;
        goto done;
    }
    if(exact&&o.produced!=o.expected){r=R_SIZE;
        goto done;
    }
    r=be32(b+n-4)==((o.adler_b<<16)|o.adler_a)?R_MATCH:R_ADLER;
    done:rp_count=o.produced;
    for(U32 i=0;i<sizeof(rp_history);i++)((volatile U8*)rp_history)[i]=0;
    return r;
}
static enum RasterResult rp_inflate(const U8*b,U32 n,U32 row,U32 height){
    if(!row||!height||(U64)row*height>CAP){rp_count=0;return R_SIZE;}
    return rp_inflate_ex(b,n,row,row*height,0,1);
}
static enum RasterResult rp_png(const U8*b,U32 n,U32*icc){
    *icc=0;
    rp_count=0;
    static const U8 sig[]={137,80,78,71,13,10,26,10};
    if(!b||n<57||n>CAP||!bytes_eq(b,sig,8))return R_ENVELOPE;
    U32 off=8,count=0,used=0,header=0,phys=0,idat=0,end=0;
    enum RasterResult r=R_ENVELOPE;
    while(off<n){
        if(++count>4096||n-off<12)goto done;
        U32 len=be32(b+off),type=be32(b+off+4);
        if(len>n-off-12)goto done;
        const U8*d=b+off+8;
        if(crc32(b+off+4,len+4)!=be32(d+len))goto done;
        if(!header){
            if(type!=0x49484452u||len!=13||be32(d)!=800||be32(d+4)!=600||d[8]!=8||d[9]!=6||d[10]||d[11]||d[12])goto done;
            header=1;
        }else if(type==0x70485973u){
            if(idat||phys||len!=9||d[8]>1)goto done;
            phys=1;
        }else if(type==0x69434350u){
            if(idat||*icc||len<4)goto done;
            U32 i=0;
            while(i<len&&i<80&&d[i])i++;
            if(!i||i>=80||i+2>=len||d[i]||d[i+1])goto done;
            *icc=1;
        }else if(type==0x49444154u){
            if(len>CAP-used)goto done;
            for(U32 j=0;j<len;j++)rp_idat[used+j]=d[j];
            used+=len;
            idat=1;
        }else if(type==0x49454e44u){
            if(!idat||len||n-off!=12)goto done;
            end=1;
            break;
        }else goto done;
        off+=len+12;
    }
    if(end)r=rp_inflate(rp_idat,used,3201,600);
    done:for(U32 i=0;i<used;i++)((volatile U8*)rp_idat)[i]=0;
    return r;
}
static int rp_png_admit(const U8*b,U32 n,enum RasterResult result,U32 icc){
    if(result!=R_MATCH||icc||!b||n<57||n>CAP)return 0;
    U32 off=8;
    while(off<n){
        if(n-off<12)return 0;
        U32 len=be32(b+off),type=be32(b+off+4);
        if(len>n-off-12)return 0;
        const U8*d=b+off+8;
        if(type==0x70485973u){
            if(len!=9||!be32(d)||!be32(d+4)||be32(d)>1000000||be32(d+4)>1000000||d[8]>1)return 0;
        }else if(type==0x69434350u)return 0;
        else if(type==0x49444154u&&!len)return 0;
        off+=len+12;
    }
    return off==n;
}
static const U8 rp_dynamic_fixture[]={120,218,37,147,7,18,132,48,12,3,45,215,255,255,152,85,184,129,57,72,98,91,141,216,173,172,74,245,234,106,107,130,247,203,145,110,54,154,183,24,54,46,38,189,158,161,136,188,213,42,217,156,100,191,226,122,115,46,50,87,98,61,35,55,107,174,90,67,227,136,137,218,157,229,86,198,44,27,225,189,170,237,211,109,171,39,46,123,105,211,236,238,0,35,166,139,55,94,54,84,65,83,202,246,186,66,13,134,165,164,75,75,197,77,130,8,4,44,244,109,222,165,0,172,241,13,133,217,6,247,210,209,109,14,74,37,166,245,168,64,3,224,76,5,229,69,7,211,239,20,167,106,105,194,94,220,48,10,41,120,236,110,81,47,196,152,97,17,132,209,107,197,54,202,117,12,41,159,227,244,38,32,105,80,195,211,33,68,29,112,217,61,104,5,8,97,207,136,30,116,130,15,19,30,188,166,182,126,153,120,134,6,203,238,11,52,138,45,126,213,32,192,250,26,104,211,64,8,129,160,112,161,162,238,162,177,39,250,226,80,18,99,185,239,198,67,132,95,96,180,244,212,219,40,128,138,27,227,32,7,48,33,239,89,84,164,108,171,213,48,224,82,173,49,89,121,65,139,121,96,47,25,111,150,208,25,115,48,17,51,8,12,39,97,71,138,210,230,59,14,140,108,68,83,63,26,176,192,118,71,162,85,47,34,72,250,176,146,128,164,200,77,205,31,92,52,197,7,112,20,185,67,198,225,44,137,227,194,35,212,166,224,152,194,133,101,131,175,158,62,101,114,132,11,125,208,129,71,134,38,24,155,49,251,206,16,147,198,91,48,226,189,173,97,7,22,194,24,194,187,207,3,70,29,121,184,129,193,14,9,240,211,145,47,106,207,160,108,29,49,99,51,158,75,216,157,207,137,48,54,126,145,111,10,63,86,73,3,24,73,211,208,136,6,97,167,240,197,238,58,80,72,4,127,190,12,198,130,67,150,132,14,237,40,61,74,254,254,76,6,154,252,115,186,80,27,225,101,172,124,112,124,143,214,29,199,253,137,121,5,124,6,4,178,119,68,254,81,15,0,98,11,184,34,23,99,19,25,68,175,123,105,177,208,16,73,135,8,57,80,26,17,129,252,186,201,91,139,69,254,224,84,31,29,176,13,145};
static const U8 rp_fixed_fixture[]={120,1,99,96,99,99,102,98,102,102,98,100,97,99,100,103,102,99,102,101,0,242,217,153,88,25,25,217,89,217,24,88,128,60,6,86,160,4,59,3,43,19,72,156,137,129,145,129,129,137,157,141,145,141,145,9,40,201,202,4,148,103,102,96,103,97,99,98,101,103,96,98,98,99,100,4,138,51,49,48,177,49,49,179,178,51,179,48,178,2,13,102,96,96,101,96,102,99,99,101,3,98,70,38,6,86,54,160,4,3,72,142,153,153,141,133,157,145,157,141,133,145,133,149,129,157,137,133,13,104,12,11,80,150,141,21,232,12,6,86,22,102,32,15,200,97,99,96,100,102,0,26,10,212,198,198,206,194,204,192,200,2,116,3,27,80,11,11,51,35,27,80,7,59,43,19,208,69,64,23,0,5,88,216,217,152,216,217,153,24,129,14,102,100,5,97,160,23,88,217,88,128,238,102,3,154,8,50,134,29,232,37,102,70,160,109,44,172,140,204,64,215,0,29,204,196,196,200,0,212,206,12,52,1,228,125,22,38,70,160,42,102,54,160,33,64,57,6,118,86,160,85,192,160,0,50,89,88,88,24,129,250,25,129,129,193,202,10,20,4,186,144,129,133,13,20,98,108,12,204,32,125,64,75,152,65,234,128,170,217,152,128,142,4,26,192,204,10,100,177,3,3,130,153,29,232,92,160,44,59,208,91,12,64,23,2,125,15,180,130,133,21,24,78,64,255,0,109,0,59,143,5,168,151,25,18,76,64,54,208,27,64,97,144,185,64,167,1,53,131,2,159,153,153,21,24,0,108,32,196,10,244,54,208,0,70,96,64,0,3,20,232,23,160,14,102,118,118,6,22,96,244,48,176,176,51,176,3,67,18,24,177,64,204,206,206,10,178,132,17,24,95,64,55,130,130,30,168,31,20,81,64,135,50,2,49,48,226,128,158,3,58,140,17,24,188,236,160,64,5,6,37,11,40,180,88,128,62,0,34,70,102,54,144,155,64,33,207,8,244,22,208,62,160,219,153,25,65,238,101,98,102,4,134,51,48,114,128,145,8,140,12,96,130,1,170,4,250,14,152,138,152,64,145,15,74,14,64,43,89,128,129,198,200,2,246,6,208,23,192,104,7,37,9,22,70,102,112,18,1,6,41,216,173,192,20,192,4,212,4,50,20,228,127,160,187,128,134,2,227,1,232,14,102,96,186,3,6,35,43,80,45,48,197,1,17,48,142,128,161,13,212,192,14,180,5,136,128,81,198,10,140,87,144,237,172,204,32,207,1,19,23,48,124,128,225,0,100,2,45,101,2,186,145,5,104,13,27,88,13,48,153,176,0,227,22,232,70,96,220,131,162,6,40,3,244,5,35,48,98,128,137,151,13,28,7,64,171,216,129,233,129,157,21,232,3,54,86,96,10,0,177,216,129,233,11,168,151,29,228,40,80,212,1,147,25,80,146,1,28,75,192,232,102,2,199,4,3,200,109,64,192,192,4,182,5,8,128,162,192,212,0,116,35,48,53,177,2,13,2,26,192,0,138,41,96,188,128,98,23,148,160,128,65,4,244,63,48,103,0,173,5,186,131,17,20,36,64,19,88,64,73,9,236,37,80,254,3,121,6,232,77,32,13,84,205,12,12,109,96,192,51,130,220,10,204,112,192,252,8,10,119,96,140,131,178,24,72,4,232,62,144,131,128,46,3,43,97,4,1,160,126,160,3,128,201,22,232,56,102,96,186,96,5,69,34,208,34,160,89,236,224,212,2,10,104,160,71,152,64,137,8,24,28,192,144,6,6,34,208,201,96,211,24,65,82,108,192,40,2,101,56,70,102,0,29,176,13,145};
static U32 rp_self_ok,rp_self_bad;
static void rp_assert(int value){if(value)rp_self_ok++;
    else rp_self_bad++;
}
static void rp_selftest(void){
    rp_self_ok=rp_self_bad=0;
    rp_assert(rp_inflate(rp_dynamic_fixture,sizeof(rp_dynamic_fixture),17,64)==R_MATCH&&rp_count==1088);
    rp_assert(rp_inflate(rp_fixed_fixture,sizeof(rp_fixed_fixture),17,64)==R_MATCH&&rp_count==1088);
    static const U8 stored[]={120,1,1,4,0,251,255,0,0,127,255,2,1,1,127};
    rp_assert(rp_inflate(stored,sizeof(stored),4,1)==R_MATCH);
    rp_assert(rp_inflate(rp_dynamic_fixture,sizeof(rp_dynamic_fixture)-1,17,64)!=R_MATCH);
    rp_assert(rp_inflate(rp_dynamic_fixture,sizeof(rp_dynamic_fixture),17,63)==R_SIZE);
    rp_assert(rp_inflate(rp_dynamic_fixture,sizeof(rp_dynamic_fixture),17,65)==R_SIZE);
    U8 bad[sizeof(stored)];
    for(U32 i=0;i<sizeof(stored);i++)bad[i]=stored[i];
    bad[sizeof(stored)-1]^=1;
    rp_assert(rp_inflate(bad,sizeof(bad),4,1)==R_ADLER);
    bad[7]=5;
    rp_assert(rp_inflate(bad,sizeof(bad),4,1)==R_FILTER);
}
#endif
