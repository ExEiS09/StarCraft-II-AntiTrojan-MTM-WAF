#ifndef HTTP_GATE_H
#define HTTP_GATE_H
#include "gate.h"
typedef int (*Receive)(void*,U8*,U32);
typedef int (*Transmit)(void*,const U8*,U32);
typedef struct{Receive receive;
    Transmit send;
    void*ctx;
} Channel;
static int literal(const U8*p,U32 n,const char*s){U32 i=0;
    while(s[i]){if(i>=n||p[i]!=(U8)s[i])return 0;
        i++;
    }return i==n;
}
static int body_length(const U8*h,U32 n,U32*out){
    const char*prefix="HTTP/1.1 200 OK\r\nContent-Length: ";
    const char*tail="\r\nConnection: close\r\n\r\n";
    U32 off=0;
    while(prefix[off]){if(off>=n||h[off]!=(U8)prefix[off])return 0;
        off++;
    }
    if(off>=n||h[off]<'1'||h[off]>'9')return 0;
    U32 val=0;
    while(off<n&&h[off]>='0'&&h[off]<='9'){
        U32 d=h[off++]-'0';
        if(val>(CAP-d)/10)return 0;
        val=val*10+d;
    }
    if(!literal(h+off,n-off,tail)||!val)return 0;
    *out=val;
    return 1;
}
static U32 response_header(U8*b,U32 len){
    const char*p="HTTP/1.1 200 OK\r\nContent-Length: ",*q="\r\nConnection: close\r\n\r\n";
    U32 i=0;
    while(*p)b[i++]=(U8)*p++;
    U8 digits[12];
    U32 j=0;
    do{digits[j++]=(U8)('0'+len%10);
        len/=10;
    }while(len);
    while(j)b[i++]=digits[--j];
    while(*q)b[i++]=(U8)*q++;
    return i;
}
static int transmit_all(Channel*c,const U8*b,U32 n){
    while(n){int w=c->send(c->ctx,b,n);
        if(w<=0||(U32)w>n)return 0;
        b+=w;
        n-=(U32)w;
    }return 1;
}
static enum Verdict pull_http(Gate*g,Channel*up,enum Kind kind,const U8*digest,HashFn hash){
    U8 hdr[256],chunk[1024];
    U32 n=0,len=0;
    g->verdict=DENY_FORMAT;
    g->released=1;
    g->started=0;
    while(n<sizeof(hdr)){
        if(up->receive(up->ctx,hdr+n,1)!=1)return DENY_INCOMPLETE;
        n++;
        if(n>=4&&hdr[n-4]==13&&hdr[n-3]==10&&hdr[n-2]==13&&hdr[n-1]==10)break;
    }
    if(!body_length(hdr,n,&len))return DENY_FORMAT;
    enum Verdict v=gate_begin(g,kind,len,digest);
    if(v!=HOLD)return v;
    while(g->used<len){U32 want=len-g->used;
        if(want>sizeof(chunk))want=sizeof(chunk);
        int got=up->receive(up->ctx,chunk,want);
        if(got<=0||(U32)got>want)return g->verdict=DENY_INCOMPLETE;
        v=gate_feed(g,chunk,(U32)got);
        if(v!=HOLD)return v;
    }
    int r=up->receive(up->ctx,chunk,1);
    if(r!=0)return g->verdict=r>0?DENY_FORMAT:DENY_INCOMPLETE;
    return gate_commit(g,hash);
}
static int http_sink(const U8*b,U32 n,void*ctx){Channel*c=ctx;
    U8 hdr[128];
    U32 size=response_header(hdr,n);
    return transmit_all(c,hdr,size)&&transmit_all(c,b,n);
}
#endif
