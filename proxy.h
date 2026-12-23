#ifndef PROXY_H
#define PROXY_H
#include "net.h"
#define HOST "eu-s2-depot.classic.blizzard.com"
#define REQ_MAX 2048u
typedef struct {U8 digest[32];
    U16 path[72];
} Request;
static int ascii_ci(const U8*p,U32 n,const char*s){U32 i=0;
    while(s[i]){if(i>=n||lower(p[i])!=lower((U8)s[i]))return 0;
        i++;
    }return i==n;
}
static int token(const U8*p,U32 n,const char*s){U32 i=0;
    while(s[i]){if(i>=n||p[i]!=(U8)s[i])return 0;
        i++;
    }return 1;
}
static int hexlower(U8 c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');
}
static U32 endline(const U8*b,U32 n,U32 i){for(;i+1<n;i++){if(b[i]==13&&b[i+1]==10)return i;
        if(b[i]<32||b[i]>126)return n;
    }return n;
}
enum RequestReason {RQ_OK=0,RQ_PREFIX,RQ_PATH,RQ_SHORT,RQ_HASH,RQ_EXTENSION,RQ_HTTP,RQ_HOST,RQ_HEADER_LINE,RQ_CONNECTION,RQ_HEADER_FIELD,RQ_END,RQ_REASON_COUNT};
static enum RequestReason request_reason(const U8*b,U32 n,Request*r){
    const char*prefix="GET http://" HOST;
    U32 off=0;
    while(prefix[off]){if(off>=n||b[off]!=(U8)prefix[off])return RQ_PREFIX;
        off++;
    }
    if(off+3<n&&b[off]==':'&&b[off+1]=='8'&&b[off+2]=='0')off+=3;
    if(off>=n||b[off++]!='/')return RQ_PATH;
    if(n-off<64+5+11)return RQ_SHORT;
    r->path[0]='/';
    for(U32 i=0;i<64;i++){if(!hexlower(b[off+i]))return RQ_HASH;
        r->path[i+1]=b[off+i];
    }
    for(U32 i=0;i<32;i++)r->digest[i]=(U8)((hexval((char)b[off+2*i])<<4)|hexval((char)b[off+2*i+1]));
    off+=64;
    if(!token(b+off,n-off,".s2mv"))return RQ_EXTENSION;
    const char*ext=".s2mv";
    for(U32 i=0;i<5;i++)r->path[65+i]=(U16)ext[i];
    r->path[70]=0;
    off+=5;
    if(!token(b+off,n-off," HTTP/1.1\r\n"))return RQ_HTTP;
    off+=11;
    int host_seen=0;
    while(off<n){
        if(off+2==n&&b[off]==13&&b[off+1]==10)return host_seen==1?RQ_OK:RQ_HOST;
        U32 e=endline(b,n,off);
        if(e==n)return RQ_HEADER_LINE;
        U32 c=off;
        while(c<e&&b[c]!=':')c++;
        if(c==e||c==off)return RQ_HEADER_LINE;
        U32 val=c+1;
        while(val<e&&b[val]==' ')val++;
        if(ascii_ci(b+off,c-off,"Host")){
            if(host_seen++||(!ascii_ci(b+val,e-val,HOST)&&!ascii_ci(b+val,e-val,HOST ":80")))return RQ_HOST;
        }else if(ascii_ci(b+off,c-off,"Connection")||ascii_ci(b+off,c-off,"Proxy-Connection")){
            if(!ascii_ci(b+val,e-val,"close")&&!ascii_ci(b+val,e-val,"keep-alive"))return RQ_CONNECTION;
        }else if(!ascii_ci(b+off,c-off,"Accept")&&!ascii_ci(b+off,c-off,"User-Agent"))return RQ_HEADER_FIELD;
        off=e+2;
    }
    return RQ_END;
}
static int parse_request(const U8*b,U32 n,Request*r){return request_reason(b,n,r)==RQ_OK;
}
static U8 hexdigit(U32 x){return (U8)(x<10?'0'+x:'a'+x-10);
}
static U32 request_fixture(U8*b,const U8*d){
    const char*p="GET http://" HOST "/",*q=".s2mv HTTP/1.1\r\nHost: " HOST "\r\nConnection: close\r\n\r\n";
    U32 n=0;
    while(*p)b[n++]=(U8)*p++;
    for(U32 i=0;i<32;i++){b[n++]=hexdigit(d[i]>>4);
        b[n++]=hexdigit(d[i]&15);
    }while(*q)b[n++]=(U8)*q++;
    return n;
}
typedef int (*Fetch)(Gate*,const Request*,HashFn);
typedef int (*Scan)(const U8*,U32);
static int prepare_preview(Gate*g,const Request*r,U32 size){
    return gate_begin(g,PNG,size,r->digest)==HOLD;
}
static enum Verdict verify_preview(Gate*g,HashFn hash,Scan scan){
    if(g->used>=4&&g->bytes[0]==137&&g->bytes[1]=='P'&&g->bytes[2]=='N'&&g->bytes[3]=='G')g->kind=PNG;
    else if(g->used>=4&&le32(g->bytes)==0x20534444u)g->kind=DDS;
    else g->kind=TGA;
    enum Verdict v=gate_commit(g,hash);
    if(v==ALLOW&&(!scan||!scan(g->bytes,g->used)))return g->verdict=DENY_FORMAT;
    return v;
}
static int preview_request(Gate*g,const U8*b,U32 n,HashFn hash,Fetch fetch,Scan scan,Channel*down){
    g->verdict=DENY_FORMAT;
    g->released=1;
    g->started=0;
    Request r;
    if(!parse_request(b,n,&r)||ioc_digest(r.digest))return 0;
    if(!fetch||!fetch(g,&r,hash))return 0;
    if(verify_preview(g,hash,scan)!=ALLOW)return 0;
    return gate_release(g,http_sink,down);
}
static const U8 deny_response[]="HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
static U32 proxy_pass,proxy_fail,fetch_calls,scan_calls;
static int fake_fetch(Gate*g,const Request*r,HashFn hash){
    (void)hash;
    fetch_calls++;
    return prepare_preview(g,r,sizeof(png_fixture))&&gate_feed(g,png_fixture,sizeof(png_fixture))==HOLD;
}
static int fake_scan_yes(const U8*b,U32 n){(void)b;
    (void)n;
    scan_calls++;
    return 1;
}
static int fake_scan_no(const U8*b,U32 n){(void)b;
    (void)n;
    scan_calls++;
    return 0;
}
typedef struct{U8 b[256];
    U32 n;
} MemSink;
static int mem_send(void*ctx,const U8*b,U32 n){MemSink*s=ctx;
    if(n>sizeof(s->b)-s->n)return -1;
    for(U32 i=0;i<n;i++)s->b[s->n+i]=b[i];
    s->n+=n;
    return (int)n;
}
static void proxy_check(int b){if(b)proxy_pass++;
    else proxy_fail++;
}
static void proxy_suite(HashFn hash){
    U8 d[32],req[REQ_MAX];
    if(!hash(png_fixture,sizeof(png_fixture),d)){proxy_fail++;
        return;
    }
    MemSink m;
    Channel c={0,mem_send,&m};
    U32 n=request_fixture(req,d);
    m.n=0;
    proxy_check(preview_request(&gate,req,n,hash,fake_fetch,fake_scan_yes,&c)&&m.n>sizeof(png_fixture)&&bytes_eq(m.b+m.n-sizeof(png_fixture),png_fixture,sizeof(png_fixture)));
    m.n=0;
    proxy_check(!preview_request(&gate,req,n,hash,fake_fetch,fake_scan_no,&c)&&!m.n);
    m.n=0;
    proxy_check(!preview_request(&gate,req,n,hash,fake_fetch,0,&c)&&!m.n);
    d[31]^=1;
    n=request_fixture(req,d);
    m.n=0;
    proxy_check(!preview_request(&gate,req,n,hash,fake_fetch,fake_scan_yes,&c)&&!m.n);
    U32 before=fetch_calls;
    req[0]='P';
    m.n=0;
    proxy_check(!preview_request(&gate,req,n,hash,fake_fetch,fake_scan_yes,&c)&&!m.n&&fetch_calls==before);
    req[0]='G';
    req[11]='x';
    proxy_check(!preview_request(&gate,req,n,hash,fake_fetch,fake_scan_yes,&c)&&fetch_calls==before);
    n=request_fixture(req,d);
    req[n++]='x';
    proxy_check(!preview_request(&gate,req,n,hash,fake_fetch,fake_scan_yes,&c)&&fetch_calls==before);
    n=request_fixture(req,d);
    proxy_check(!preview_request(&gate,req,n-1,hash,fake_fetch,fake_scan_yes,&c)&&fetch_calls==before);
    for(U32 i=0;i<32;i++)d[i]=iocbyte(0,i);
    n=request_fixture(req,d);
    proxy_check(!preview_request(&gate,req,n,hash,fake_fetch,fake_scan_yes,&c)&&fetch_calls==before);
    proxy_check(scan_calls==2);
    U8 dds[137]={0};
    dds[0]='D';
    dds[1]='D';
    dds[2]='S';
    dds[3]=' ';
    dds[4]=124;
    dds[8]=7;
    dds[9]=16;
    dds[10]=8;
    dds[12]=4;
    dds[16]=4;
    dds[20]=8;
    dds[76]=32;
    dds[80]=4;
    dds[84]='D';
    dds[85]='X';
    dds[86]='T';
    dds[87]='1';
    dds[109]=16;
    proxy_check(dds_check(dds,136)==ALLOW);
    proxy_check(dds_check(dds,135)==DENY_FORMAT);
    proxy_check(dds_check(dds,137)==DENY_FORMAT);
    dds[112]=1;
    proxy_check(dds_check(dds,136)==DENY_UNSUPPORTED);
    dds[112]=0;
    dds[16]=0;
    proxy_check(dds_check(dds,136)==DENY_SIZE);
}
#endif
