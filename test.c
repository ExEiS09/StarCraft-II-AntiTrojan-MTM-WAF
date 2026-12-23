#include <assert.h>
#include <stdio.h>
#include <openssl/sha.h>
#include "selftest.h"
#include "proxy.h"
#include "route.h"
#include "request_meta.h"
#include "quarantine_candidate.h"
#include "reference_fixture.h"
#include <string.h>
static int hash(const U8*b,U32 n,U8*d){return SHA256(b,n,d)!=0;
}
#define ROUTE(s) depot_route((const U8*)(s),sizeof(s)-1)
int main(void){
    run_suite(hash);
    network_suite(hash);
    proxy_suite(hash);
    assert(!failed&&!net_fail&&!proxy_fail);
    assert(ROUTE("GET http://" HOST "/foo"));
    assert(ROUTE("GET http://" HOST ":80/foo"));
    assert(ROUTE("HEAD http://" HOST "/foo"));
    assert(ROUTE("CONNECT " HOST ":443 "));
    assert(!ROUTE("GET http://" HOST ".bad/foo"));
    assert(!ROUTE("GET http://" HOST "@bad/foo"));
    assert(!ROUTE("GET http://")&&!ROUTE(""));
    assert(request_shape((const U8*)"GET ",4)==0);
    assert(request_shape((const U8*)"HEAD ",5)==1);
    assert(request_shape((const U8*)"CONNECT ",8)==2);
    assert(request_shape((const U8*)"POST ",5)==3);
    U8 rq[REQ_MAX],digest[32]={0};
    Request rr;
    U32 rn=request_fixture(rq,digest);
    assert(request_reason(rq,rn,&rr)==RQ_OK);
    Meta m=request_meta(rq,rn);
    assert(m.complete&&m.ext==EXT_S2MV&&m.hexlen==64&&m.http==11&&m.slashes==1);
    assert(m.header_mask==3&&m.header_count==2&&!m.unknown);
    rq[0]='P';
    assert(request_reason(rq,rn,&rr)==RQ_PREFIX);
    rq[0]='G';
    U32 path=sizeof("GET http://" HOST "/")-1;
    rq[path]='A';
    assert(request_reason(rq,rn,&rr)==RQ_HASH&&request_meta(rq,rn).upper);
    rq[path]='0';
    rq[path+64+4]='a';
    assert(request_reason(rq,rn,&rr)==RQ_EXTENSION&&request_meta(rq,rn).ext==EXT_S2MA);
    rq[path+64+4]='v';
    assert(request_reason(rq,rn-1,&rr)!=RQ_OK&&!request_meta(rq,rn-1).complete);
    const U8 shape[]="GET http://" HOST "/folder/ABCD.s2ma?x=%00 HTTP/1.0\r\nAccept-Encoding: gzip\r\nCookie: test\r\nX-Private: test\r\n\r\n";
    m=request_meta(shape,sizeof(shape)-1);
    assert(m.ext==EXT_S2MA&&m.hexlen==4&&m.upper&&m.slashes==2&&m.query&&m.percent&&m.http==10);
    assert(m.complete&&m.header_count==3&&m.unknown==1&&m.header_mask==((1u<<5)|(1u<<7)));
    const char extra[]="Accept-Encoding: gzip\r\n\r\n";
    memcpy(rq+rn-2,extra,sizeof(extra)-1);
    assert(request_reason(rq,rn-2+sizeof(extra)-1,&rr)==RQ_HEADER_FIELD);
    rn=request_fixture(rq,digest);
    Candidate can;
    assert(candidate(rq,rn,&can)&&can.path[65]=='.');
    rq[11]='E';
    assert(candidate(rq,rn,&can));
    rq[11]='e';
    rq[path+67]='q';
    rq[path+68]='z';
    assert(candidate(rq,rn,&can));
    rq[path+65]='x';
    assert(!candidate(rq,rn,&can));
    rq[path+65]='s';
    rq[path+1]='G';
    assert(!candidate(rq,rn,&can));
    rq[path+1]='0';
    assert(!candidate(rq,rn-1,&can));
    rq[rn]='x';
    assert(!candidate(rq,rn+1,&can));
    const char forbidden[]="Cookie: x\r\n\r\n";
    memcpy(rq+rn-2,forbidden,sizeof(forbidden)-1);
    assert(!candidate(rq,rn-2+sizeof(forbidden)-1,&can));
    rn=request_fixture(rq,digest);
    memcpy(rq+path+64,".wows",5);
    assert(candidate_reason(rq,rn,&can)==QC_OK&&can.path[66]=='w');
    assert(request_reason(rq,rn,&rr)==RQ_EXTENSION);
    rq[path+65]='e';
    assert(candidate_reason(rq,rn,&can)==QC_SUFFIX);
    rq[path+65]='w';
    rq[path]='G';
    assert(candidate_reason(rq,rn,&can)==QC_HEX);
    rq[path]='0';
    assert(candidate_reason(rq,rn-1,&can)!=QC_OK);
    U16 digits[]={ '4','2',0 },badnum[]={ '4','2','x',0 },zero[]={ '0',0 };
    U32 length_out=0;
    assert(content_length(digits,42,&length_out)&&length_out==42);
    assert(!content_length(digits,41,&length_out));
    assert(!content_length(badnum,100,&length_out));
    assert(!content_length(zero,100,&length_out));
    for(U32 i=0;i<3;i++){
        assert(ref_candidate(ref_ids[i],&can));
        assert(can.path[0]=='/'&&can.path[65]=='.'&&can.path[66]=='s'&&can.path[67]=='2'&&can.path[68]=='m'&&can.path[69]=='v'&&can.path[70]==0);
        for(U32 j=0;j<32;j++)assert(can.digest[j]==(U8)((hexval(ref_ids[i][2*j])<<4)|hexval(ref_ids[i][2*j+1])));
    }
    assert(!ref_candidate("abc",&can));
    char rid[66];
    memcpy(rid,ref_ids[0],65);
    rid[0]='A';
    assert(!ref_candidate(rid,&can));
    memcpy(rid,ref_ids[0],65);
    rid[64]='a';
    rid[65]=0;
    assert(!ref_candidate(rid,&can));
    Sock c,s;
    assert(pair(&c,&s));
    Channel a=channel(&s);
    assert(transmit_all(&a,deny_response,sizeof(deny_response)-1));
    shutdown(s,HALFCLOSE);
    U8 b[256];
    U32 n=0;
    int got;
    while((got=recv(c,(void*)(b+n),sizeof(b)-n,0))>0)n+=got;
    assert(got==0&&n==sizeof(deny_response)-1&&bytes_eq(b,deny_response,n));
    cleanup_sock(&c);
    cleanup_sock(&s);
    printf("core %u/%u TCP %u/%u proxy %u/%u route 8/8 shape 4/4 deny TCP 1/1 meta 10/10 quarantine policy 17/17 reference 6/6\n",passed,passed+failed,net_pass,net_pass+net_fail,proxy_pass,proxy_pass+proxy_fail);
}
