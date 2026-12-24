#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "selftest.h"
#include "proxy.h"
#include "route.h"
#include "quarantine_candidate.h"
#include "raster_probe.h"
#include "summary_probe.h"
#include "shadow_tga.h"
#include "live_policy.h"
static U32 sent;
static int pin_sink(void*ctx,const U8*b,U32 n){(void)ctx;(void)b;sent+=n;return (int)n;}
static int active(void){return 1;}
static int inactive(void){return 0;}
static SummaryProbe good(void){
    SummaryProbe p={0};p.result[1]=R_MATCH;p.bytes[1]=139855;p.decoded_scan=1;
    p.shape=(SummaryShape){GS_OK,19,72639,10,765,40,139855};return p;
}
static int profile_gate(SummaryProbe p){return summary_profile(19837,1,1,0,1,7,p);}
int main(void){
    SummaryProbe p=good();assert(profile_gate(p));
    assert(!summary_profile(19837,0,1,0,1,7,p));
    assert(!summary_profile(19837,1,2,0,1,7,p));
    assert(!summary_profile(19837,1,1,1,1,7,p));
    assert(!summary_profile(19837,1,1,0,0,7,p));
    assert(!summary_profile(19837,1,1,0,1,1,p));
    assert(!summary_profile(262145,1,1,0,1,7,p));
    p.decoded_scan=2;assert(!profile_gate(p));p=good();
    p.shape.tags=1023;assert(!profile_gate(p));p=good();
    p.shape.blob_max=65;assert(!profile_gate(p));p=good();
    p.shape.result=GS_TAG;assert(!profile_gate(p));p=good();
    p.shape.offset--;assert(!profile_gate(p));p=good();
    p.shape.depth=13;assert(!profile_gate(p));p=good();
    p.bytes[1]=1048577;assert(!profile_gate(p));p=good();
    p.result[0]=R_MATCH;assert(!profile_gate(p));
    Candidate c={0};U8 d[32],req[REQ_MAX];for(U32 i=0;i<32;i++)d[i]=(U8)(i+1);
    U32 n=request_fixture(req,d);memcpy(req+sizeof("GET http://" HOST "/")-1+64,".s2gs",5);
    assert(candidate(req,n,&c));SummaryPin pin={0};memcpy(pin.digest,d,32);pin.size=19837;
    assert(summary_pin_match(&pin,&c));assert(!summary_pin_match(0,&c));
    pin.digest[0]^=1;assert(!summary_pin_match(&pin,&c));pin.digest[0]^=1;
    c.path[68]='m';assert(!summary_pin_match(&pin,&c));c.path[68]='g';
    pin.size=0;assert(!summary_pin_match(&pin,&c));
    pin.size=19837;p=good();
    assert(summary_pin_release(&pin,&c,19837,1,1,0,1,7,p));
    assert(!summary_pin_release(&pin,&c,19838,1,1,0,1,7,p));
    U8 payload[19837]={0};Channel ch={0,pin_sink,0};LiveReceipt receipt;
    enum LiveDecision v=summary_pin_release(&pin,&c,19837,1,1,0,1,7,p)?LIVE_ALLOW:LIVE_DENY_FORMAT;
    assert(live_deliver_counted(v,&ch,payload,sizeof(payload),active,&receipt)==1&&receipt.body==sizeof(payload)&&sent>sizeof(payload));
    sent=0;assert(!live_deliver_counted(v,&ch,payload,sizeof(payload),inactive,&receipt)&&!sent);
    pin.digest[0]^=1;v=summary_pin_release(&pin,&c,19837,1,1,0,1,7,p)?LIVE_ALLOW:LIVE_DENY_FORMAT;
    assert(!live_deliver_counted(v,&ch,payload,sizeof(payload),active,&receipt)&&!sent);
    puts("summary pin policy and counted send 26/26");
}
