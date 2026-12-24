#ifndef LIVE_POLICY_H
#define LIVE_POLICY_H
enum LiveDecision {LIVE_ALLOW=1,LIVE_DENY_EXTENSION,LIVE_DENY_INCOMPLETE,LIVE_DENY_HASH,LIVE_DENY_IOC,LIVE_DENY_AMSI,LIVE_DENY_FORMAT,LIVE_DENY_STOP};
static int is_preview(const Candidate*c){
    const char suffix[]=".s2mv";
    for(U32 i=0;i<6;i++)if(c->path[65+i]!=(U16)suffix[i])return 0;
    return 1;
}
static enum LiveDecision live_decision(const Candidate*c,U32 complete,U32 digest,U32 ioc,U32 amsi,U32 magic,U32 structure,U32 shadow){
    if(!is_preview(c))return LIVE_DENY_EXTENSION;
    if(!complete)return LIVE_DENY_INCOMPLETE;
    if(ioc)return LIVE_DENY_IOC;
    if(digest!=1)return LIVE_DENY_HASH;
    if(amsi!=1)return LIVE_DENY_AMSI;
    if(((magic==5||magic==6)&&structure==ALLOW)||(magic==8&&(structure==ALLOW||shadow==SH_PROFILE_MATCH)))return LIVE_ALLOW;
    return LIVE_DENY_FORMAT;
}
static U32 live_deliver(enum LiveDecision v,int active,Channel*down,const U8*b,U32 n){
    if(v!=LIVE_ALLOW||!active||!down||!b||!n||n>CAP)return 0;
    return http_sink(b,n,down)?1:2;
}
typedef struct {U32 header,body,complete;} LiveReceipt;
typedef int (*LiveActive)(void);
static int live_write_counted(Channel*c,const U8*b,U32 n,U32*count,LiveActive active){
    while(n){
        if(!active||!active())return 0;
        U32 chunk=n>16384?16384:n;
        int w=c->send(c->ctx,b,chunk);
        if(w<=0||(U32)w>chunk)return 0;
        *count+=(U32)w;b+=w;n-=(U32)w;
    }
    return 1;
}
static U32 live_deliver_counted(enum LiveDecision v,Channel*c,const U8*b,U32 n,LiveActive active,LiveReceipt*r){
    *r=(LiveReceipt){0};
    if(v!=LIVE_ALLOW||!active||!active()||!c||!c->send||!b||!n||n>CAP)return 0;
    U8 h[128];U32 size=response_header(h,n);
    if(!live_write_counted(c,h,size,&r->header,active)||!live_write_counted(c,b,n,&r->body,active))return 2;
    r->complete=1;return 1;
}
#endif
