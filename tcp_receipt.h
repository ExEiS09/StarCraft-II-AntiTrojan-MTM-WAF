#ifndef TCP_RECEIPT_H
#define TCP_RECEIPT_H
typedef struct {Sock sender,receiver;HANDLE thread;Receipt *out;U32 success;} TcpReceipt;
static U32 tcp_receipt_reader(void *arg){
    TcpReceipt *t=arg;
    Receipt *r=t->out;
    U8 chunk[4096];
    U64 end=GetTickCount64()+10000;
    while(GetTickCount64()<end){
        int n=recv_sock(&t->receiver,chunk,sizeof(chunk));
        if(n==0){t->success=1;break;}
        if(n<0||receipt_send(r,chunk,(U32)n)!=n)break;
    }
    wipe(chunk,sizeof(chunk));
    return 0;
}
static int tcp_receipt_open(TcpReceipt*t,Receipt*r){
    *t=(TcpReceipt){.sender=BADSOCK,.receiver=BADSOCK,.out=r};
    r->used=0;
    if(!net_start())return 0;
    if(!pair(&t->sender,&t->receiver)){net_stop();return 0;}
    t->thread=CreateThread(0,0,tcp_receipt_reader,t,0,0);
    if(!t->thread){cleanup_sock(&t->sender);cleanup_sock(&t->receiver);net_stop();return 0;}
    return 1;
}
static int tcp_receipt_close(TcpReceipt*t){
    int ok=shutdown(t->sender,HALFCLOSE)==0;
    if(WaitForSingleObject(t->thread,12000)!=0)ExitProcess(3);
    CloseHandle(t->thread);
    cleanup_sock(&t->sender);cleanup_sock(&t->receiver);net_stop();
    return ok&&t->success;
}
static int tcp_receipt_deliver(Receipt*r,enum LiveDecision v,const U8*b,U32 n,const U8*digest,HashFn fn){
    TcpReceipt t;
    if(!tcp_receipt_open(&t,r))return 0;
    Channel down=channel(&t.sender);
    U32 emitted=live_deliver(v,1,&down,b,n);
    int closed=tcp_receipt_close(&t);
    return closed&&(v==LIVE_ALLOW?(emitted==1&&receipt_verify(r,digest,n,fn)):(!emitted&&!r->used));
}
typedef struct {TcpReceipt tcp;Receipt *out;int state;} LazyReceipt;
static int lazy_receipt_send(void *arg,const U8*b,U32 n){
    LazyReceipt *r=arg;
    if(!r->state)r->state=tcp_receipt_open(&r->tcp,r->out)?1:-1;
    if(r->state!=1)return -1;
    return send_sock(&r->tcp.sender,b,n);
}
static int lazy_receipt_close(LazyReceipt*r){
    if(r->state==1)return tcp_receipt_close(&r->tcp);
    return r->state==0&&!r->out->used;
}
static int tcp_receipt_selftest(Receipt*r,HashFn fn){
    U8 digest[32];
    if(!fn(png_fixture,sizeof(png_fixture),digest))return 0;
    Candidate c={0};
    const char *ext=".s2mv";
    for(U32 i=0;i<6;i++)c.path[65+i]=ext[i];
    enum LiveDecision yes=live_decision(&c,1,1,0,1,5,ALLOW,0);
    enum LiveDecision no=live_decision(&c,1,2,0,1,5,ALLOW,0);
    int ok=yes==LIVE_ALLOW&&no==LIVE_DENY_HASH&&
        tcp_receipt_deliver(r,yes,png_fixture,sizeof(png_fixture),digest,fn)&&
        tcp_receipt_deliver(r,no,png_fixture,sizeof(png_fixture),digest,fn);
    wipe(r,sizeof(*r));wipe(digest,sizeof(digest));
    return ok;
}
#endif
