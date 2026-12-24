extern HANDLE GetProcessHeap(void);
extern void *HeapAlloc(HANDLE,U32,U64);
extern int HeapFree(HANDLE,U32,void*);
typedef struct {U32 reason,http,stage,received,delivery,format;LiveReceipt receipt;CPInfo info;} NPFetch;
static U64 np_deadline;
static LiveActive np_active;
static int np_still_active(void){return np_active&&np_active()&&GetTickCount64()<=np_deadline;}
static NPFetch np_fetch(const Candidate*c,Channel*down,LiveActive active,U32 remaining,int allow_preview){
    NPFetch r={.reason=NP_TYPE};
    int preview=allow_preview&&np_kind(c)==NP_PREVIEW;
    U32 cap=preview?CAP:np_cap(np_kind(c)),n=0,got=0,bytes=4,index=0,disable=15;
    HANDLE s=0,h=0,q=0,heap=0;U8 *body=0;
    if(!cap)return r;
    if(ioc_digest(c->digest)){r.reason=NP_IOC;return r;}
    if(!remaining){r.reason=NP_LIMIT;return r;}
    if(cap>remaining)cap=remaining;
    np_active=active;np_deadline=GetTickCount64()+25000;
    r.reason=NP_STOP;if(!np_still_active())goto done;
    r.stage=1;r.reason=NP_UPSTREAM;
    s=WinHttpOpen(W("TheSep Guard No Previews"),1,0,0,0);
    if(!s||!WinHttpSetTimeouts(s,3000,3000,3000,3000))goto done;
    r.stage=2;h=WinHttpConnect(s,W("eu-s2-depot.classic.blizzard.com"),443,0);if(!h)goto done;
    r.stage=3;q=WinHttpOpenRequest(h,W("GET"),c->path,0,0,0,0x00800000);
    if(!q||!WinHttpSetOption(q,63,&disable,4))goto done;
    r.stage=4;if(!WinHttpSendRequest(q,W("Accept-Encoding: identity\r\n"),(U32)-1,0,0,0,0)||!WinHttpReceiveResponse(q,0))goto done;
    r.stage=5;if(!WinHttpQueryHeaders(q,19|0x20000000u,0,&r.http,&bytes,0)||r.http!=200)goto done;
    U16 mime[128]={0};U32 mi=0;bytes=sizeof(mime);
    if(WinHttpQueryHeaders(q,65535,W("Content-Type"),mime,&bytes,&mi)){
        mime[127]=0;
        enum NPMime m=np_mime(mime);
        if(m==NP_MIME_IMAGE&&!preview){r.reason=NP_IMAGE_MIME;goto done;}
        if(m==NP_MIME_BAD)goto done;
        bytes=sizeof(mime);
        if(WinHttpQueryHeaders(q,65535,W("Content-Type"),mime,&bytes,&mi)||GetLastError()!=12150)goto done;
    }else if(GetLastError()!=12150)goto done;
    U16 value[32]={0};bytes=sizeof(value);
    if(!WinHttpQueryHeaders(q,65535,W("Content-Length"),value,&bytes,&index))goto done;
    if(!content_length(value,cap,&n)){r.reason=NP_LIMIT;goto done;}
    bytes=sizeof(value);
    if(WinHttpQueryHeaders(q,65535,W("Content-Length"),value,&bytes,&index)||GetLastError()!=12150)goto done;
    if(!no_header(q,W("Content-Encoding"))||!no_header(q,W("Transfer-Encoding"))||!no_header(q,W("Content-Range")))goto done;
    r.stage=6;heap=GetProcessHeap();if(!heap||!(body=HeapAlloc(heap,0,n))){r.reason=NP_LIMIT;goto done;}
    while(r.received<n){
        if(!np_still_active()){r.reason=NP_STOP;goto done;}
        U32 want=n-r.received;if(want>131072)want=131072;got=0;
        if(!WinHttpReadData(q,body+r.received,want,&got)||!got||got>want)goto done;
        r.received+=got;
    }
    {U8 extra;got=0;if(!np_still_active()){r.reason=NP_STOP;goto done;}
        if(!WinHttpReadData(q,&extra,1,&got)||got)goto done;}
    r.stage=7;
    U8 digest[32];
    int hash_ok=hash(body,n,digest)&&bytes_eq(digest,c->digest,32);
    int ioc=hash_ok&&ioc_digest(digest);wipe(digest,32);
    enum CheckedFormat fmt=CP_REJECT;
    r.reason=preview?cp_decide(c,body,n,hash_ok,0,&fmt):np_decide(c,body,n,1,hash_ok,ioc,0);
    if(r.reason!=NP_AMSI)goto done;
    r.stage=8;
    if(!np_still_active()){r.reason=NP_STOP;goto done;}
    int clean=start_amsi()&&scan_amsi(body,n);stop_amsi();
    r.reason=preview?cp_decide_info(c,body,n,hash_ok,clean,&fmt,&r.info):np_decide(c,body,n,1,hash_ok,ioc,clean);
    r.format=fmt;
    if(r.reason!=NP_OK)goto done;
    r.stage=9;if(!np_still_active()){r.reason=NP_STOP;goto done;}
    r.delivery=preview?cp_deliver(&checked_ledger,c,NP_OK,fmt,down,body,n,np_still_active,&r.receipt):np_deliver(c,NP_OK,down,body,n,np_still_active,&r.receipt);
    if(r.delivery!=1)r.reason=NP_STOP;
    done:
    if(q)WinHttpCloseHandle(q);
    if(h)WinHttpCloseHandle(h);
    if(s)WinHttpCloseHandle(s);
    if(body){wipe(body,n);HeapFree(heap,0,body);}
    np_active=0;return r;
}

static int np_win_selftest(void){
    U8 d[32],req[REQ_MAX];for(U32 i=0;i<32;i++)d[i]=(U8)(i+1);
    Candidate c={0};U32 n=request_fixture(req,d);
    if(!candidate(req,n,&c)||np_kind(&c)!=NP_PREVIEW)return 0;
    NPFetch f=np_fetch(&c,0,0,NP_TOTAL_CAP,0);
    return f.reason==NP_TYPE&&!f.stage&&!f.http&&!f.received&&!f.delivery&&!f.receipt.header&&!f.receipt.body;
}

static int cp_test_receive(void*ctx,const U8*b,U32 n){(void)b;*(U32*)ctx+=n;return (int)n;}
static int cp_test_active(void){return 1;}
static int cp_win_selftest(void){
    U8 d[32],req[REQ_MAX];Candidate c={0};CheckedLedger ledger={0};enum CheckedFormat fmt=CP_REJECT;LiveReceipt receipt;
    if(!hash(png_fixture,sizeof(png_fixture),d))return 0;
    U32 n=request_fixture(req,d),count=0;
    if(!candidate(req,n,&c)||np_kind(&c)!=NP_PREVIEW)return 0;
    if(cp_decide(&c,png_fixture,sizeof(png_fixture),1,0,&fmt)!=NP_AMSI)return 0;
    if(cp_decide(&c,png_fixture,sizeof(png_fixture),1,1,&fmt)!=NP_OK||fmt!=CP_PNG)return 0;
    Channel sink={0,cp_test_receive,&count};
    if(cp_deliver(&ledger,&c,NP_OK,fmt,&sink,png_fixture,sizeof(png_fixture),cp_test_active,&receipt)!=1||
        !receipt.complete||receipt.body!=sizeof(png_fixture)||count!=receipt.header+receipt.body)return 0;
    return cp_cache_match(&ledger,d,png_fixture,sizeof(png_fixture),hash)&&!cp_cache_match(&ledger,d,png_fixture,sizeof(png_fixture)-1,hash);
}
