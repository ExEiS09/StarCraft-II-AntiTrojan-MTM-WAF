extern HANDLE WinHttpOpen(const U16*,U32,const U16*,const U16*,U32),WinHttpConnect(HANDLE,const U16*,U16,U32),WinHttpOpenRequest(HANDLE,const U16*,const U16*,const U16*,const U16*,const U16**,U32);
extern int WinHttpSetTimeouts(HANDLE,int,int,int,int),WinHttpSetOption(HANDLE,U32,void*,U32),WinHttpSendRequest(HANDLE,const U16*,U32,void*,U32,U32,U64),WinHttpReceiveResponse(HANDLE,void*),WinHttpQueryHeaders(HANDLE,U32,const U16*,void*,U32*,U32*),WinHttpReadData(HANDLE,void*,U32,U32*),WinHttpCloseHandle(HANDLE);
extern U32 GetLastError(void);
extern U64 GetTickCount64(void);
extern HANDLE LoadLibraryExW(const U16*,HANDLE,U32);
extern void* GetProcAddress(HANDLE,const char*);
extern int FreeLibrary(HANDLE);
typedef int (*AInit)(const U16*,HANDLE*);
typedef int (*AScan)(HANDLE,void*,U32,const U16*,HANDLE,int*);
typedef void (*AUninit)(HANDLE);
static HANDLE amsi_dll,amsi_context;
static AScan amsi_scan;
static AUninit amsi_uninit;
static int start_amsi(void){
    amsi_dll=LoadLibraryExW(W("amsi.dll"),0,0x800);
    if(!amsi_dll)return 0;
    AInit init=(AInit)GetProcAddress(amsi_dll,"AmsiInitialize");
    amsi_scan=(AScan)GetProcAddress(amsi_dll,"AmsiScanBuffer");
    amsi_uninit=(AUninit)GetProcAddress(amsi_dll,"AmsiUninitialize");
    return init&&amsi_scan&&amsi_uninit&&init(W("TheSep Guard"),&amsi_context)==0&&amsi_context;
}
static void stop_amsi(void){if(amsi_context&&amsi_uninit)amsi_uninit(amsi_context);
    if(amsi_dll)FreeLibrary(amsi_dll);
    amsi_context=amsi_dll=0;
}
static int scan_amsi(const U8*b,U32 n){int result=-1;
    return amsi_context&&amsi_scan&&amsi_scan(amsi_context,(void*)b,n,W("preview.s2mv"),0,&result)==0&&(result==0||result==1);
}
static int no_header(HANDLE h,const U16*name){
    U16 value[16];
    U32 size=sizeof(value);
    return !WinHttpQueryHeaders(h,65535,name,value,&size,0)&&GetLastError()==12150;
}
static int live_fetch(Gate*g,const Request*r,HashFn hash){
    (void)hash;
    HANDLE s=0,c=0,q=0;
    U32 len=0,status=0,bytes=4,disable=15;
    int ok=0;
    U64 deadline=GetTickCount64()+15000;
    s=WinHttpOpen(W("TheSep Guard 0.8"),1,0,0,0);
    if(!s||!WinHttpSetTimeouts(s,3000,3000,3000,3000))goto done;
    c=WinHttpConnect(s,W("eu-s2-depot.classic.blizzard.com"),80,0);
    if(!c)goto done;
    q=WinHttpOpenRequest(c,W("GET"),r->path,0,0,0,0);
    if(!q)goto done;
    if(!WinHttpSetOption(q,63,&disable,4))goto done;
    if(!WinHttpSendRequest(q,W("Accept-Encoding: identity\r\n"),(U32)-1,0,0,0,0)||!WinHttpReceiveResponse(q,0))goto done;
    if(!WinHttpQueryHeaders(q,19|0x20000000u,0,&status,&bytes,0)||status!=200)goto done;
    bytes=4;
    U32 index=0;
    if(!WinHttpQueryHeaders(q,5|0x20000000u,0,&len,&bytes,&index)||!len||len>CAP)goto done;
    U32 second=0;
    bytes=4;
    if(WinHttpQueryHeaders(q,5|0x20000000u,0,&second,&bytes,&index)||GetLastError()!=12150)goto done;
    if(!no_header(q,W("Content-Encoding"))||!no_header(q,W("Transfer-Encoding"))||!no_header(q,W("Content-Range")))goto done;
    if(!prepare_preview(g,r,len))goto done;
    while(g->used<len){
        if(GetTickCount64()>deadline)goto done;
        U8 temp[1024];
        U32 want=len-g->used,got=0;
        if(want>sizeof(temp))want=sizeof(temp);
        if(!WinHttpReadData(q,temp,want,&got)||!got||got>want||gate_feed(g,temp,got)!=HOLD)goto done;
    }
    {U8 extra;
        U32 got=0;
        if(GetTickCount64()>deadline||!WinHttpReadData(q,&extra,1,&got)||got)goto done;
    }
    ok=1;
    done:if(q)WinHttpCloseHandle(q);
    if(c)WinHttpCloseHandle(c);
    if(s)WinHttpCloseHandle(s);
    return ok;
}
