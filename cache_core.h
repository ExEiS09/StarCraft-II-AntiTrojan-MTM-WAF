#ifndef CACHE_CORE_H
#define CACHE_CORE_H
enum CacheFlags {CACHE_IOC_NAME=1,CACHE_EXEC=2,CACHE_OVERSIZE=4,CACHE_BAD_PREVIEW=8,CACHE_IOC_BODY=16};
static U32 cache_header_flags(const U16*name,U64 size,const U8*head,U32 got){
    U32 flags=ioc_name(name)?CACHE_IOC_NAME:0;
    enum Reason r=inspect_header(name,size,head,got);
    if(r==EXEC_HEADER||r==CAB_HEADER)flags|=CACHE_EXEC;
    if(suffix(name,(const U16[]){'.','s','2','m','v',0})&&size>CAP)flags|=CACHE_OVERSIZE;
    if(size&&got>=128&&!preview_format(name,head,got))flags|=CACHE_BAD_PREVIEW;
    return flags;
}
static int cache_ref_ioc(const U8*b,U32 n){
    for(U32 i=0;i<n;i++){
        if(n-i>=32&&(b[i]==0x57||b[i]==0x2e||b[i]==0x1a||b[i]==0x9e)&&ioc_digest(b+i))return 1;
        if(n-i>=64)for(U32 j=0;j<sizeof(iocs)/sizeof(iocs[0]);j++){
            if(lower(b[i])!=(U16)iocs[j][0])continue;
            U32 k=1;
            while(k<64&&lower(b[i+k])==(U16)iocs[j][k])k++;
            if(k==64)return 1;
        }
    }
    return 0;
}
static int cache_gate_ok(U32 roots,U32 alerts,U32 errors,U32 skips,U32 limits,U32 partial){
    return roots!=0&&!alerts&&!errors&&!skips&&!limits&&!partial;
}
#endif
