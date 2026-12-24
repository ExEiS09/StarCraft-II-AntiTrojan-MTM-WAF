#ifndef DROP_WIN_H
#define DROP_WIN_H
/* Windows x64 FWPM_NET_EVENT0, read only. Never enables collection. */
typedef struct {U32 lo,hi;} DropTime;
typedef struct {
    DropTime time; U32 flags,ipversion; U8 proto;
    U32 local[4],remote[4]; U16 localport,remoteport; U32 scope;
    Blob app; void* sid;
} DropHead;
typedef struct {U64 filter; U16 layer;} DropClassify;
typedef struct {DropHead head; U32 type; DropClassify* classify;} DropEvent;
typedef struct {DropTime start,end; U32 n; Condition* conditions;} DropTemplate;
_Static_assert(sizeof(DropHead)==88&&__builtin_offsetof(DropHead,app)==64&&__builtin_offsetof(DropHead,remoteport)==54,"event header ABI");
_Static_assert(sizeof(DropEvent)==104&&__builtin_offsetof(DropEvent,classify)==96&&sizeof(DropTemplate)==32,"event ABI");
extern void GetSystemTimeAsFileTime(DropTime*);
extern U32 FwpmEngineGetOption0(HANDLE,U32,Value**);
extern U32 FwpmNetEventCreateEnumHandle0(HANDLE,const DropTemplate*,HANDLE*);
extern U32 FwpmNetEventEnum0(HANDLE,HANDLE,U32,DropEvent***,U32*);
extern U32 FwpmNetEventDestroyEnumHandle0(HANDLE,HANDLE);
static U64 drop_ticks(DropTime t){return ((U64)t.hi<<32)|t.lo;}
static void read_ranked_drops(RankSummary*d,HANDLE engine,Blob*b,const U64*ids,U32 id_n,DropTime start,DropTime end){
    Condition c[2];zero(c,sizeof(c));c[0].key=appid;c[0].value.type=BLOB_TYPE;c[0].value.v.blob=b;
    c[1].key=remoteport;c[1].value.type=UINT16_TYPE;c[1].value.v.u16=RANK_PORT;
    DropTemplate t={start,end,2,c};HANDLE enumerator=0;
    U32 rc=FwpmNetEventCreateEnumHandle0(engine,&t,&enumerator);
    if(rc){d->status=DROP_ERROR;d->error=rc;return;}
    U64 a=drop_ticks(start),z=drop_ticks(end),deadline=GetTickCount64()+2000;
    d->status=DROP_LIMIT;
    for(U32 page=0;page<8&&GetTickCount64()<deadline;page++){
        DropEvent**entries=0;U32 n=0;rc=FwpmNetEventEnum0(engine,enumerator,64,&entries,&n);
        if(rc||n>64||(n&&!entries)){if(!rc)rc=13;if(entries)FwpmFreeMemory0((void**)&entries);break;}
        for(U32 i=0;i<n;i++){
            DropEvent*e=entries[i];d->scanned++;
            if(!e||e->type!=3||!e->classify||!(e->head.flags&0x20)||e->head.app.size!=b->size||!e->head.app.data||!eq(e->head.app.data,b->data,b->size))continue;
            U64 x=drop_ticks(e->head.time);if(x<a||x>z)continue;
            U32 own=0;for(U32 j=0;j<id_n;j++)if(e->classify->filter==ids[j])own=1;
            rank_add(d,own,e->head.flags,e->head.ipversion,e->head.proto,e->head.remoteport,e->head.remote,(U32)((x-a)/10000));
        }
        if(entries)FwpmFreeMemory0((void**)&entries);
        if(n<64){d->status=DROP_OK;break;}
    }
    FwpmNetEventDestroyEnumHandle0(engine,enumerator);
    if(rc){d->status=DROP_ERROR;d->error=rc;}
}
static void read_drops(DropSummary*d,const U16*path,const U64*ids,U32 id_n,DropTime start,DropTime end){
    zero(d,sizeof(*d));d->magic=DROP_MAGIC;d->status=DROP_ERROR;
    HANDLE engine=0,enumerator=0;Blob*b=0;Value*v=0;U32 rc=0;
    U64 a=drop_ticks(start),z=drop_ticks(end);
    if(!a||z<a){d->error=87;return;}
    if((rc=FwpmEngineOpen0(0,10,0,0,&engine)))goto done;
    if((rc=FwpmEngineGetOption0(engine,0,&v)))goto done;
    if(!v||v->type!=3){rc=13;goto done;}
    if(!v->v.u32){d->status=DROP_DISABLED;d->ranked.status=DROP_DISABLED;goto done;}
    if((rc=FwpmGetAppIdFromFileName0(path,&b)))goto done;
    if(!b||!b->size||!b->data){rc=13;goto done;}
    read_ranked_drops(&d->ranked,engine,b,ids,id_n,start,end);
    Condition c;zero(&c,sizeof(c));c.key=appid;c.value.type=BLOB_TYPE;c.value.v.blob=b;
    DropTemplate t={start,end,1,&c};
    if((rc=FwpmNetEventCreateEnumHandle0(engine,&t,&enumerator)))goto done;
    U64 deadline=GetTickCount64()+2000;d->status=DROP_LIMIT;
    for(U32 page=0;page<8&&GetTickCount64()<deadline;page++){
        DropEvent**entries=0;U32 n=0;rc=FwpmNetEventEnum0(engine,enumerator,64,&entries,&n);
        if(rc||n>64||(n&&!entries)){if(!rc)rc=13;if(entries)FwpmFreeMemory0((void**)&entries);break;}
        for(U32 i=0;i<n;i++){
            DropEvent*e=entries[i];d->scanned++;
            if(!e||e->type!=3||!e->classify||!(e->head.flags&0x20)||e->head.app.size!=b->size||!e->head.app.data||!eq(e->head.app.data,b->data,b->size))continue;
            U64 x=drop_ticks(e->head.time);if(x<a||x>z)continue;
            U32 own=0;for(U32 j=0;j<id_n;j++)if(e->classify->filter==ids[j])own=1;
            drop_add(d,(e->head.flags&1)?e->head.proto:0,(e->head.flags&0x10)?e->head.remoteport:0,own,(U32)((x-a)/10000));
        }
        if(entries)FwpmFreeMemory0((void**)&entries);
        if(n<64){d->status=DROP_OK;break;}
    }
done:
    if(enumerator)FwpmNetEventDestroyEnumHandle0(engine,enumerator);
    if(b)FwpmFreeMemory0((void**)&b);
    if(v)FwpmFreeMemory0((void**)&v);
    if(engine)FwpmEngineClose0(engine);
    if(rc){d->status=DROP_ERROR;d->error=rc;}
}
#endif
