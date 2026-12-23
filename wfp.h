typedef unsigned char U8;
typedef unsigned short U16;
typedef unsigned int U32;
typedef unsigned long long U64;
typedef void* HANDLE;
typedef struct {U32 a;
    U16 b,c;
    U8 d[8];
} Guid;
typedef struct {const U16 *name,*description;
} Display;
typedef struct {U32 size;
    U8* data;
} Blob;
typedef struct {U32 type;
    union {U8 u8;
        U16 u16;
        U32 u32;
        U64* u64;
        Blob* blob;
        void* ptr;
    } v;
} Value;
typedef struct {Guid key;
    U32 match;
    Value value;
} Condition;
typedef struct {U32 type;
    Guid key;
} Action;
typedef struct {Guid key;
    Display display;
    U32 flags,timeout,pid;
    void *sid;
    U16 *username;
    int kernel;
} Session;
typedef struct {Guid key;
    Display display;
    U32 flags;
    Guid* provider;
    Blob data;
    U16 weight;
} Sublayer;
typedef struct {Guid key;
    Display display;
    U32 flags;
    Guid* provider;
    Blob data;
    Guid layer,sub;
    Value weight;
    U32 count;
    Condition* cond;
    Action action;
    union {U64 raw;
        Guid key;
    } context;
    Guid* reserved;
    U64 id;
    Value effective;
} Filter;
_Static_assert(sizeof(Guid)==16 && sizeof(Blob)==16 && sizeof(Value)==16 && sizeof(Condition)==40 && sizeof(Action)==20,"ABI");
_Static_assert(sizeof(Session)==72 && sizeof(Sublayer)==72 && sizeof(Filter)==200,"ABI WFP x64");
_Static_assert(__builtin_offsetof(Filter,cond)==120 && __builtin_offsetof(Filter,action)==128 && __builtin_offsetof(Filter,context)==152 && __builtin_offsetof(Filter,id)==176,"ABI filter offsets");
#define W(x) ((const U16*)L##x)
static const Guid layer4={0xc38d57d1,0x05a7,0x4c33,{0x90,0x4f,0x7f,0xbc,0xee,0xe6,0x0e,0x82}};
static const Guid layer6={0x4a72393b,0x319f,0x44bc,{0x84,0xc3,0xba,0x54,0xdc,0xb3,0xb6,0xb4}};
static const Guid appid={0xd78e1e87,0x8644,0x4ea5,{0x94,0x37,0xd8,0x09,0xec,0xef,0xc9,0x71}};
static const Guid remoteport={0xc35a604d,0xd22b,0x4e1a,{0x91,0xb4,0x68,0xf6,0x74,0xee,0x67,0x4b}};
static const Guid protocol={0x3971ef2b,0x623e,0x4f9a,{0x8c,0xb1,0x6e,0x79,0xb8,0x06,0xb9,0xa7}};
static const Guid ownsub={0x14979502,0xd76d,0x4a12,{0xab,0x5e,0x3b,0x04,0x42,0x67,0x86,0x11}};
enum {DYNAMIC=1, UINT8_TYPE=1, UINT16_TYPE=2, BLOB_TYPE=12, BLOCK=0x1001, NOT_FOUND=0x80320003u};
extern U32 FwpmEngineOpen0(const U16*,U32,void*,const Session*,HANDLE*);
extern U32 FwpmEngineClose0(HANDLE),FwpmTransactionBegin0(HANDLE,U32),FwpmTransactionCommit0(HANDLE),FwpmTransactionAbort0(HANDLE);
extern U32 FwpmGetAppIdFromFileName0(const U16*,Blob**),FwpmSubLayerAdd0(HANDLE,const Sublayer*,void*);
extern U32 FwpmFilterAdd0(HANDLE,const Filter*,void*,U64*),FwpmFilterGetById0(HANDLE,U64,Filter**);
extern void FwpmFreeMemory0(void**);
static void zero(void*p,U32 n){U8*b=p;
    while(n--) *b++=0;
}
static int eq(const void*a,const void*b,U32 n){const U8*x=a,*y=b;
    while(n--)if(*x++!=*y++)return 0;
    return 1;
}
static void conditions_proto(Condition*c,Blob*b,U16 port,U8 proto){
    zero(c,3*sizeof(*c));
    c[0].key=appid;
    c[0].value.type=BLOB_TYPE;
    c[0].value.v.blob=b;
    c[1].key=remoteport;
    c[1].value.type=UINT16_TYPE;
    c[1].value.v.u16=port;
    c[2].key=protocol;
    c[2].value.type=UINT8_TYPE;
    c[2].value.v.u8=proto;
}
enum {BAD_NULL=1,BAD_FLAGS=2,BAD_ACTION=4,BAD_COUNT=8,BAD_LAYER=16,BAD_SUB=32,BAD_MATCH=64,BAD_APP=128,BAD_PORT=256,BAD_PROTOCOL=512,BAD_UNKNOWN=1024,BAD_DUP=2048};
static U32 mismatch_proto(const Filter*f,const Guid*layer,Blob*b,U16 port,U8 proto){
    if(!f)return BAD_NULL;
    U32 m=0,seen=0;
    if(f->flags&~0x40u)m|=BAD_FLAGS;
    if(f->action.type!=BLOCK)m|=BAD_ACTION;
    if(!eq(&f->layer,layer,16))m|=BAD_LAYER;
    if(!eq(&f->sub,&ownsub,16))m|=BAD_SUB;
    if(f->count!=3||!f->cond)return m|BAD_COUNT;
    for(U32 i=0;i<3;i++){
        const Condition*c=&f->cond[i];
        U32 bit=0;
        if(c->match!=0)m|=BAD_MATCH;
        if(eq(&c->key,&appid,16)){bit=1;
            if(c->value.type!=BLOB_TYPE||!c->value.v.blob||c->value.v.blob->size!=b->size||!c->value.v.blob->data||!eq(c->value.v.blob->data,b->data,b->size))m|=BAD_APP;
        }
        else if(eq(&c->key,&remoteport,16)){bit=2;
            if(c->value.type!=UINT16_TYPE||c->value.v.u16!=port)m|=BAD_PORT;
        }
        else if(eq(&c->key,&protocol,16)){bit=4;
            if(c->value.type!=UINT8_TYPE||c->value.v.u8!=proto)m|=BAD_PROTOCOL;
        }
        else m|=BAD_UNKNOWN;
        if(seen&bit)m|=BAD_DUP;
        seen|=bit;
    }
    if(!(seen&1))m|=BAD_APP;
    if(!(seen&2))m|=BAD_PORT;
    if(!(seen&4))m|=BAD_PROTOCOL;
    return m;
}
static void conditions(Condition*c,Blob*b,U16 port){conditions_proto(c,b,port,6);}
static U32 mismatch(const Filter*f,const Guid*layer,Blob*b,U16 port){return mismatch_proto(f,layer,b,port,6);}
static int matches(const Filter*f,const Guid*layer,Blob*b,U16 port){return mismatch(f,layer,b,port)==0;
}
static U32 addone(HANDLE h,const Guid*layer,Blob*b,U16 port,U8 proto,U64*id){
    Filter f;
    Condition c[3];
    zero(&f,sizeof(f));
    conditions_proto(c,b,port,proto);
    f.display.name=W("TheSep Guard temporary web deny");
    f.layer=*layer;
    f.sub=ownsub;
    f.count=3;
    f.cond=c;
    f.action.type=BLOCK;
    return FwpmFilterAdd0(h,&f,0,id);
}
