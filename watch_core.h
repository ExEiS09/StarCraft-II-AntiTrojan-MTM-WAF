#ifndef WATCH_CORE_H
#define WATCH_CORE_H
typedef unsigned char U8;
typedef unsigned short U16;
typedef unsigned int U32;
typedef unsigned long long U64;
enum Reason {NORMAL,EXEC_HEADER,CAB_HEADER,LARGE_PREVIEW, PREVIEW_FORMAT, IOC_NAME, IOC_REFERENCE, IOC_HASH, DEFENDER_EVENT, CHILD_PROCESS};
static U16 lower(U16 c){return c>='A'&&c<='Z'?c+32:c;
}
static U32 length(const U16*s){U32 n=0;
    while(s[n])n++;
    return n;
}
static int equal_i(const U16*a,const U16*b){while(*a&&lower(*a)==lower(*b)){a++;
        b++;
    }return lower(*a)==lower(*b);
}
static int suffix(const U16*s,const U16*end){U32 a=length(s),b=length(end);
    return a>=b&&equal_i(s+a-b,end);
}
static int valid_rel(const U16*p,U32 n){
    if(!n||n>900||p[0]=='\\'||p[n-1]=='\\')return 0;
    U32 start=0;
    for(U32 i=0;i<=n;i++){
        if(i==n||p[i]=='\\'){
            U32 k=i-start;
            if(!k||(k==1&&p[start]=='.')||(k==2&&p[start]=='.'&&p[start+1]=='.'))return 0;
            if(p[i-1]=='.'||p[i-1]==' ')return 0;
            start=i+1;
        }else if(p[i]==0||p[i]<32||p[i]==':'||p[i]=='/'||p[i]=='?'||p[i]=='*')return 0;
    }
    return 1;
}
static enum Reason inspect_header(const U16*name,U64 size,const U8*b,U32 n){
    const U16 preview[]={'.','s','2','m','v',0};
    if(n>=2&&b[0]=='M'&&b[1]=='Z')return EXEC_HEADER;
    if(n>=4&&b[0]==0x7f&&b[1]=='E'&&b[2]=='L'&&b[3]=='F')return EXEC_HEADER;
    if(n>=4&&b[0]=='M'&&b[1]=='S'&&b[2]=='C'&&b[3]=='F')return CAB_HEADER;
    if(size>4194304ULL&&suffix(name,preview))return LARGE_PREVIEW;
    return NORMAL;
}
static const char *const iocs[]={
    "57c48b04b4a3365cddaa2be758009060c4d978d0024ad64dd6b7829bb77c5c62",
    "2e8e2c4e734ac354595477370afddd05dfd457eb8822152d9aad7791c410d3c6",
    "1a9a787bffcab66160877dfb360f4fd348d431bd06c6f355278fb847bdb0c0f0",
    "9eafc6a759132e947812aa79ee2433b596f86bbe19744ec117dc3620ef45d9c6"
};
static U8 hexval(char c){return (U8)(c<='9'?c-'0':c-'a'+10);
}
static U8 iocbyte(U32 j,U32 k){return (U8)((hexval(iocs[j][2*k])<<4)|hexval(iocs[j][2*k+1]));
}
static int ioc_name(const U16 *s){
    const U16 *p=s;
    for(;*s;s++)if(*s=='\\')p=s+1;
    if(length(p)<64||(p[64]&&p[64]!='.'))return 0;
    for(U32 j=0;j<4;j++){U32 i=0;
        while(i<64&&lower(p[i])==(U16)iocs[j][i])i++;
        if(i==64)return 1;
    }
    return 0;
}
static int ioc_digest(const U8 *b){
    for(U32 j=0;j<4;j++){U32 i=0;
        while(i<32&&b[i]==iocbyte(j,i))i++;
        if(i==32)return 1;
    }return 0;
}
static int ioc_reference(const U8 *b,U32 n){
    if(n<32)return 0;
    for(U32 i=0;i<=n-32;i++)if((b[i]==0x57||b[i]==0x2e)&&ioc_digest(b+i))return 1;
    return 0;
}
static int preview_format(const U16 *name,const U8 *b,U32 n){
    const U16 preview[]={'.','s','2','m','v',0};
    if(!suffix(name,preview)||n<128)return 1;
    if(b[0]=='D'&&b[1]=='D'&&b[2]=='S'&&b[3]==' ')return b[4]==124&&!b[5]&&!b[6]&&!b[7];
    if(b[0]==0x89&&b[1]=='P'&&b[2]=='N'&&b[3]=='G')return b[4]==13&&b[5]==10&&b[6]==26&&b[7]==10&&b[8]==0&&b[9]==0&&b[10]==0&&b[11]==13&&b[12]=='I'&&b[13]=='H'&&b[14]=='D'&&b[15]=='R';
    if(b[0]==0xff&&b[1]==0xd8&&b[2]==0xff)return 1;
    return b[0]==0&&b[1]==0&&b[2]==2&&b[3]==0;
}
static U32 le32(const U8*p){return (U32)p[0]|((U32)p[1]<<8)|((U32)p[2]<<16)|((U32)p[3]<<24);
}
typedef int (*EventCallback)(const U16*,U32,void*);
static int parse_events(const U8*b,U32 n,EventCallback cb,void*ctx){
    if(n<12||n>65536)return -1;
    U32 off=0;
    for(;;){
        if(n-off<12)return -1;
        U32 next=le32(b+off),act=le32(b+off+4),bytes=le32(b+off+8);
        if(!bytes||(bytes&1)||bytes>n-off-12||act<1||act>5)return -1;
        if(next&&(next<12+bytes||(next&3)||next>n-off-12))return -1;
        U16 p[901];
        U32 l=bytes/2;
        if(l<=900){
            for(U32 i=0;i<l;i++)p[i]=(U16)(b[off+12+i*2]|((U16)b[off+13+i*2]<<8));
            p[l]=0;
            if(!valid_rel(p,l))return -1;
            if((act==1||act==3||act==5)&&cb(p,act,ctx))return 1;
        }else return -1;
        if(!next)return 0;
        off+=next;
    }
}
#endif
