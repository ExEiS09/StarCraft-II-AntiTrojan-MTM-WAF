#ifndef NO_PREVIEW_H
#define NO_PREVIEW_H
#define NP_MAP_CAP (64u*1024u*1024u)
#define NP_TOTAL_CAP (256u*1024u*1024u)
enum NPKind {NP_OTHER,NP_PREVIEW,NP_GS,NP_MA,NP_MH,NP_ML,NP_MD,NP_KINDS};
enum NPResult {NP_NONE,NP_OK,NP_TYPE,NP_UPSTREAM,NP_HASH,NP_IOC,NP_AMSI,NP_SIGNATURE,NP_STOP,NP_LIMIT,NP_IMAGE_MIME,NP_IMAGE_MAGIC,NP_RESULTS};
static enum NPKind np_kind(const Candidate*c){
    if(c->path[0]!='/'||c->path[70])return NP_OTHER;
    for(U32 i=0;i<32;i++){
        U16 a=c->path[1+i*2],b=c->path[2+i*2];
        if(a>127||b>127||!hexlower((U8)a)||!hexlower((U8)b)||c->digest[i]!=(U8)((hexval((char)a)<<4)|hexval((char)b)))return NP_OTHER;
    }
    const char *types[]={".s2mv",".s2gs",".s2ma",".s2mh",".s2ml",".s2md"};
    for(U32 i=0;i<sizeof(types)/sizeof(types[0]);i++){
        U32 j=0;while(j<5&&c->path[65+j]==(U16)types[i][j])j++;
        if(j==5)return (enum NPKind)(i+1);
    }
    return NP_OTHER;
}
static U32 np_cap(enum NPKind k){return k==NP_MA?NP_MAP_CAP:k>=NP_GS&&k<NP_KINDS?CAP:0;}
/* Synthetic local absence, never an upstream response. No body. */
static const U8 np_missing_response[]="HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n";
static int np_missing_preview(int socket_ok,U32 owner,U32 strict,const Candidate*c){
    return socket_ok&&owner==0&&strict==QC_OK&&c&&np_kind(c)==NP_PREVIEW;
}
static int np_send_denial(Channel*down,int preview){
    if(preview)return transmit_all(down,np_missing_response,sizeof(np_missing_response)-1);
    return transmit_all(down,deny_response,sizeof(deny_response)-1);
}
enum NPMime {NP_MIME_OTHER,NP_MIME_IMAGE,NP_MIME_BAD};
static int np_mime_prefix(const U16*s,const char*p){
    while(*p){if(!*s||lower(*s++)!=(U16)*p++)return 0;}return 1;
}
static enum NPMime np_mime(const U16*s){
    while(*s==' '||*s==9)s++;
    if(!*s)return NP_MIME_BAD;
    for(U32 i=0;s[i];i++)if(s[i]==','||s[i]==13||s[i]==10||s[i]>127)return NP_MIME_BAD;
    if(np_mime_prefix(s,"image/")||np_mime_prefix(s,"application/x-tga")||np_mime_prefix(s,"application/x-dds"))return NP_MIME_IMAGE;
    return NP_MIME_OTHER;
}
enum NPHeader {NP_HDR_OTHER,NP_HDR_EXEC,NP_HDR_IMAGE};
static enum NPHeader np_header(const U8*b,U32 n){
    static const U8 png[]={137,80,78,71,13,10,26,10};
    if(n>=2&&b[0]=='M'&&b[1]=='Z')return NP_HDR_EXEC;
    if(n>=4&&(bytes_eq(b,(const U8*)"MSCF",4)||bytes_eq(b,(const U8*)"\x7f""ELF",4)))return NP_HDR_EXEC;
    if(n>=4&&bytes_eq(b,(const U8*)"DDS ",4))return NP_HDR_IMAGE;
    if(n>=8&&bytes_eq(b,png,8))return NP_HDR_IMAGE;
    if(n>=3&&b[0]==255&&b[1]==216&&b[2]==255)return NP_HDR_IMAGE;
    if(n>=6&&(bytes_eq(b,(const U8*)"GIF87a",6)||bytes_eq(b,(const U8*)"GIF89a",6)))return NP_HDR_IMAGE;
    if(n>=12&&bytes_eq(b,(const U8*)"RIFF",4)&&bytes_eq(b+8,(const U8*)"WEBP",4))return NP_HDR_IMAGE;
    if(n>=4&&(bytes_eq(b,(const U8*)"II*\0",4)||bytes_eq(b,(const U8*)"MM\0*",4)))return NP_HDR_IMAGE;
    if(n>=14&&b[0]=='B'&&b[1]=='M'&&le32(b+2)==n&&le32(b+10)>=14&&le32(b+10)<n)return NP_HDR_IMAGE;
    if(n>=22&&!b[0]&&!b[1]&&b[2]==1&&!b[3]&&le16(b+4)&&le32(b+18)>=22&&le32(b+18)<n)return NP_HDR_IMAGE;
    if(n>=44&&bytes_eq(b+n-18,(const U8*)"TRUEVISION-XFILE.\0",18))return NP_HDR_IMAGE;
    if(n>=18&&b[1]==0&&(b[2]==2||b[2]==3)&&le16(b+12)&&le16(b+14)&&
       ((b[2]==2&&(b[16]==16||b[16]==24||b[16]==32))||(b[2]==3&&(b[16]==8||b[16]==16)))){
        U64 raw=18ULL+b[0]+(U64)le16(b+12)*le16(b+14)*(b[16]/8u);
        if(raw==n)return NP_HDR_IMAGE;
    }
    if(n>=12&&bytes_eq(b+4,(const U8*)"ftyp",4)&&(bytes_eq(b+8,(const U8*)"avif",4)||bytes_eq(b+8,(const U8*)"avis",4)||bytes_eq(b+8,(const U8*)"heic",4)||bytes_eq(b+8,(const U8*)"heix",4)))return NP_HDR_IMAGE;
    return NP_HDR_OTHER;
}
static enum NPResult np_decide(const Candidate*c,const U8*b,U32 n,U32 complete,U32 hash_ok,U32 ioc,U32 amsi){
    U32 cap=np_cap(np_kind(c));
    if(!cap)return NP_TYPE;
    if(!complete)return NP_UPSTREAM;
    if(!b||!n||n>cap)return NP_LIMIT;
    if(ioc||ioc_digest(c->digest))return NP_IOC;
    if(!hash_ok)return NP_HASH;
    enum NPHeader h=np_header(b,n);
    if(h==NP_HDR_EXEC)return NP_SIGNATURE;
    if(h==NP_HDR_IMAGE)return NP_IMAGE_MAGIC;
    if(!amsi)return NP_AMSI;
    return NP_OK;
}
static int np_write(Channel*c,const U8*b,U32 n,U32*count,LiveActive active){
    while(n){
        if(!active||!active())return 0;
        U32 chunk=n>131072?131072:n;
        int w=c->send(c->ctx,b,chunk);
        if(w<=0||(U32)w>chunk)return 0;
        *count+=(U32)w;b+=w;n-=(U32)w;
    }
    return 1;
}
static U32 np_deliver(const Candidate*c,enum NPResult result,Channel*down,const U8*b,U32 n,LiveActive active,LiveReceipt*r){
    *r=(LiveReceipt){0};
    U32 cap=np_cap(np_kind(c));
    if(!cap||result!=NP_OK||!active||!active()||!down||!down->send||!b||!n||n>cap)return 0;
    U8 head[128];U32 h=response_header(head,n);
    if(!np_write(down,head,h,&r->header,active)||!np_write(down,b,n,&r->body,active))return 2;
    r->complete=1;return 1;
}
static int np_selftest(void){
    U8 d[32],req[REQ_MAX],b[]={5,2,0,6,42};
    for(U32 i=0;i<32;i++)d[i]=(U8)(i+1);
    U32 n=request_fixture(req,d),off=sizeof("GET http://" HOST "/")-1+64;
    const char*exts[]={".s2mv",".s2gs",".s2ma",".s2mh",".s2ml",".s2md",".wows",".s2zz"};
    for(U32 k=0;k<8;k++){
        for(U32 j=0;j<5;j++)req[off+j]=(U8)exts[k][j];
        Candidate c={0};if(!candidate(req,n,&c))return 0;
        enum NPKind kind=np_kind(&c);
        if(kind!=(k<6?(enum NPKind)(k+1):NP_OTHER))return 0;
        enum NPResult expected=k>=1&&k<=5?NP_OK:NP_TYPE;
        if(np_decide(&c,b,sizeof(b),1,1,0,1)!=expected)return 0;
    }
    return 1;
}
#endif
