#ifndef QUARANTINE_CANDIDATE_H
#define QUARANTINE_CANDIDATE_H
typedef struct {U8 digest[32];
    U16 path[72];
} Candidate;
enum CandidateReason {QC_OK=0,QC_LINE,QC_METHOD,QC_ORIGIN,QC_TARGET,QC_HEX,QC_SUFFIX,QC_HOST,QC_CONNECTION,QC_HEADER,QC_DUP,QC_END};
static enum CandidateReason candidate_reason(const U8*b,U32 n,Candidate*out){
    U32 e=endline(b,n,0);
    if(e==n)return QC_LINE;
    if(!token(b,n,"GET "))return QC_METHOD;
    U32 p=4;
    if(!route_prefix(b+p,e-p,"http://" HOST))return QC_ORIGIN;
    p+=sizeof("http://" HOST)-1;
    if(p+3<e&&b[p]==':'&&b[p+1]=='8'&&b[p+2]=='0')p+=3;
    if(e-p!=70+9||b[p]!='/'||!literal(b+p+70,9," HTTP/1.1"))return QC_TARGET;
    for(U32 i=0;i<64;i++)if(!hexlower(b[p+1+i]))return QC_HEX;
    if(!literal(b+p+65,5,".wows")){
        if(b[p+65]!='.'||b[p+66]!='s'||b[p+67]!='2')return QC_SUFFIX;
        for(U32 i=68;i<70;i++)if(b[p+i]<'a'||b[p+i]>'z')return QC_SUFFIX;
    }
    U32 seen=0;
    for(U32 off=e+2;off<n;){
        if(off+2==n&&b[off]==13&&b[off+1]==10){
            if(!(seen&1))return QC_HOST;
            for(U32 i=0;i<32;i++)out->digest[i]=(U8)((hexval((char)b[p+1+2*i])<<4)|hexval((char)b[p+2+2*i]));
            for(U32 i=0;i<70;i++)out->path[i]=b[p+i];
            out->path[70]=0;
            return QC_OK;
        }
        U32 k=endline(b,n,off);
        if(k==n)return QC_LINE;
        U32 c=off;
        while(c<k&&b[c]!=':')c++;
        if(c==k||c==off)return QC_HEADER;
        U32 val=c+1;
        while(val<k&&b[val]==' ')val++;
        U32 bit=0;
        if(ascii_ci(b+off,c-off,"Host")){bit=1;
            if(!ascii_ci(b+val,k-val,HOST)&&!ascii_ci(b+val,k-val,HOST ":80"))return QC_HOST;
        }
        else if(ascii_ci(b+off,c-off,"Proxy-Connection")||ascii_ci(b+off,c-off,"Connection")){bit=2;
            if(!ascii_ci(b+val,k-val,"close")&&!ascii_ci(b+val,k-val,"keep-alive"))return QC_CONNECTION;
        }
        else if(ascii_ci(b+off,c-off,"Accept"))bit=4;
        else if(ascii_ci(b+off,c-off,"User-Agent"))bit=8;
        else return QC_HEADER;
        if(seen&bit)return QC_DUP;
        seen|=bit;
        off=k+2;
    }
    return QC_END;
}
static int candidate(const U8*b,U32 n,Candidate*out){return candidate_reason(b,n,out)==QC_OK;
}
static int content_length(const U16*s,U32 cap,U32*out){
    U32 x=0,i=0;
    for(;i<32&&s[i];i++){if(s[i]<'0'||s[i]>'9')return 0;
        U32 d=s[i]-'0';
        if(d>cap||x>(cap-d)/10)return 0;
        x=x*10+d;
    }
    if(!i||i==32||!x||x>cap)return 0;
    *out=x;
    return 1;
}
#endif
