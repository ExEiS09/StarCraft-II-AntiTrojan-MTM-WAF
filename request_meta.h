#ifndef REQUEST_META_H
#define REQUEST_META_H
enum {EXT_NONE,EXT_S2MV,EXT_S2MA,EXT_S2ML,EXT_S2MH,EXT_S2MD,EXT_OTHER};
typedef struct {U32 complete,ext,hexlen,upper,slashes,query,percent,http,header_mask,unknown,header_count,fragment,path_len;
    U16 suffix_safe[6];
} Meta;
static int meta_suffix(const U8*b,U32 n,const char*s){U32 m=0;
    while(s[m])m++;
    return n>=m&&ascii_ci(b+n-m,m,s);
}
static Meta request_meta(const U8*b,U32 n){
    Meta m={0};
    U32 e=endline(b,n,0);
    if(e==n)return m;
    U32 p=0;
    while(p<e&&b[p]!=' ')p++;
    if(p==e)return m;
    p++;
    U32 q=p;
    while(q<e&&b[q]!=' ')q++;
    if(q==e)return m;
    if(ascii_ci(b+q+1,e-q-1,"HTTP/1.0"))m.http=10;
    else if(ascii_ci(b+q+1,e-q-1,"HTTP/1.1"))m.http=11;
    U32 path=p;
    if(route_prefix(b+p,q-p,"http://")){path=p+7;
        while(path<q&&b[path]!='/')path++;
    }
    U32 stop=q;
    for(U32 j=path;j<q;j++){if(b[j]=='?'){m.query=1;
            if(stop==q)stop=j;
        }if(b[j]=='#'){m.fragment=1;
            if(stop==q)stop=j;
        }if(b[j]=='%')m.percent=1;
    }
    m.path_len=stop-path;
    U32 base=path;
    for(U32 j=path;j<stop;j++)if(b[j]=='/'){m.slashes++;
        base=j+1;
    }
    U32 ext=stop;
    for(U32 j=base;j<stop;j++)if(b[j]=='.')ext=j;
    if(ext<stop){m.ext=meta_suffix(b+base,stop-base,".s2mv")?EXT_S2MV:meta_suffix(b+base,stop-base,".s2ma")?EXT_S2MA:meta_suffix(b+base,stop-base,".s2ml")?EXT_S2ML:meta_suffix(b+base,stop-base,".s2mh")?EXT_S2MH:meta_suffix(b+base,stop-base,".s2md")?EXT_S2MD:EXT_OTHER;
    }
    if(stop-ext==5){int good=1;
        for(U32 j=ext+1;j<stop;j++){U8 c=b[j];
            if(!((c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9')))good=0;
        }if(good){for(U32 j=0;j<5;j++)m.suffix_safe[j]=b[ext+j];
            m.suffix_safe[5]=0;
        }}
    int hexok=1;
    for(U32 j=base;j<ext;j++){U8 c=b[j];
        if(c>='A'&&c<='F')m.upper=1;
        else if(!hexlower(c))hexok=0;
    }if(hexok)m.hexlen=ext-base;
    for(U32 off=e+2;off<n;){
        if(off+2==n&&b[off]==13&&b[off+1]==10){m.complete=1;
            break;
        }
        U32 k=endline(b,n,off);
        if(k==n)break;
        U32 c=off;
        while(c<k&&b[c]!=':')c++;
        if(c==off||c==k)break;
        m.header_count++;
        const char*fields[]={"Host","Connection","Proxy-Connection","Accept","User-Agent","Accept-Encoding","Range","Cookie","Authorization","Proxy-Authorization","Content-Length","Transfer-Encoding","Accept-Language","Cache-Control","Pragma","If-Modified-Since","If-None-Match","Referer"};
        int found=0;
        for(U32 i=0;i<sizeof(fields)/sizeof(fields[0]);i++)if(ascii_ci(b+off,c-off,fields[i])){m.header_mask|=1u<<i;
            found=1;
            break;
        }
        if(!found)m.unknown++;
        off=k+2;
    }
    return m;
}
#endif
