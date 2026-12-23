#ifndef ROUTE_CLASS_H
#define ROUTE_CLASS_H
enum RouteClass {RC_EU,RC_OTHER_DEPOT,RC_VENDOR,RC_OTHER,RC_ORIGIN,RC_INVALID,RC_COUNT};
static int host_tail(const U8*b,U32 n,const char*s){
    U32 k=0;while(s[k])k++;
    return n>=k&&ascii_ci(b+n-k,k,s);
}
static enum RouteClass route_class(const U8*b,U32 n){
    U32 e=endline(b,n,0),p=0;
    if(e==n)return RC_INVALID;
    while(p<e&&b[p]!=' ')p++;
    if(p==e||++p==e)return RC_INVALID;
    U32 q=p;while(q<e&&b[q]!=' ')q++;
    if(q==e||q==p)return RC_INVALID;
    if(b[p]=='/')return RC_ORIGIN;
    if(route_prefix(b+p,q-p,"http://"))p+=7;
    else if(route_prefix(b+p,q-p,"https://"))p+=8;
    else if(!route_prefix(b,n,"CONNECT "))return RC_INVALID;
    U32 h=p;while(h<q&&b[h]!='/'&&b[h]!=':'&&b[h]!='?'&&b[h]!='#')h++;
    if(h==p)return RC_INVALID;
    for(U32 i=p;i<h;i++){
        U16 c=lower(b[i]);
        if(!((c>='a'&&c<='z')||(c>='0'&&c<='9')||c=='.'||c=='-'))return RC_INVALID;
    }
    if(h<q&&b[h]==':'){
        U32 i=h+1;while(i<q&&b[i]>='0'&&b[i]<='9')i++;
        if(i==h+1||(i<q&&b[i]!='/'))return RC_INVALID;
    }
    if(ascii_ci(b+p,h-p,HOST))return RC_EU;
    if(ascii_ci(b+p,h-p,"depot.battle.net")||host_tail(b+p,h-p,"-s2-depot.classic.blizzard.com"))return RC_OTHER_DEPOT;
    if(ascii_ci(b+p,h-p,"blizzard.com")||ascii_ci(b+p,h-p,"battle.net")||host_tail(b+p,h-p,".blizzard.com")||host_tail(b+p,h-p,".battle.net"))return RC_VENDOR;
    return RC_OTHER;
}
#endif
