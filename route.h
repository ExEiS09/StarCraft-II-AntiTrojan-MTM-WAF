#ifndef ROUTE_H
#define ROUTE_H
static int route_prefix(const U8*b,U32 n,const char*s){
    U32 i=0;
    while(s[i]){if(i>=n||lower(b[i])!=lower((U16)s[i]))return 0;
        i++;
    }return 1;
}
static int depot_route(const U8*b,U32 n){
    const char *p="GET http://" HOST "/";
    return route_prefix(b,n,p)||route_prefix(b,n,"GET http://" HOST ":80/")||route_prefix(b,n,"HEAD http://" HOST "/")||
    route_prefix(b,n,"CONNECT " HOST ":443 ");
}
static U32 request_shape(const U8*b,U32 n){
    if(route_prefix(b,n,"GET "))return 0;
    if(route_prefix(b,n,"HEAD "))return 1;
    if(route_prefix(b,n,"CONNECT "))return 2;
    return 3;
}
#endif
