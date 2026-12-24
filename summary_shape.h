#ifndef SUMMARY_SHAPE_H
#define SUMMARY_SHAPE_H
enum {GS_UNTESTED,GS_OK,GS_TRUNC,GS_TAG,GS_NUMBER,GS_LIMIT,GS_EMPTY,GS_REASON_COUNT};
typedef struct {U32 result,roots,nodes,depth,tags,blob_max,offset;} SummaryShape;
typedef struct {const U8*b;U32 n,at;SummaryShape m;} GSReader;
static int gs_take(GSReader*r,U32 n){
    if(n>r->n-r->at){r->m.result=GS_TRUNC;return 0;}
    r->at+=n;return 1;
}
static int gs_number(GSReader*r,U64*v,int*neg){
    if(!gs_take(r,1))return 0;
    U8 x=r->b[r->at-1];*neg=x&1;*v=(x&127u)>>1;
    U32 shift=6;
    while(x&128u){
        if(!gs_take(r,1))return 0;
        x=r->b[r->at-1];
        U64 part=x&127u;
        if(shift>=64||part>((~(U64)0)>>shift)){r->m.result=GS_NUMBER;return 0;}
        *v|=part<<shift;
        shift+=7;
    }
    return 1;
}
static int gs_length(GSReader*r,U32*out,U32 cap){
    U64 v;int neg;
    if(!gs_number(r,&v,&neg))return 0;
    if(neg||v>cap){r->m.result=GS_LIMIT;return 0;}
    *out=(U32)v;return 1;
}
static int gs_node(GSReader*r,U32 depth){
    if(depth>32||r->m.nodes>=250000){r->m.result=GS_LIMIT;return 0;}
    if(!gs_take(r,1))return 0;
    U32 tag=r->b[r->at-1],len=0;U64 unused;int neg;
    if(tag>9){r->m.result=GS_TAG;return 0;}
    r->m.nodes++;r->m.tags|=1u<<tag;
    if(depth>r->m.depth)r->m.depth=depth;
    switch(tag){
    case 0:case 5:
        if(!gs_length(r,&len,100000))return 0;
        if(len>r->n-r->at||len>250000-r->m.nodes){r->m.result=GS_LIMIT;return 0;}
        for(U32 i=0;i<len;i++){
            if(tag==5&&!gs_number(r,&unused,&neg))return 0;
            if(!gs_node(r,depth+1))return 0;
        }
        return 1;
    case 1:
        if(!gs_length(r,&len,CAP*8u))return 0;
        return gs_take(r,(len+7u)/8u);
    case 2:
        if(!gs_length(r,&len,CAP))return 0;
        if(len>r->m.blob_max)r->m.blob_max=len;
        return gs_take(r,len);
    case 3:
        return gs_number(r,&unused,&neg)&&gs_node(r,depth+1);
    case 4:
        if(!gs_take(r,1))return 0;
        if(r->b[r->at-1]>1){r->m.result=GS_TAG;return 0;}
        return !r->b[r->at-1]||gs_node(r,depth+1);
    case 6:return gs_take(r,1);
    case 7:return gs_take(r,4);
    case 8:return gs_take(r,8);
    case 9:return gs_number(r,&unused,&neg);
    default:return 0;
    }
}
static SummaryShape summary_shape(const U8*b,U32 n){
    GSReader r={b,n,0,{0}};
    if(!b||!n){r.m.result=GS_EMPTY;return r.m;}
    if(n>CAP){r.m.result=GS_LIMIT;return r.m;}
    while(r.at<n){
        if(r.m.roots>=128){r.m.result=GS_LIMIT;break;}
        if(!gs_node(&r,1))break;
        r.m.roots++;
    }
    if(!r.m.result)r.m.result=GS_OK;
    r.m.offset=r.at;return r.m;
}
#endif
