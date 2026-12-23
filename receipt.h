#ifndef RECEIPT_H
#define RECEIPT_H
typedef struct {U8 data[CAP+128];U32 used;} Receipt;
static int receipt_send(void*ctx,const U8*b,U32 n){
    Receipt*r=ctx;
    if(!n||n>sizeof(r->data)-r->used)return -1;
    for(U32 i=0;i<n;i++)r->data[r->used+i]=b[i];
    r->used+=n;
    return (int)n;
}
static int receipt_verify(const Receipt*r,const U8*expected,U32 size,HashFn fn){
    U32 off=0,n=0;
    U8 digest[32];
    if(!r||!expected||!fn||r->used<4||r->used>sizeof(r->data))return 0;
    for(U32 i=0;i+4<=r->used&&i<128;i++)
        if(r->data[i]==13&&r->data[i+1]==10&&r->data[i+2]==13&&r->data[i+3]==10){off=i+4;break;}
    return off&&body_length(r->data,off,&n)&&n==size&&r->used-off==size&&fn(r->data+off,size,digest)&&bytes_eq(digest,expected,32);
}
#endif
