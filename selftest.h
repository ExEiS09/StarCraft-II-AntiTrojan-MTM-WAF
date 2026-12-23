#include "gate.h"
#include "fixtures.h"
static Gate gate;
static U32 passed,failed,released_bytes,sink_calls;
static int sink(const U8*b,U32 n,void*context){const U8*expected=context;
    sink_calls++;
    if(!bytes_eq(b,expected,n))return 0;
    released_bytes+=n;
    return 1;
}
static void check(int yes){if(yes)passed++;
    else failed++;
}
static void test_valid(HashFn hash,const U8*b,U32 n,enum Kind k){
    U8 d[32];
    if(!hash(b,n,d)){failed++;
        return;
    }
    check(gate_begin(&gate,k,n,d)==HOLD);
    check(!gate_release(&gate,sink,(void*)b));
    check(gate_feed(&gate,b,n/2)==HOLD);
    check(!gate_release(&gate,sink,(void*)b));
    check(gate_feed(&gate,b+n/2,n-n/2)==HOLD);
    check(!gate_release(&gate,sink,(void*)b));
    check(gate_commit(&gate,hash)==ALLOW);
    check(gate_release(&gate,sink,(void*)b));
    check(!gate_release(&gate,sink,(void*)b));
}
static void denied(HashFn hash,const U8*b,U32 n,enum Kind k,enum Verdict want){
    U8 d[32];
    if(!hash(b,n,d)){failed++;
        return;
    }
    check(gate_begin(&gate,k,n,d)==HOLD);
    check(gate_feed(&gate,b,n)==HOLD);
    check(gate_commit(&gate,hash)==want);
    check(!gate_release(&gate,sink,(void*)b));
}
static void run_suite(HashFn hash){
    U8 d[32],bad[sizeof(png_fixture)+1],tga[sizeof(tga_fixture)+1];
    test_valid(hash,png_fixture,sizeof(png_fixture),PNG);
    test_valid(hash,tga_fixture,sizeof(tga_fixture),TGA);
    for(U32 i=0;i<sizeof(png_fixture);i++)bad[i]=png_fixture[i];
    bad[20]^=1;
    denied(hash,bad,sizeof(png_fixture),PNG,DENY_FORMAT);
    bad[20]^=1;
    bad[sizeof(png_fixture)]=0;
    denied(hash,bad,sizeof(bad),PNG,DENY_FORMAT);
    for(U32 i=0;i<sizeof(tga_fixture);i++)tga[i]=tga_fixture[i];
    tga[sizeof(tga_fixture)]=0;
    denied(hash,tga,sizeof(tga),TGA,DENY_FORMAT);
    tga[12]=0;
    tga[13]=0x20;
    denied(hash,tga,sizeof(tga_fixture),TGA,DENY_SIZE);
    const U8 marker[]={'M','S','C','F','-','d','e','m','o'};
    denied(hash,marker,sizeof(marker),PNG,DENY_FORMAT);
    denied(hash,png_fixture,sizeof(png_fixture),TGA,DENY_UNSUPPORTED);
    if(!hash(png_fixture,sizeof(png_fixture),d)){failed++;
        return;
    }
    check(gate_begin(&gate,PNG,(U64)CAP+1,d)==DENY_SIZE);
    check(!gate_release(&gate,sink,(void*)png_fixture));
    check(gate_begin(&gate,(enum Kind)99,1,d)==DENY_UNSUPPORTED);
    check(gate_begin(&gate,PNG,sizeof(png_fixture),d)==HOLD);
    check(gate_feed(&gate,png_fixture,1)==HOLD);
    check(gate_commit(&gate,hash)==DENY_INCOMPLETE);
    check(!gate_release(&gate,sink,(void*)png_fixture));
    check(gate_begin(&gate,PNG,1,d)==HOLD);
    check(gate_feed(&gate,png_fixture,2)==DENY_SIZE);
    check(!gate_release(&gate,sink,(void*)png_fixture));
    d[0]^=1;
    check(gate_begin(&gate,PNG,sizeof(png_fixture),d)==HOLD);
    check(gate_feed(&gate,png_fixture,sizeof(png_fixture))==HOLD);
    check(gate_commit(&gate,hash)==DENY_HASH);
    check(!gate_release(&gate,sink,(void*)png_fixture));
    for(U32 i=0;i<32;i++)d[i]=iocbyte(0,i);
    check(gate_begin(&gate,PNG,sizeof(png_fixture),d)==DENY_IOC);
    check(!gate_release(&gate,sink,(void*)png_fixture));
    check(sink_calls==2&&released_bytes==sizeof(png_fixture)+sizeof(tga_fixture));
}
