#include <assert.h>
#include <stdio.h>
#include "wfp.h"
#include "strict_policy.h"
int main(void){
    U8 bytes[]={1,2,3};Blob b={3,bytes};
    Filter f;Condition c[4];zero(&f,sizeof(f));f.sub=ownsub;f.action.type=BLOCK;f.cond=c;
    U32 tests=0;
    for(U32 i=0;i<6;i++){
        U32 rule=i/2;const Guid*g=i&1?&layer6:&layer4;
        f.layer=*g;f.count=strict_conditions(c,&b,rule,1119,8573);
        assert(strict_readback(&f,g,&b,rule,1119,8573));tests++;
        assert(!strict_readback(&f,i&1?&layer4:&layer6,&b,rule,1119,8573));tests++;
        c[1].value.v.u8^=1;assert(!strict_readback(&f,g,&b,rule,1119,8573));tests++;c[1].value.v.u8^=1;
        if(rule!=STRICT_UDP){
            c[2].match=0;assert(!strict_readback(&f,g,&b,rule,1119,8573));tests++;c[2].match=MATCH_NOT_EQUAL;
            c[3].match^=1;assert(!strict_readback(&f,g,&b,rule,1119,8573));tests++;c[3].match^=1;
            c[2].value.v.u16++;assert(!strict_readback(&f,g,&b,rule,1119,8573));tests++;c[2].value.v.u16--;
        }
        Condition save=c[0];c[0]=c[1];c[1]=save;
        assert(strict_readback(&f,g,&b,rule,1119,8573));tests++;
        c[0]=c[1];assert(!strict_readback(&f,g,&b,rule,1119,8573));tests++;
    }
    printf("strict policy %u/%u\n",tests,tests);
}
