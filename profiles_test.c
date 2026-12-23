#include <assert.h>
#include <stdio.h>
#include "wfp.h"
#include "strict_policy.h"
int main(void){
    U32 r[4],t=0;
    assert(profile_rules(0,r)==3&&r[0]==0&&r[1]==1&&r[2]==2);t++;
    assert(profile_rules(1,r)==2&&r[0]==0&&r[1]==2);t++;
    assert(!profile_rules(2,r));t++;
    assert(!profile_rules(3,r));t++;
    assert(!profile_rules(4,r)&&!profile_filters(999));t++;
    assert(profile_filters(1)==4&&!profile_filters(2)&&!profile_filters(3));t++;
    U8 bytes[]={1,2,3};Blob b={3,bytes};Condition c[4];Filter f;zero(&f,sizeof(f));f.sub=ownsub;f.action.type=BLOCK;f.cond=c;
    for(U32 rule=3;rule<=4;rule++)for(U32 i=0;i<2;i++){
        const Guid*g=i?&layer6:&layer4;f.layer=*g;f.count=strict_conditions(c,&b,rule,1119,8573);
        assert(f.count==3&&c[1].value.v.u8==17&&c[2].match==0);t++;
        assert(c[2].value.v.u16==(rule==3?80:443));t++;
        assert(strict_readback(&f,g,&b,rule,1119,8573));t++;
        assert(!strict_readback(&f,g,&b,rule==3?4:3,1119,8573));t++;
        c[2].match=10;assert(!strict_readback(&f,g,&b,rule,1119,8573));t++;
    }
    printf("profiles %u/%u\n",t,t);
}
