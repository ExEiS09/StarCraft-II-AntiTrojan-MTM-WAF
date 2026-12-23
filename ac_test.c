#include <assert.h>
#include <stdio.h>
#include "watch_core.h"
#include "ac_core.h"
int main(void){
    U32 t=0;
    assert(ac_token_policy(1,0,1,0x1000,1));t++;
    assert(!ac_token_policy(0,0,1,0x1000,1));t++;
    assert(!ac_token_policy(1,1,1,0x1000,1));t++;
    assert(!ac_token_policy(1,0,0,0x1000,1));t++;
    assert(!ac_token_policy(1,0,1,0x2000,1));t++;
    assert(!ac_token_policy(1,0,1,0x1000,0));t++;
    assert(!ac_token_policy(1,~0u,1,~0u,1));t++;
    assert(ac_probe_report_ok(AC_PROBE_OK));t++;
    U32 failures[]={AC_PROBE_TOKEN,AC_PROBE_FILE_GRANTED,AC_PROBE_NET_GRANTED,AC_PROBE_FILE_ERROR|2,AC_PROBE_NET_ERROR|10061,0,259};
    for(U32 i=0;i<sizeof(failures)/sizeof(failures[0]);i++){assert(!ac_probe_report_ok(failures[i]));t++;}
    U16 good[]={'6','5','5','3','5',0},small[]={'1','0','2','3',0},large[]={'6','5','5','3','6',0},bad[]={'1','2','3','x',0};
    U32 p=0;
    assert(ac_probe_port(good,&p)&&p==65535);t++;
    assert(!ac_probe_port(small,&p));t++;
    assert(!ac_probe_port(large,&p));t++;
    assert(!ac_probe_port(bad,&p));t++;
    printf("AppContainer policy %u/%u\n",t,t);
}
