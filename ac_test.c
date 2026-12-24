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
    for(U32 m=1;m<=5;m++){
        U32 expected=ac_probe_expected(m);
        assert(expected&&ac_phase_ok(m,0,1,expected,1));t++;
        assert(!ac_phase_ok(m,258,0,expected,1));t++;
        assert(!ac_phase_ok(m,0,0,expected,1));t++;
        assert(!ac_phase_ok(m,0,1,0,1));t++;
        assert(!ac_phase_ok(m,0,1,expected,0));t++;
        assert(!ac_phase_ok(m,0xffffffffu,0,expected,1));t++;
    }
    assert(!ac_phase_ok(0,0,1,0,1));t++;
    assert(!ac_phase_ok(2,0,1,AC_PROBE_ENTRY_OK,1));t++;
    assert(ac_connect_verdict(10013)==AC_PROBE_OK);t++;
    assert(ac_connect_verdict(0)==AC_PROBE_NET_GRANTED);t++;
    assert(!ac_probe_report_ok(ac_connect_verdict(10061)));t++;
    assert(ac_select_verdict(0,0,0,0,0)==AC_PROBE_NET_TIMEOUT);t++;
    assert(!ac_phase_ok(5,0,1,AC_PROBE_NET_TIMEOUT,1));t++;
    assert(!ac_probe_report_ok(ac_select_verdict(-1,0,0,0,10013)));t++;
    assert(!ac_probe_report_ok(ac_select_verdict(1,0,1,0,10013)));t++;
    assert(ac_select_verdict(1,0,1,1,10013)==AC_PROBE_OK);t++;
    assert(ac_select_verdict(1,1,0,1,0)==AC_PROBE_NET_GRANTED);t++;
    assert(!ac_probe_report_ok(ac_select_verdict(1,1,1,1,10013)));t++;
    assert(!ac_probe_report_ok(ac_select_verdict(1,0,1,1,0)));t++;
    assert(!ac_probe_report_ok(ac_select_verdict(1,0,1,1,10060)));t++;
    assert(ac_offline_candidate(1,0,1,AC_PROBE_NET_TIMEOUT,1,1,1,1,1));t++;
    assert(ac_offline_candidate(1,0,1,AC_PROBE_OK,1,1,1,1,1));t++;
    assert(!ac_offline_candidate(1,0,1,AC_PROBE_NET_GRANTED,1,1,1,1,1));t++;
    assert(!ac_offline_candidate(0,0,1,AC_PROBE_NET_TIMEOUT,1,1,1,1,1));t++;
    assert(!ac_offline_candidate(1,258,0,AC_PROBE_NET_TIMEOUT,1,1,1,1,1));t++;
    assert(!ac_offline_candidate(1,0,1,AC_PROBE_NET_TIMEOUT,0,1,1,1,1));t++;
    assert(!ac_offline_candidate(1,0,1,AC_PROBE_NET_TIMEOUT,1,1,1,0,1));t++;
    assert(!ac_offline_candidate(1,0,1,AC_PROBE_NET_TIMEOUT,1,1,1,1,0));t++;
    assert(!ac_offline_adapter(6,1));t++;
    assert(!ac_offline_adapter(71,4));t++;
    assert(!ac_offline_adapter(131,5));t++;
    assert(ac_offline_adapter(24,1));t++;
    assert(ac_offline_adapter(6,2));t++;
    printf("AppContainer policy %u/%u\n",t,t);
}
