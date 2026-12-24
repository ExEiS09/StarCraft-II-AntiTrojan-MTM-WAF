#ifndef AC_CORE_H
#define AC_CORE_H
#define AC_PROBE_OK 0xAC320007u
#define AC_PROBE_ENTRY_OK 0xAC320002u
#define AC_PROBE_FILE_DENIED 0xAC320004u
#define AC_PROBE_TOKEN 0xAC320001u
#define AC_PROBE_FILE_GRANTED 0xAC320010u
#define AC_PROBE_NET_GRANTED 0xAC320020u
#define AC_PROBE_FILE_ERROR 0xAC330000u
#define AC_PROBE_NET_ERROR 0xAC340000u
#define AC_PROBE_NET_INIT_OK 0xAC320008u
#define AC_PROBE_SOCKET_OK 0xAC320009u
#define AC_PROBE_NET_TIMEOUT 0xAC320080u
#define AC_PROBE_NET_SETUP_ERROR 0xAC350000u
#define AC_PROBE_NET_SELECT_ERROR 0xAC360000u
#define AC_PROBE_NET_STATUS_ERROR 0xAC370000u
#define AC_PROBE_ARGUMENTS 0xAC320040u
#define AC_ATTRIBUTE_SECURITY_CAPABILITIES 0x00020009ULL
#define AC_ATTRIBUTE_JOB_LIST 0x0002000DULL
#define AC_ATTRIBUTE_CHILD_POLICY 0x0002000EULL
static int ac_token_policy(U32 is_container,U32 capabilities,U32 same_sid,U32 integrity,U32 in_job){
    return is_container==1&&capabilities==0&&same_sid==1&&integrity<=0x1000&&in_job==1;
}
static int ac_probe_report_ok(U32 code){return code==AC_PROBE_OK;}
static U32 ac_probe_expected(U32 mode){
    return mode==1?AC_PROBE_ENTRY_OK:mode==2?AC_PROBE_FILE_DENIED:mode==3?AC_PROBE_NET_INIT_OK:mode==4?AC_PROBE_SOCKET_OK:mode==5?AC_PROBE_OK:0;
}
static int ac_phase_ok(U32 mode,U32 wait,U32 exit_known,U32 code,U32 launch_ok){
    U32 expected=ac_probe_expected(mode);
    return expected&&launch_ok&&wait==0&&exit_known==1&&code==expected;
}
static U32 ac_connect_verdict(U32 error){
    return !error?AC_PROBE_NET_GRANTED:error==10013?AC_PROBE_OK:AC_PROBE_NET_ERROR|(error&65535u);
}
static U32 ac_select_verdict(int ready,U32 written,U32 exception,U32 status_known,U32 error){
    if(!ready)return AC_PROBE_NET_TIMEOUT;
    if(ready<0)return AC_PROBE_NET_SELECT_ERROR|(error&65535u);
    if(!status_known)return AC_PROBE_NET_STATUS_ERROR|(error&65535u);
    if(exception&&!written&&error)return ac_connect_verdict(error);
    if(written&&!exception&&!error)return AC_PROBE_NET_GRANTED;
    return AC_PROBE_NET_STATUS_ERROR|(error&65535u);
}
static int ac_offline_adapter(U32 type,U32 status){
    return type==24?status==1||status==2||status==6||status==7:status==2||status==6||status==7;
}
static int ac_offline_candidate(U32 prior_ok,U32 wait,U32 known,U32 code,U32 clean,U32 token,U32 job,U32 controls,U32 no_exemption){
    return prior_ok==1&&wait==0&&known==1&&(code==AC_PROBE_OK||code==AC_PROBE_NET_TIMEOUT)&&clean==1&&token==1&&job==1&&controls==1&&no_exemption==1;
}
static int ac_probe_port(const U16*s,U32*out){
    U32 value=0,n=0;
    for(;s[n];n++){if(n>=5||s[n]<'0'||s[n]>'9')return 0;value=value*10+s[n]-'0';}
    if(!n||value<1024||value>65535)return 0;
    *out=value;return 1;
}
#endif
