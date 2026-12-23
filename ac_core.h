#ifndef AC_CORE_H
#define AC_CORE_H
#define AC_PROBE_OK 0xAC320007u
#define AC_PROBE_TOKEN 0xAC320001u
#define AC_PROBE_FILE_GRANTED 0xAC320010u
#define AC_PROBE_NET_GRANTED 0xAC320020u
#define AC_PROBE_FILE_ERROR 0xAC330000u
#define AC_PROBE_NET_ERROR 0xAC340000u
#define AC_PROBE_ARGUMENTS 0xAC320040u
#define AC_ATTRIBUTE_SECURITY_CAPABILITIES 0x00020009ULL
#define AC_ATTRIBUTE_JOB_LIST 0x0002000DULL
#define AC_ATTRIBUTE_CHILD_POLICY 0x0002000EULL
static int ac_token_policy(U32 is_container,U32 capabilities,U32 same_sid,U32 integrity,U32 in_job){
    return is_container==1&&capabilities==0&&same_sid==1&&integrity<=0x1000&&in_job==1;
}
static int ac_probe_report_ok(U32 code){return code==AC_PROBE_OK;}
static int ac_probe_port(const U16*s,U32*out){
    U32 value=0,n=0;
    for(;s[n];n++){if(n>=5||s[n]<'0'||s[n]>'9')return 0;value=value*10+s[n]-'0';}
    if(!n||value<1024||value>65535)return 0;
    *out=value;return 1;
}
#endif
