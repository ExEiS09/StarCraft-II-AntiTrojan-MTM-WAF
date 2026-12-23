#ifndef ROUTE_PROFILES_H
#define ROUTE_PROFILES_H
enum {PROFILE_STRICT=0,PROFILE_LOCAL=1,PROFILE_MAX=1};
enum {STRICT_DIRECT=0,STRICT_LOOPBACK=1,STRICT_UDP=2,STRICT_UDP80=3,STRICT_UDP443=4,STRICT_RULE_COUNT=6,STRICT_MAX_FILTERS=8};
static U32 profile_rules(U32 profile,U32 rules[4]){
    if(profile>PROFILE_MAX)return 0;
    U32 n=0;rules[n++]=STRICT_DIRECT;
    if(profile==PROFILE_STRICT)rules[n++]=STRICT_LOOPBACK;
    rules[n++]=STRICT_UDP;
    return n;
}
static U32 profile_filters(U32 profile){U32 rules[4];return 2*profile_rules(profile,rules);}
#endif
