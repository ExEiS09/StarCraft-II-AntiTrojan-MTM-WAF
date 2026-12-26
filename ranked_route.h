#ifndef RANKED_ROUTE_H
#define RANKED_ROUTE_H
/* Single fixed Blizzard IPv4 prefix. No automatic expansion. */
#define RANK_IP_LOW  0x18693900u
#define RANK_IP_HIGH 0x186939ffu
#define RANK_ROUTE_PORT 3724u
#define RANK_FILTER_COUNT 10u
#define PROFILE_RANKED 2u
static int ranked_pin(U32 ip){return ip>=RANK_IP_LOW&&ip<=RANK_IP_HIGH;}
static U32 mib_ip4(U32 n){return ((n&255)<<24)|((n&0xff00)<<8)|((n>>8)&0xff00)|(n>>24);}
static int ranked_tcp_allowed(int checked,int v4,U32 ip,U32 port){
    return port==1119||(checked&&v4&&port==RANK_ROUTE_PORT&&ranked_pin(ip));
}
static U32 session_filter_count(int checked){return checked?RANK_FILTER_COUNT:4;}
#endif
