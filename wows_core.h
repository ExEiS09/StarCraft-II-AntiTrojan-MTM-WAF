#ifndef WOWS_CORE_H
#define WOWS_CORE_H
static int wows_candidate(const Candidate*c){
    if(c->path[0]!='/'||c->path[65]!='.'||c->path[66]!='w'||c->path[67]!='o'||c->path[68]!='w'||c->path[69]!='s'||c->path[70])return 0;
    for(U32 i=0;i<32;i++){
        U16 hi=c->path[1+2*i],lo=c->path[2+2*i];
        if(hi>127||lo>127||!hexlower((U8)hi)||!hexlower((U8)lo)||c->digest[i]!=(U8)((hexval((char)hi)<<4)|hexval((char)lo)))return 0;
    }
    return !ioc_digest(c->digest);
}
static U32 wows_reference(const U8*b,U32 n,const Candidate*c){
    if(!wows_candidate(c))return 0;
    U32 flags=0;
    for(U32 i=0;i<n&&flags!=3;i++){
        if(!(flags&1)&&n-i>=32&&b[i]==c->digest[0]&&bytes_eq(b+i,c->digest,32))flags|=1;
        if(!(flags&2)&&n-i>=64&&lower(b[i])==c->path[1]){
            U32 j=1;while(j<64&&lower(b[i+j])==c->path[1+j])j++;
            if(j==64)flags|=2;
        }
    }
    return flags;
}
static int wows_filename(const U16*n,const Candidate*c){
    return wows_candidate(c)&&length(n)==69&&equal_i(n,c->path+1);
}
#endif
