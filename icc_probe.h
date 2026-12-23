#ifndef ICC_PROBE_H
#define ICC_PROBE_H
#define ICC_CAP 65536u
enum IccReason {ICC_NONE,ICC_MATCH,ICC_DIFFERENT,ICC_NO_BASE,ICC_FORMAT,ICC_ZLIB,ICC_REASON_COUNT};
static U8 icc_decoded[ICC_CAP];
static int icc_header(const U8*b,U32 n){
    if(!b||n<132||n>ICC_CAP||be32(b)!=n||!bytes_eq(b+36,(const U8*)"acsp",4)||
       !bytes_eq(b+16,(const U8*)"RGB ",4))return 0;
    U32 count=be32(b+128);
    if(count>256||count>(n-132)/12)return 0;
    U32 end=132+count*12;
    for(U32 i=0;i<count;i++){
        U32 off=be32(b+136+i*12),len=be32(b+140+i*12);
        if(off<end||off>n||len<8||len>n-off||(off&3))return 0;
    }
    return 1;
}
static enum IccReason icc_probe(const U8*b,U32 n,const U8*base,U32 base_n){
    if(!b||n<8||n>CAP)return ICC_FORMAT;
    U32 off=8,seen=0;enum IccReason result=ICC_NONE;
    while(off<n){
        if(n-off<12)return ICC_FORMAT;
        U32 len=be32(b+off),type=be32(b+off+4);
        if(len>n-off-12)return ICC_FORMAT;
        if(type==0x69434350u){
            if(seen++)return ICC_FORMAT;
            const U8*d=b+off+8;U32 k=0;
            while(k<len&&k<80&&d[k]){
                if(d[k]<32||d[k]>126||(!k&&d[k]==32)||(k&&d[k]==32&&d[k-1]==32))return ICC_FORMAT;
                k++;
            }
            if(!k||k>=80||k+2>=len||d[k]||d[k-1]==32||d[k+1])return ICC_FORMAT;
            enum RasterResult r=rp_inflate_ex(d+k+2,len-k-2,0,ICC_CAP,icc_decoded,0);
            U32 produced=rp_count;
            if(r!=R_MATCH)result=ICC_ZLIB;
            else if(!icc_header(icc_decoded,produced))result=ICC_FORMAT;
            else if(!base||!icc_header(base,base_n))result=ICC_NO_BASE;
            else result=produced==base_n&&bytes_eq(icc_decoded,base,base_n)?ICC_MATCH:ICC_DIFFERENT;
            for(U32 j=0;j<ICC_CAP;j++)((volatile U8*)icc_decoded)[j]=0;
        }
        off+=len+12;
    }
    return result;
}
#endif
