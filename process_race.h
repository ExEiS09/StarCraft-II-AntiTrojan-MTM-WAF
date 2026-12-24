#ifndef PROCESS_RACE_H
#define PROCESS_RACE_H
/* No tolerance for access denied, changed path or incomplete recheck. */
enum PathResult {PATH_OK,PATH_OTHER,PATH_UNKNOWN,PATH_GONE};
static enum PathResult path_open_failure(U32 error,int absent){
    return (error==87||error==1168)&&absent==1?PATH_GONE:PATH_UNKNOWN;
}
static enum PathResult path_query_failure(U32 wait){return wait==0?PATH_GONE:PATH_UNKNOWN;}
#endif
