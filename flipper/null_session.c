#include "null_session.h"
#include <string.h>
void null_session_lock(NullSession*s) {null_wipe(s,sizeof *s);}
bool null_session_is_zero(const NullSession*s) {
    const volatile uint8_t*p=(const volatile uint8_t*)s;
    uint8_t acc=0;for(size_t i=0;i<sizeof *s;i++)acc|=p[i];return acc==0;
}
bool null_session_unlock(NullSession*s,const NullCrypto*c,const uint8_t*recovery,
                         size_t size,char*password,size_t cap) {
    null_session_lock(s);
    bool ok=false;
    if(password&&cap&&memchr(password,0,cap))
        ok=null_unlock(c,recovery,size,password,s->priv,s->pub)!=0;
    if(password&&cap)null_wipe(password,cap);
    if(ok)s->unlocked=true;
    else null_session_lock(s);
    return ok;
}
bool null_session_create(NullSession*s,const NullCrypto*c,char*password,size_t cap,
                         uint8_t recovery[NULL_KEY_FILE]){
    null_session_lock(s);uint8_t public_file[NULL_PUBLIC_FILE];bool ok=false;
    if(password&&cap&&memchr(password,0,cap))
        ok=null_create_unlocked(c,password,recovery,public_file,s->priv,s->pub)!=0;
    if(password&&cap)null_wipe(password,cap);
    null_wipe(public_file,sizeof public_file);
    if(ok)s->unlocked=true;else{null_session_lock(s);null_wipe(recovery,NULL_KEY_FILE);}
    return ok;
}
bool null_session_open(NullSession*s,const NullCrypto*c,const uint8_t*file,size_t size,
                       uint8_t*payload,size_t cap,size_t*nl,size_t*dl) {
    *nl=*dl=0;
    if(!s->unlocked){null_wipe(payload,cap);return false;}
    if(!null_open(c,s->priv,s->pub,file,size,payload,cap,nl,dl)){
        null_wipe(payload,cap);return false;
    }
    return true;
}
