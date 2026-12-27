#include "null_core.h"
#include <string.h>
static const uint8_t kem[]={ 'K','E','M',0,32 }, suite[]={ 'H','P','K','E',0,32,0,1,0,2 }, info[]="null.file.v1";
static const uint8_t version[]="HPKE-v1";
void null_wipe(void *p,size_t n){volatile uint8_t *v=p;while(n--)*v++=0;}
static int eq(const uint8_t *a,const uint8_t *b,size_t n){uint8_t d=0;while(n--)d|=*a++ ^ *b++;return d==0;}
static int labeled(const NullCrypto *c,int expand,const uint8_t *salt,size_t sl,const uint8_t *s,size_t sn,const char *label,const uint8_t *in,size_t n,uint8_t *out,size_t olen){
 uint8_t b[160],t[32],zero[32]={0};size_t p=0,l=strlen(label);int ok=0;
 if(n>65||l>20||olen>32)return 0;
 if(expand){b[p++]=0;b[p++]=(uint8_t)olen;}
 memcpy(b+p,version,7);p+=7;memcpy(b+p,s,sn);p+=sn;memcpy(b+p,label,l);p+=l;
 if(n){memcpy(b+p,in,n);p+=n;}if(expand)b[p++]=1;
 if(c->hmac(sl?salt:zero,sl?sl:32,b,p,t)){memcpy(out,t,olen);ok=1;}
 null_wipe(b,sizeof b);null_wipe(t,sizeof t);return ok;
}
#define EX(salt,sl,s,label,in,n,out) labeled(c,0,salt,sl,s,sizeof(s),label,in,n,out,32)
#define XP(prk,s,label,in,n,out,l) labeled(c,1,prk,32,s,sizeof(s),label,in,n,out,l)
int null_hpke(const NullCrypto *c,const uint8_t priv[32],const uint8_t other[32],const uint8_t ep[32],const uint8_t recipient[32],const uint8_t *inf,size_t il,uint8_t key[32],uint8_t nonce[12]){
 uint8_t dh[32],eae[32],shared[32],secret[32],kc[64],ctx[65]={0},zero[32]={0};int ok=0;
 if(il>64)goto end;
 memcpy(kc,ep,32);memcpy(kc+32,recipient,32);
 if(!c->dh(priv,other,dh)||eq(dh,zero,32))goto end;
 if(!EX(NULL,0,kem,"eae_prk",dh,32,eae)||!XP(eae,kem,"shared_secret",kc,64,shared,32)||!EX(NULL,0,suite,"psk_id_hash",NULL,0,ctx+1)||!EX(NULL,0,suite,"info_hash",inf,il,ctx+33)||!EX(shared,32,suite,"secret",NULL,0,secret)||!XP(secret,suite,"key",ctx,65,key,32)||!XP(secret,suite,"base_nonce",ctx,65,nonce,12))goto end;
 ok=1;
end: null_wipe(dh,32);null_wipe(eae,32);null_wipe(shared,32);null_wipe(secret,32);null_wipe(ctx,65);if(!ok){null_wipe(key,32);null_wipe(nonce,12);}return ok;
}
static int password_ok(const char *p,int fresh){size_t n=strlen(p);if(n<12||n>64)return 0;for(size_t i=0;i<n;i++){unsigned char x=p[i];if(x<32||x>126)return 0;if(fresh&&!((x>='a'&&x<='z')||(x>='A'&&x<='Z')||(x>='0'&&x<='9')||x==' '||x=='_'))return 0;}return 1;}
int null_unlock(const NullCrypto *c,const uint8_t *f,size_t n,const char *pw,uint8_t priv[32],uint8_t pub[32]){
 uint8_t key[32],actual[32];int ok=0;
 if(n!=117||memcmp(f,"NKEY\1\0\11\47\300",9)||!password_ok(pw,0))goto end;
 if(!c->pbkdf2(pw,strlen(pw),f+9,key)||!c->open(key,f+25,f,69,f+69,32,f+101,priv)||!c->public_key(priv,actual)||!eq(actual,f+37,32))goto end;
 memcpy(pub,actual,32);ok=1;
end:null_wipe(key,32);null_wipe(actual,32);if(!ok){null_wipe(priv,32);null_wipe(pub,32);}return ok;
}
int null_create_unlocked(const NullCrypto*c,const char*pw,uint8_t f[117],uint8_t p[37],uint8_t priv[32],uint8_t pub[32]){
 uint8_t key[32],check[32],actual[32];int ok=0;
 if(!password_ok(pw,1))goto end;
 memcpy(f,"NKEY\1\0\11\47\300",9);
 if(!c->random(f+9,28)||!c->random(priv,32)||!c->public_key(priv,pub))goto end;
 memcpy(f+37,pub,32);
 if(!c->pbkdf2(pw,strlen(pw),f+9,key)||!c->seal(key,f+25,f,69,priv,32,f+69,f+101)||
    !c->open(key,f+25,f,69,f+69,32,f+101,check)||!eq(priv,check,32)||
    !c->public_key(check,actual)||!eq(pub,actual,32))goto end;
 memcpy(p,"NPUB\1",5);memcpy(p+5,pub,32);ok=1;
end:
 null_wipe(key,32);null_wipe(check,32);null_wipe(actual,32);
 if(!ok){null_wipe(f,117);null_wipe(p,37);null_wipe(priv,32);null_wipe(pub,32);}return ok;
}
int null_create(const NullCrypto*c,const char*pw,uint8_t f[117],uint8_t p[37]){
 uint8_t priv[32],pub[32];
 int ok=null_create_unlocked(c,pw,f,p,priv,pub);
 null_wipe(priv,32);null_wipe(pub,32);return ok;
}
/* Strict UTF-8 + portable basename checks matching Web v1. */
static int lower(int c){return c>='A'&&c<='Z'?c+32:c;}
int null_safe_name(const uint8_t *s,size_t n){
 if(!n||n>255||s[n-1]==' '||s[n-1]=='.')return 0;
 for(size_t i=0;i<n;){uint32_t cp=s[i++];unsigned k=0;uint32_t min=0;
  if(cp>=0x80){if(cp>=0xc2&&cp<=0xdf){k=1;min=0x80;cp&=31;}else if(cp>=0xe0&&cp<=0xef){k=2;min=0x800;cp&=15;}else if(cp>=0xf0&&cp<=0xf4){k=3;min=0x10000;cp&=7;}else return 0;while(k--){if(i==n||(s[i]&0xc0)!=0x80)return 0;cp=(cp<<6)|(s[i++]&63);}if(cp<min||cp>0x10ffff||(cp>=0xd800&&cp<=0xdfff))return 0;}
  if(cp<32||cp==127||(cp<128&&strchr("\\/:*?\"<>|",(int)cp))||(cp>=0x202a&&cp<=0x202e)||(cp>=0x2066&&cp<=0x2069))return 0;
 }
 size_t b=0;while(b<n&&s[b]!='.')b++;if(b>=3){int a=lower(s[0]),d=lower(s[1]),e=lower(s[2]);if(b==3&&((a=='c'&&d=='o'&&e=='n')||(a=='p'&&d=='r'&&e=='n')||(a=='a'&&d=='u'&&e=='x')||(a=='n'&&d=='u'&&e=='l')))return 0;if((a=='c'&&d=='o'&&e=='m')||(a=='l'&&d=='p'&&e=='t')){if(b==4&&s[3]>='1'&&s[3]<='9')return 0;if(b==5&&s[3]==0xc2&&(s[4]==0xb9||s[4]==0xb2||s[4]==0xb3))return 0;}}
 return 1;
}
int null_seal(const NullCrypto *c,const uint8_t pub[32],const uint8_t *name,size_t nl,const uint8_t *data,size_t len,uint8_t *scratch,size_t sc,uint8_t *out,size_t cap,size_t *written){
 uint8_t priv[32],key[32],nonce[12];int ok=0;size_t p=0;*written=0;
 if(len>NULL_MAX_FILE||!null_safe_name(name,nl))goto end;
 p=2+nl+len;if(sc<p||cap<p+85)goto end;
 memcpy(out,"NULL\1",5);if(!c->sha256(pub,32,out+5)||!c->random(priv,32)||!c->public_key(priv,out+37)||!null_hpke(c,priv,pub,out+37,pub,info,sizeof(info)-1,key,nonce))goto end;
 scratch[0]=(uint8_t)(nl>>8);scratch[1]=(uint8_t)nl;memcpy(scratch+2,name,nl);if(len)memcpy(scratch+2+nl,data,len);
 if(!c->seal(key,nonce,out,69,scratch,p,out+69,out+69+p))goto end;
 null_wipe(scratch,p);
 if(!c->open(key,nonce,out,69,out+69,p,out+69+p,scratch)||scratch[0]!=(nl>>8)||scratch[1]!=(nl&255)||!eq(scratch+2,name,nl)||(len&&!eq(scratch+2+nl,data,len)))goto end;
 *written=p+85;ok=1;
end:null_wipe(priv,32);null_wipe(key,32);null_wipe(nonce,12);if(p&&sc>=p)null_wipe(scratch,p);if(!ok&&p&&cap>=p+85)null_wipe(out,p+85);return ok;
}
int null_open(const NullCrypto *c,const uint8_t priv[32],const uint8_t pub[32],const uint8_t *f,size_t n,uint8_t *payload,size_t cap,size_t *nl,size_t *dl){
 uint8_t hash[32],key[32],nonce[12];size_t p=0,l=0;int ok=0;*nl=*dl=0;
 if(n<88||n>85+2+NULL_MAX_NAME+NULL_MAX_FILE||memcmp(f,"NULL\1",5))goto end;
 p=n-85;if(cap<p||!c->sha256(pub,32,hash)||!eq(hash,f+5,32)||!null_hpke(c,priv,f+37,f+37,pub,info,sizeof(info)-1,key,nonce)||!c->open(key,nonce,f,69,f+69,p,f+69+p,payload))goto end;
 l=(size_t)payload[0]*256+payload[1];if(l>p-2||!null_safe_name(payload+2,l)||p-2-l>NULL_MAX_FILE)goto end;
 *nl=l;*dl=p-2-l;ok=1;
end:null_wipe(key,32);null_wipe(nonce,12);if(!ok&&p&&cap>=p)null_wipe(payload,p);return ok;
}
