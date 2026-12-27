
#include <stdint.h>
#include <stddef.h>
#include "null_core.h"
static inline uint32_t rr(uint32_t x,unsigned n){return (x>>n)|(x<<(32-n));}
#define S0(x) (rr(x,2)^rr(x,13)^rr(x,22))
#define S1(x) (rr(x,6)^rr(x,11)^rr(x,25))
#define s0(x) (rr(x,7)^rr(x,18)^((x)>>3))
#define s1(x) (rr(x,17)^rr(x,19)^((x)>>10))
#define CH(x,y,z) ((z)^((x)&((y)^(z))))
#define MAJ(x,y,z) (((x)&(y))|((z)&((x)|(y))))
static uint32_t load(const uint8_t*p){return ((uint32_t)p[0]<<24)|((uint32_t)p[1]<<16)|((uint32_t)p[2]<<8)|p[3];}
#define INIT uint32_t a=v[0],b=v[1],c=v[2],d=v[3],e=v[4],f=v[5],g=v[6],h=v[7],w[64]; for(unsigned i=0;i<16;i++)w[i]=load(p+4*i)
#define END v[0]+=a;v[1]+=b;v[2]+=c;v[3]+=d;v[4]+=e;v[5]+=f;v[6]+=g;v[7]+=h
#define ROUND(a,b,c,d,e,f,g,h,k,w) do {uint32_t t=(h)+S1(e)+CH(e,f,g)+(k)+(w); (d)+=t;(h)=t+S0(a)+MAJ(a,b,c);}while(0)
void null_sha256_compress(const uint8_t*p,uint32_t*v){
 INIT;
 ROUND(a,b,c,d,e,f,g,h,0x428a2f98u,w[0]);
 ROUND(h,a,b,c,d,e,f,g,0x71374491u,w[1]);
 ROUND(g,h,a,b,c,d,e,f,0xb5c0fbcfu,w[2]);
 ROUND(f,g,h,a,b,c,d,e,0xe9b5dba5u,w[3]);
 ROUND(e,f,g,h,a,b,c,d,0x3956c25bu,w[4]);
 ROUND(d,e,f,g,h,a,b,c,0x59f111f1u,w[5]);
 ROUND(c,d,e,f,g,h,a,b,0x923f82a4u,w[6]);
 ROUND(b,c,d,e,f,g,h,a,0xab1c5ed5u,w[7]);
 ROUND(a,b,c,d,e,f,g,h,0xd807aa98u,w[8]);
 ROUND(h,a,b,c,d,e,f,g,0x12835b01u,w[9]);
 ROUND(g,h,a,b,c,d,e,f,0x243185beu,w[10]);
 ROUND(f,g,h,a,b,c,d,e,0x550c7dc3u,w[11]);
 ROUND(e,f,g,h,a,b,c,d,0x72be5d74u,w[12]);
 ROUND(d,e,f,g,h,a,b,c,0x80deb1feu,w[13]);
 ROUND(c,d,e,f,g,h,a,b,0x9bdc06a7u,w[14]);
 ROUND(b,c,d,e,f,g,h,a,0xc19bf174u,w[15]);
 w[16]=s1(w[14])+w[9]+s0(w[1])+w[0];
 ROUND(a,b,c,d,e,f,g,h,0xe49b69c1u,w[16]);
 w[17]=s1(w[15])+w[10]+s0(w[2])+w[1];
 ROUND(h,a,b,c,d,e,f,g,0xefbe4786u,w[17]);
 w[18]=s1(w[16])+w[11]+s0(w[3])+w[2];
 ROUND(g,h,a,b,c,d,e,f,0x0fc19dc6u,w[18]);
 w[19]=s1(w[17])+w[12]+s0(w[4])+w[3];
 ROUND(f,g,h,a,b,c,d,e,0x240ca1ccu,w[19]);
 w[20]=s1(w[18])+w[13]+s0(w[5])+w[4];
 ROUND(e,f,g,h,a,b,c,d,0x2de92c6fu,w[20]);
 w[21]=s1(w[19])+w[14]+s0(w[6])+w[5];
 ROUND(d,e,f,g,h,a,b,c,0x4a7484aau,w[21]);
 w[22]=s1(w[20])+w[15]+s0(w[7])+w[6];
 ROUND(c,d,e,f,g,h,a,b,0x5cb0a9dcu,w[22]);
 w[23]=s1(w[21])+w[16]+s0(w[8])+w[7];
 ROUND(b,c,d,e,f,g,h,a,0x76f988dau,w[23]);
 w[24]=s1(w[22])+w[17]+s0(w[9])+w[8];
 ROUND(a,b,c,d,e,f,g,h,0x983e5152u,w[24]);
 w[25]=s1(w[23])+w[18]+s0(w[10])+w[9];
 ROUND(h,a,b,c,d,e,f,g,0xa831c66du,w[25]);
 w[26]=s1(w[24])+w[19]+s0(w[11])+w[10];
 ROUND(g,h,a,b,c,d,e,f,0xb00327c8u,w[26]);
 w[27]=s1(w[25])+w[20]+s0(w[12])+w[11];
 ROUND(f,g,h,a,b,c,d,e,0xbf597fc7u,w[27]);
 w[28]=s1(w[26])+w[21]+s0(w[13])+w[12];
 ROUND(e,f,g,h,a,b,c,d,0xc6e00bf3u,w[28]);
 w[29]=s1(w[27])+w[22]+s0(w[14])+w[13];
 ROUND(d,e,f,g,h,a,b,c,0xd5a79147u,w[29]);
 w[30]=s1(w[28])+w[23]+s0(w[15])+w[14];
 ROUND(c,d,e,f,g,h,a,b,0x06ca6351u,w[30]);
 w[31]=s1(w[29])+w[24]+s0(w[16])+w[15];
 ROUND(b,c,d,e,f,g,h,a,0x14292967u,w[31]);
 w[32]=s1(w[30])+w[25]+s0(w[17])+w[16];
 ROUND(a,b,c,d,e,f,g,h,0x27b70a85u,w[32]);
 w[33]=s1(w[31])+w[26]+s0(w[18])+w[17];
 ROUND(h,a,b,c,d,e,f,g,0x2e1b2138u,w[33]);
 w[34]=s1(w[32])+w[27]+s0(w[19])+w[18];
 ROUND(g,h,a,b,c,d,e,f,0x4d2c6dfcu,w[34]);
 w[35]=s1(w[33])+w[28]+s0(w[20])+w[19];
 ROUND(f,g,h,a,b,c,d,e,0x53380d13u,w[35]);
 w[36]=s1(w[34])+w[29]+s0(w[21])+w[20];
 ROUND(e,f,g,h,a,b,c,d,0x650a7354u,w[36]);
 w[37]=s1(w[35])+w[30]+s0(w[22])+w[21];
 ROUND(d,e,f,g,h,a,b,c,0x766a0abbu,w[37]);
 w[38]=s1(w[36])+w[31]+s0(w[23])+w[22];
 ROUND(c,d,e,f,g,h,a,b,0x81c2c92eu,w[38]);
 w[39]=s1(w[37])+w[32]+s0(w[24])+w[23];
 ROUND(b,c,d,e,f,g,h,a,0x92722c85u,w[39]);
 w[40]=s1(w[38])+w[33]+s0(w[25])+w[24];
 ROUND(a,b,c,d,e,f,g,h,0xa2bfe8a1u,w[40]);
 w[41]=s1(w[39])+w[34]+s0(w[26])+w[25];
 ROUND(h,a,b,c,d,e,f,g,0xa81a664bu,w[41]);
 w[42]=s1(w[40])+w[35]+s0(w[27])+w[26];
 ROUND(g,h,a,b,c,d,e,f,0xc24b8b70u,w[42]);
 w[43]=s1(w[41])+w[36]+s0(w[28])+w[27];
 ROUND(f,g,h,a,b,c,d,e,0xc76c51a3u,w[43]);
 w[44]=s1(w[42])+w[37]+s0(w[29])+w[28];
 ROUND(e,f,g,h,a,b,c,d,0xd192e819u,w[44]);
 w[45]=s1(w[43])+w[38]+s0(w[30])+w[29];
 ROUND(d,e,f,g,h,a,b,c,0xd6990624u,w[45]);
 w[46]=s1(w[44])+w[39]+s0(w[31])+w[30];
 ROUND(c,d,e,f,g,h,a,b,0xf40e3585u,w[46]);
 w[47]=s1(w[45])+w[40]+s0(w[32])+w[31];
 ROUND(b,c,d,e,f,g,h,a,0x106aa070u,w[47]);
 w[48]=s1(w[46])+w[41]+s0(w[33])+w[32];
 ROUND(a,b,c,d,e,f,g,h,0x19a4c116u,w[48]);
 w[49]=s1(w[47])+w[42]+s0(w[34])+w[33];
 ROUND(h,a,b,c,d,e,f,g,0x1e376c08u,w[49]);
 w[50]=s1(w[48])+w[43]+s0(w[35])+w[34];
 ROUND(g,h,a,b,c,d,e,f,0x2748774cu,w[50]);
 w[51]=s1(w[49])+w[44]+s0(w[36])+w[35];
 ROUND(f,g,h,a,b,c,d,e,0x34b0bcb5u,w[51]);
 w[52]=s1(w[50])+w[45]+s0(w[37])+w[36];
 ROUND(e,f,g,h,a,b,c,d,0x391c0cb3u,w[52]);
 w[53]=s1(w[51])+w[46]+s0(w[38])+w[37];
 ROUND(d,e,f,g,h,a,b,c,0x4ed8aa4au,w[53]);
 w[54]=s1(w[52])+w[47]+s0(w[39])+w[38];
 ROUND(c,d,e,f,g,h,a,b,0x5b9cca4fu,w[54]);
 w[55]=s1(w[53])+w[48]+s0(w[40])+w[39];
 ROUND(b,c,d,e,f,g,h,a,0x682e6ff3u,w[55]);
 w[56]=s1(w[54])+w[49]+s0(w[41])+w[40];
 ROUND(a,b,c,d,e,f,g,h,0x748f82eeu,w[56]);
 w[57]=s1(w[55])+w[50]+s0(w[42])+w[41];
 ROUND(h,a,b,c,d,e,f,g,0x78a5636fu,w[57]);
 w[58]=s1(w[56])+w[51]+s0(w[43])+w[42];
 ROUND(g,h,a,b,c,d,e,f,0x84c87814u,w[58]);
 w[59]=s1(w[57])+w[52]+s0(w[44])+w[43];
 ROUND(f,g,h,a,b,c,d,e,0x8cc70208u,w[59]);
 w[60]=s1(w[58])+w[53]+s0(w[45])+w[44];
 ROUND(e,f,g,h,a,b,c,d,0x90befffau,w[60]);
 w[61]=s1(w[59])+w[54]+s0(w[46])+w[45];
 ROUND(d,e,f,g,h,a,b,c,0xa4506cebu,w[61]);
 w[62]=s1(w[60])+w[55]+s0(w[47])+w[46];
 ROUND(c,d,e,f,g,h,a,b,0xbef9a3f7u,w[62]);
 w[63]=s1(w[61])+w[56]+s0(w[48])+w[47];
 ROUND(b,c,d,e,f,g,h,a,0xc67178f2u,w[63]);
 END;
 null_wipe(w,sizeof w);
}
