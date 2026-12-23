"""Narrow ELF64 x86-64 -> COFF conversion for freestanding build.
Supports only allocatable PROGBITS/NOBITS and absolute 64-bit relocations.
Fails closed for other relocation types. No executable rewriting.
"""
import struct as s
import sys
from pathlib import Path
data=Path(sys.argv[1]).read_bytes()
assert data[:6]==b'\x7fELF\x02\x01'
hdr=s.unpack_from('<16sHHIQQQIHHHHHH',data)
assert hdr[1]==1 and hdr[2]==62
shoff,shentsz,shnum,shstr=hdr[6],hdr[11],hdr[12],hdr[13]
sections=[s.unpack_from('<IIQQQQIIQQ',data,shoff+i*shentsz) for i in range(shnum)]
def contents(sec):return data[sec[4]:sec[4]+sec[5]]
def cstr(b,i):return b[i:b.index(b'\0',i)].decode('ascii')
shnames=contents(sections[shstr])
names=[cstr(shnames,x[0]) for x in sections]
selected=[i for i,x in enumerate(sections) if x[2]&2 and x[1] in (1,8) and x[5]]
secmap={i:j+1 for j,i in enumerate(selected)}
strings=bytearray(b'\0'*4)
def stridx(name):
 offset=len(strings); strings.extend(name.encode('ascii')+b'\0');return offset
def symname(name):
 b=name.encode('ascii')
 return b.ljust(8,b'\0') if len(b)<=8 else s.pack('<II',0,stridx(name))
def secname(name):
 b=name.encode('ascii')
 return b.ljust(8,b'\0') if len(b)<=8 else ('/'+str(stridx(name))).encode().ljust(8,b'\0')
symbols=[]
def addsym(name,value,section,storage):
 idx=len(symbols);symbols.append(s.pack('<8sIhHBB',symname(name),value,section,0,storage,0));return idx
section_symbols={i:addsym(names[i],0,secmap[i],3) for i in selected}
symsec=next(i for i,x in enumerate(sections) if x[1]==2)
symtab=sections[symsec]
symstrings=contents(sections[symtab[6]])
syms=[s.unpack_from('<IBBHQQ',data,symtab[4]+j*symtab[9]) for j in range(symtab[5]//symtab[9])]
extern={}
for j,(nm,info,other,shndx,val,size) in enumerate(syms):
 if info>>4==1:
  name=cstr(symstrings,nm)
  if shndx==0:extern[j]=addsym(name,0,0,2)
  elif shndx in secmap:extern[j]=addsym(name,val,secmap[shndx],2)
raw={i:bytearray(contents(sections[i])) if sections[i][1]!=8 else bytearray() for i in selected}
relocs={i:[] for i in selected}
for sec in sections:
 if sec[1]!=4 or sec[7] not in secmap:continue
 dest=sec[7]
 for k in range(sec[5]//sec[9]):
  off,info,addend=s.unpack_from('<QQq',data,sec[4]+k*sec[9])
  sym,typ=info>>32,info&0xffffffff
  if typ!=1:raise ValueError(f'unsupported relocation {typ}')
  _,_,_,shndx,val,_=syms[sym]
  if shndx==0:idx=extern[sym]
  else:idx=section_symbols[shndx];addend+=val
  s.pack_into('<Q',raw[dest],off,addend&((1<<64)-1))
  relocs[dest].append(s.pack('<IIH',off,idx,1))
out=bytearray(b'\0'*(20+40*len(selected)))
for j,i in enumerate(selected):
 sec=sections[i]; name=secname(names[i]); bss=sec[1]==8
 rawoff=len(out) if not bss else 0
 out.extend(raw[i])
 reloff=len(out) if relocs[i] else 0
 out.extend(b''.join(relocs[i]))
 flags=0x60000020 if sec[2]&4 else (0xc0000080 if bss else (0xc0000040 if sec[2]&1 else 0x40000040))
 align=sec[8].bit_length()
 flags|=align<<20
 s.pack_into('<8sIIIIIIHHI',out,20+40*j,name,0,0,sec[5],rawoff,reloff,0,len(relocs[i]),0,flags)
symoff=len(out);out.extend(b''.join(symbols));s.pack_into('<I',strings,0,len(strings));out.extend(strings)
s.pack_into('<HHIIIHH',out,0,0x8664,len(selected),0,symoff,len(symbols),0,0)
Path(sys.argv[2]).write_bytes(out)
