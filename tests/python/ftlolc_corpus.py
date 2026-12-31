#!/usr/bin/env python3
"""Clean-room ftlolc-style test corpus generator: tiny C subset -> one-PT_LOAD x86-64 ELF.

One real use: ground-truth corpora for Karyo. Every emitted binary has a known
function VA and is deterministic, libc-free, and mapped by a single RWX PT_LOAD.
Semantics are 64-bit cells, not standard C; derive expectations from emulating
the emitted binary (or the explicit corpus_inputs/corpus_returns below).
"""
from __future__ import annotations
import re
import struct
from dataclasses import dataclass

LOAD_VA = 0x400000
HDR = 0x78  # 64-byte ELF header + 56-byte program header

# ---------- tokens ----------
TOKEN_RE = re.compile(r'''
  (?P<ws>\s+)
| (?P<comment>//[^\n]*|/\*.*?\*/)
| (?P<num>0[xX][0-9a-fA-F]+|\d+)
| (?P<id>[A-Za-z_]\w*)
| (?P<op><<|>>|<=|>=|==|!=|&&|\|\||\+=|-=|\*=|/=|%=|\+\+|--)
| (?P<ch>'(?:\\.|[^'\\])')
| (?P<punct>[{}()\[\];,+\-*/%<>=!~&|^:?])
''', re.X | re.S)
KEYWORDS = {'int','char','long','short','void','unsigned','signed','const','static','if','else','while','for','return'}

@dataclass
class Tok:
    kind: str
    val: str
    pos: int

def lex(src):
    out=[]; i=0
    while i < len(src):
        m=TOKEN_RE.match(src,i)
        if not m: raise SyntaxError(f'bad char at {i}: {src[i]!r}')
        i=m.end(); k=m.lastgroup; v=m.group()
        if k in ('ws','comment'): continue
        if k=='id' and v in KEYWORDS: k='kw'
        out.append(Tok(k,v,m.start()))
    out.append(Tok('eof','',len(src)))
    return out

# ---------- AST ----------
# tuples: ('num',v) ('var',name) ('un',op,e) ('bin',op,a,b) ('assign',op,lhs,rhs)
#          ('call',name,args) ('index',base,idx) ('deref',e) ('addr',e)

class Parser:
    def __init__(self, toks):
        self.t=toks; self.i=0
    def peek(self,k=0): return self.t[self.i+k]
    def atkw(self,w): return self.peek().kind=='kw' and self.peek().val==w
    def at(self,val=None,kind=None):
        t=self.peek()
        return (t.val==val if val is not None else True) and (t.kind==kind if kind is not None else True)
    def eat(self,val=None,kind=None):
        t=self.peek()
        if val is not None and t.val!=val: raise SyntaxError(f'expected {val!r} got {t!r}')
        if kind is not None and t.kind!=kind: raise SyntaxError(f'expected {kind} got {t!r}')
        self.i+=1; return t
    def maybe(self,val):
        if self.at(val): self.i+=1; return True
        return False

    def program(self):
        funcs=[]
        while not self.at(kind='eof'):
            funcs.append(self.func())
        return funcs

    def type_tokens(self):
        # returns (base, pointer_count, is_array?) — we only distinguish pointer vs int here
        seen=False
        while self.peek().kind=='kw' and self.peek().val in {'int','char','long','short','void','unsigned','signed','const','static'}:
            self.i+=1; seen=True
        ptr=0
        while self.at('*'):
            self.i+=1; ptr+=1
        if not seen: raise SyntaxError(f'expected type at {self.peek()}')
        return ptr

    def func(self):
        self.type_tokens()
        name=self.eat(kind='id').val
        self.eat('(')
        params=[]
        if not self.at(')'):
            while True:
                pptr=self.type_tokens()
                pname=self.eat(kind='id').val
                params.append((pname, pptr))
                if not self.maybe(','): break
        self.eat(')')
        body=self.block()
        return (name, params, body)

    def block(self):
        self.eat('{')
        stmts=[]
        while not self.at('}'):
            stmts.append(self.stmt())
        self.eat('}')
        return ('block', stmts)

    def stmt(self):
        if self.at('{'):
            return self.block()
        if self.atkw('int') or self.atkw('char') or self.atkw('long') or self.atkw('short') or self.atkw('unsigned') or self.atkw('signed') or self.atkw('void'):
            return self.decl()
        if self.atkw('if'):
            self.i+=1; self.eat('('); c=self.expr(); self.eat(')'); th=self.stmt()
            el=None
            if self.atkw('else'):
                self.i+=1; el=self.stmt()
            return ('if',c,th,el)
        if self.atkw('while'):
            self.i+=1; self.eat('('); c=self.expr(); self.eat(')'); body=self.stmt()
            return ('while',c,body)
        if self.atkw('for'):
            self.i+=1; self.eat('(')
            init=None
            if not self.at(';'):
                if self.peek().kind=='kw' and self.peek().val in {'int','char','long','short','unsigned','signed','void'}:
                    init=self.decl(expect_semi=False)
                else:
                    init=('expr',self.expr())
            self.eat(';')
            cond=None if self.at(';') else self.expr()
            self.eat(';')
            post=None if self.at(')') else self.expr()
            self.eat(')')
            body=self.stmt()
            return ('for',init,cond,post,body)
        if self.atkw('return'):
            self.i+=1
            e=None if self.at(';') else self.expr()
            self.eat(';')
            return ('return',e)
        if self.maybe(';'):
            return ('block',[])
        e=self.expr(); self.eat(';')
        return ('expr',e)

    def decl(self, expect_semi=True):
        base_ptr=self.type_tokens()
        items=[]
        while True:
            p=base_ptr
            while self.maybe('*'): p+=1
            name=self.eat(kind='id').val
            arr=None
            if self.maybe('['):
                arr=int(self.eat(kind='num').val,0); self.eat(']')
            init=None
            if self.maybe('='):
                init=self.expr()
            items.append((name,p,arr,init))
            if not self.maybe(','): break
        if expect_semi: self.eat(';')
        return ('decl',items)

    # precedence climbing
    PREC = {'=':1,'||':2,'&&':3,'|':4,'^':5,'&':6,'==':7,'!=':7,'<':8,'<=':8,'>':8,'>=':8,'<<':9,'>>':9,'+':10,'-':10,'*':11,'/':11,'%':11}
    ASSIGN_OPS={'=','+=','-=','*=','/=','%='}

    def expr(self, minp=0):
        left=self.unary()
        while True:
            t=self.peek()
            if t.kind not in ('op','punct') or t.val not in self.PREC: break
            op=t.val; p=self.PREC[op]
            if p < minp: break
            self.i+=1
            right=self.expr(p if op in self.ASSIGN_OPS else p+1)
            if op in self.ASSIGN_OPS:
                left=('assign',op,left,right)
            else:
                left=('bin',op,left,right)
        return left

    def unary(self):
        t=self.peek()
        if t.val in ('-','!','~','&','*'):
            self.i+=1
            e=self.unary()
            if t.val=='*': return ('deref',e)
            if t.val=='&': return ('addr',e)
            return ('un','%s'%t.val,e)
        if t.val in ('++','--'):
            self.i+=1
            e=self.unary()
            return ('bin', t.val, e, ('num',1))  # prefix approx
        return self.postfix()

    def postfix(self):
        e=self.primary()
        while True:
            if self.maybe('('):
                if e[0]!='var': raise SyntaxError('bad call target')
                args=[]
                if not self.at(')'):
                    while True:
                        args.append(self.expr())
                        if not self.maybe(','): break
                self.eat(')')
                e=('call',e[1],args)
            elif self.maybe('['):
                idx=self.expr(); self.eat(']')
                e=('index',e,idx)
            elif self.at('++') or self.at('--'):
                op=self.eat(kind='op').val
                e=('bin', op, e, ('num',1))
            else:
                break
        return e

    def primary(self):
        t=self.peek()
        if t.kind=='num':
            self.i+=1; return ('num',int(t.val,0))
        if t.kind=='ch':
            self.i+=1; s=t.val[1:-1]
            if s.startswith('\\'):
                mp={'n':10,'t':9,'r':13,'0':0,'\\':92,"'":39,'"':34}
                v=mp.get(s[1], ord(s[1]))
            else: v=ord(s)
            return ('num',v)
        if t.kind=='id':
            self.i+=1; return ('var',t.val)
        if self.maybe('('):
            e=self.expr(); self.eat(')'); return e
        raise SyntaxError(f'unexpected token {t!r}')

# ---------- codegen ----------
class Asm:
    def __init__(self): self.b=bytearray()
    def e(self,*xs):
        for x in xs:
            if isinstance(x,int): self.b.append(x&0xff)
            else: self.b += bytes.fromhex(x) if isinstance(x,str) else bytes(x)
    def imm64(self,v): self.e('48b8'); self.b += struct.pack('<q', v if v < (1<<63) else v-(1<<64))
    def imm32(self,v): self.b += struct.pack('<i', v)
    def jcc(self,cc):
        self.e('0f',cc); pos=len(self.b); self.imm32(0); return pos
    def jmp(self):
        self.e('e9'); pos=len(self.b); self.imm32(0); return pos
    def call(self,name):
        self.e('e8'); pos=len(self.b); self.imm32(0); return (pos,name)
    def patch_rel32(self,pos,target):
        rel=target-(pos+4)
        self.b[pos:pos+4]=struct.pack('<i',rel)
    def patch_jmp(self,pos,target): self.patch_rel32(pos,target)
    def fix_jmp(self,pos):
        self.patch_rel32(pos,len(self.b))

CC={'==':'94','!=':'95','<':'9c','<=':'9e','>':'9f','>=':'9d'}
BIN={'+':'4801c8','-':'4829c8','&':'4821c8','|':'4809c8','^':'4831c8','*':'480fafc1'}
SHIFT={'<<':'48d3e0','>>':'48d3f8'}

@dataclass
class Var:
    off: int      # positive offset below rbp -> address rbp-off
    kind: str     # 'int' | 'ptr' | 'array'
    size: int = 8 # bytes for arrays

class FuncGen:
    def __init__(self, name, params, body, funcs):
        self.name=name; self.params=params; self.body=body; self.funcs=funcs
        self.a=Asm(); self.used=0; self.vars={}; self.calls=[]
        self.arg_regs=['rcx','rdx','r8','r9']
        self.param_slots=[]
    def alloc(self,size=8):
        self.used += size
        return self.used
    def mov_rax_imm(self,v): self.a.imm64(v & ((1<<64)-1))
    def mov_rax_mem(self,disp):
        d=-disp
        if -128<=d<=127: self.a.e('488b45'); self.a.e(d&0xff)
        else: self.a.e('488b85'); self.a.imm32(d)
    def mov_mem_rax(self,disp):
        d=-disp
        if -128<=d<=127: self.a.e('488945'); self.a.e(d&0xff)
        else: self.a.e('488985'); self.a.imm32(d)
    def lea_rax(self,disp):
        d=-disp
        if -128<=d<=127: self.a.e('488d45'); self.a.e(d&0xff)
        else: self.a.e('488d85'); self.a.imm32(d)
    def push_rax(self): self.a.e('50')
    def pop_rcx(self): self.a.e('59')
    def pop_rax(self): self.a.e('58')
    def pop_reg(self,reg): self.a.e({'rax':'58','rcx':'59','rdx':'5a','r8':'4158','r9':'4159'}[reg])

    def var(self,name):
        if name not in self.vars: raise KeyError(f'unknown var {name}')
        return self.vars[name]

    def gen_addr(self,node):
        k=node[0]
        if k=='var':
            v=self.var(node[1]); self.lea_rax(v.off); return v
        if k=='deref':
            self.gen_expr(node[1]); return Var(0,'ptr')
        if k=='index':
            base,idx=node[1],node[2]
            # base address / pointer value
            if base[0]=='var':
                v=self.var(base[1])
                if v.kind=='array': self.lea_rax(v.off)
                else: self.mov_rax_mem(v.off)
            else:
                self.gen_expr(base)
            self.push_rax()
            self.gen_expr(idx)
            self.pop_rcx()   # base
            self.a.e('48c1e003')  # shl rax, 3
            self.a.e('4801c8')    # add rax, rcx
            return Var(0,'ptr')
        raise SyntaxError(f'not an lvalue: {node}')

    def type_of(self,node):
        k=node[0]
        if k=='num': return 'int'
        if k=='var':
            v=self.var(node[1]); return 'int' if v.kind=='int' else 'ptr'
        if k=='addr': return 'ptr'
        if k=='deref': return 'int'
        if k=='index': return 'int'
        if k=='call': return 'int'
        if k=='assign': return self.type_of(node[3])
        if k=='un': return 'int'
        if k=='bin':
            op=node[1]
            if op in ('==','!=','<','<=','>','>=','&&','||'): return 'int'
            if op in ('+','-'):
                lt=self.type_of(node[2]); rt=self.type_of(node[3])
                return 'ptr' if (lt=='ptr' or rt=='ptr') else 'int'
            return 'int'
        return 'int'

    def gen_expr(self,node):
        k=node[0]
        if k=='num':
            self.mov_rax_imm(node[1]); return
        if k=='var':
            v=self.var(node[1])
            if v.kind=='array': self.lea_rax(v.off)
            else: self.mov_rax_mem(v.off)
            return
        if k=='addr':
            self.gen_addr(node[1]); return
        if k=='deref':
            self.gen_expr(node[1]); self.a.e('488b00'); return
        if k=='index':
            self.gen_addr(node); self.a.e('488b00'); return
        if k=='un':
            op=node[1]; self.gen_expr(node[2])
            if op=='-': self.a.e('48f7d8')
            elif op=='~': self.a.e('48f7d0')
            elif op=='!': self.a.e('4885c0','0f94c0','0fb6c0')
            else: raise SyntaxError(f'unary {op}')
            return
        if k=='assign':
            op,lhs,rhs=node[1],node[2],node[3]
            if op!='=': raise NotImplementedError(f'compound {op}')
            self.gen_expr(rhs); self.push_rax()
            self.gen_addr(lhs); self.a.e('4889c1')  # mov rcx, rax (addr)
            self.pop_rax()                           # value
            self.a.e('488901')                       # mov [rcx], rax
            return
        if k=='call':
            name,args=node[1],node[2]
            if len(args)>4: raise NotImplementedError('>4 args')
            for arg in args:
                self.gen_expr(arg); self.push_rax()
            for reg in reversed(self.arg_regs[:len(args)]):
                self.pop_reg(reg)
            pos=self.a.call(name)
            self.calls.append(pos)
            return
        if k=='bin':
            op, left, right = node[1], node[2], node[3]
            # pointer arithmetic `ptr + int` / `ptr - int`: scale by 8
            if op in ('+','-') and self.type_of(left)=='ptr' and self.type_of(right)=='int':
                self.gen_expr(left); self.push_rax()
                self.gen_expr(right); self.a.e('48c1e003')  # *8
                self.a.e('4889c1'); self.pop_rax()
                self.a.e(BIN[op]); return
            # short-circuit for && || is omitted: both sides are evaluated (snippets are side-effect free)
            self.gen_expr(left); self.push_rax()
            self.gen_expr(right); self.a.e('4889c1'); self.pop_rax()
            if op in CC:
                self.a.e('4839c8'); self.a.e('0f'+CC[op]+'c0'); self.a.e('0fb6c0'); return
            if op in BIN:
                self.a.e(BIN[op]); return
            if op in SHIFT:
                self.a.e(SHIFT[op]); return
            if op in ('/','%'):
                self.a.e('4899','48f7f9')
                if op=='%': self.a.e('4889d0')
                return
            if op in ('&&','||'):
                # normalize both sides first would be better; assume 0/1 already
                self.a.e('4809c8' if op=='||' else '4821c8')
                self.a.e('4885c0','0f95c0','0fb6c0')
                return
            raise NotImplementedError(op)
        raise SyntaxError(f'bad expr {node}')

    def gen_stmt(self,st):
        k=st[0]
        if k=='block':
            for s in st[1]: self.gen_stmt(s)
            return
        if k=='decl':
            for name,p,arr,init in st[1]:
                if arr is not None:
                    off=self.alloc(8*arr)
                    self.vars[name]=Var(off,'array',8*arr)
                else:
                    off=self.alloc(8)
                    self.vars[name]=Var(off,'ptr' if p else 'int')
                    if init is not None:
                        self.gen_expr(init); self.mov_mem_rax(off)
            return
        if k=='expr':
            self.gen_expr(st[1]); return
        if k=='return':
            if st[1] is None: self.a.e('31c0')
            else: self.gen_expr(st[1])
            self.a.e('c9c3'); return
        if k=='if':
            c,th,el=st[1],st[2],st[3]
            self.gen_expr(c)
            self.a.e('4885c0')
            jz=self.a.jcc('84')
            self.gen_stmt(th)
            if el is not None:
                jend=self.a.jmp()
                self.a.patch_rel32(jz,len(self.a.b))
                self.gen_stmt(el)
                self.a.patch_rel32(jend,len(self.a.b))
            else:
                self.a.patch_rel32(jz,len(self.a.b))
            return
        if k=='while':
            c,body=st[1],st[2]
            start=len(self.a.b)
            self.gen_expr(c); self.a.e('4885c0'); jz=self.a.jcc('84')
            self.gen_stmt(body)
            jmp=self.a.jmp(); self.a.patch_rel32(jmp,start)
            self.a.patch_rel32(jz,len(self.a.b))
            return
        if k=='for':
            init,c,post,body=st[1],st[2],st[3],st[4]
            if init is not None:
                if init[0]=='expr': self.gen_expr(init[1])
                else: self.gen_stmt(init)
            start=len(self.a.b)
            if c is not None:
                self.gen_expr(c); self.a.e('4885c0'); jz=self.a.jcc('84')
            else:
                jz=None
            self.gen_stmt(body)
            if post is not None: self.gen_expr(post)
            jmp=self.a.jmp(); self.a.patch_rel32(jmp,start)
            if jz is not None: self.a.patch_rel32(jz,len(self.a.b))
            return
        raise SyntaxError(f'bad stmt {st}')

    def compile(self):
        for i,(pname,ptr) in enumerate(self.params):
            off=self.alloc(8)
            self.vars[pname]=Var(off,'ptr' if ptr else 'int')
            self.param_slots.append((self.arg_regs[i],off))
        self.gen_stmt(self.body)
        self.a.e('31c0','c9c3')
        # patch internal branches were patched relative to body buffer already (prelude insertion shifts all equally)
        frame=(self.used+15)&~15
        pre=Asm()
        pre.e('55','4889e5','4881ec'); pre.imm32(frame)
        for reg,off in self.param_slots:
            # store reg to [rbp-off]
            d=-off
            rm={'rcx':('48','4d'),'rdx':('48','55'),'r8':('4c','45'),'r9':('4c','4d')}[reg]
            if -128<=d<=127: pre.e(rm[0]+'89'+rm[1]); pre.e(d&0xff)
            else:
                modrm={'rcx':'8d','rdx':'95','r8':'85','r9':'8d'}[reg]
                pre.e(rm[0]+'89'+modrm); pre.imm32(d)
        body=bytes(self.a.b)
        pre_len=len(pre.b)
        return bytes(pre.b)+body, [(pre_len+site,name) for site,name in self.calls]

def build_elf(src):
    funcs=Parser(lex(src)).program()
    if not funcs: raise ValueError('no functions')
    compiled=[]
    for name,params,body in funcs:
        fg=FuncGen(name,params,body,{n for n,_,_ in funcs})
        code,calls=fg.compile()
        compiled.append((name,code,calls))
    # layout functions in source order
    offsets={}; total=0
    for name,code,calls in compiled:
        offsets[name]=total; total+=len(code)
    buf=bytearray(total)
    for name,code,calls in compiled:
        base=offsets[name]; buf[base:base+len(code)]=code
        for site,target in calls:
            if target not in offsets: raise KeyError(f'undefined function {target}')
            abs_site=base+site
            rel=offsets[target]-(abs_site+4)
            buf[abs_site:abs_site+4]=struct.pack('<i',rel)
    entry=LOAD_VA+HDR+offsets[funcs[0][0]]
    filesz=HDR+len(buf)
    hdr=bytearray()
    hdr += b'\x7fELF' + bytes([2,1,1,0]) + bytes(8)
    hdr += struct.pack('<HHIQQQIHHHHHH', 2, 62, 1, entry, 64, 0, 0, 64, 56, 1, 64, 0, 0)
    assert len(hdr)==64
    hdr += struct.pack('<IIQQQQQQ', 1, 7, 0, LOAD_VA, LOAD_VA, filesz, filesz, 0x1000)
    assert len(hdr)==HDR
    return bytes(hdr)+bytes(buf), {name: LOAD_VA+HDR+offsets[name] for name,_,_ in compiled}


# Ground-truth snippets. `probes` and `returns` are source-level expectations;
# the binary is also emulated independently as the final oracle.
CORPUS = {
    "branch": {
        "source": "int f(int x) { if (x == 42) return 1; return 0; }",
        "entry": "f",
        "probes": {0: 0, 41: 0, 42: 1, 43: 0},
        "returns": [0, 1],
    },
    "loop": {
        "source": "int f(int n) { int s; s = 0; while (n > 0) { s = s + n; n = n - 1; } return s; }",
        "entry": "f",
        "probes": {0: 0, 1: 1, 2: 3, 3: 6, 5: 15},
        "returns": [3, 6],
    },
    "pointer_array": {
        "source": "int f(int x) { int a[4]; a[2] = x + 1; return *(&a[2]); }",
        "entry": "f",
        "probes": {0: 1, 41: 42, 42: 43},
        "returns": [43],
    },
    "dyn_array": {
        "source": "int f(int x) { int a[4]; a[0]=10; a[1]=20; a[2]=30; a[3]=40; int i; i=x&3; return a[i]; }",
        "entry": "f",
        "probes": {0: 10, 1: 20, 2: 30, 3: 40},
        "returns": [10, 20, 30, 40],
    },
    "ptr_slot": {
        "source": "int f(int x) { int a; int *p; p=&a; *p = x+1; return a; }",
        "entry": "f",
        "probes": {0: 1, 41: 42, 42: 43, 43: 44},
        "returns": [42, 43],
    },
    "ptr_dyn": {
        "source": "int f(int x) { int a[4]; a[0]=10; a[1]=20; a[2]=30; a[3]=40; int i; int *p; p=&a[0]; i=x&3; return *(p+i); }",
        "entry": "f",
        "probes": {0: 10, 1: 20, 2: 30, 3: 40},
        "returns": [10, 20, 30, 40],
    },
    "call": {
        "source": "int f(int x) { return g(x) + 1; } int g(int x) { return x * 2; }",
        "entry": "f",
        "probes": {0: 1, 5: 11, 42: 85},
        "returns": [85],
        "helpers": ["g"],
    },
}


def build_snippet(name):
    """Return (elf_bytes, {func: va}, metadata) for a named corpus snippet."""
    if name not in CORPUS:
        raise KeyError(f"unknown corpus snippet: {name}")
    meta = CORPUS[name]
    elf, addrs = build_elf(meta["source"])
    return elf, addrs, meta


def main(argv=None):
    import argparse
    import hashlib
    import json
    from pathlib import Path

    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--out", default="corpus", help="output directory")
    args = ap.parse_args(argv)
    out = Path(args.out)
    out.mkdir(parents=True, exist_ok=True)
    manifest = {}
    for name in CORPUS:
        elf, addrs, meta = build_snippet(name)
        path = out / f"{name}.elf"
        path.write_bytes(elf)
        manifest[name] = {
            "file": path.name,
            "sha256": hashlib.sha256(elf).hexdigest(),
            "source": meta["source"],
            "entry": meta["entry"],
            "functions": addrs,
            "probes": {str(k): v for k, v in meta["probes"].items()},
            "returns": meta["returns"],
        }
        print(f"{name}: {len(elf)} bytes entry={addrs[meta['entry']]:#x} -> {path}")
    (out / "manifest.json").write_text(json.dumps(manifest, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
