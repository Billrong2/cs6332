#!/usr/bin/env python3
from util import *

path = './fs-code-exec-64-1'
p = P(path)

p.sendlineafter(b'Please type your name first:', b'hii')
p.sendlineafter(b'How many bytes do you want to write (N, in decimal, max 128 bytes)?', b'0')
p.sendlineafter(b'What is the address that you want to write (A, in hexadexmial, e.g., 0xffffde01)?', b'0')

p.normal()

