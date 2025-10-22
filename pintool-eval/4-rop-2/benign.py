#!/usr/bin/env python3
from util import *

context.arch = 'x86-64'
path = './4-rop-2'

p = P(path, env={})
e = ELF(path)

p.sendline(b'asdfasdfasdf')

p.normal()
