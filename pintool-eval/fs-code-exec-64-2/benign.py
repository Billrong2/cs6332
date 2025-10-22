#!/usr/bin/env python3
from util import *

path = './fs-code-exec-64-2'
p = P(path)

p.sendlineafter(b'Please type your name first:', b'hi')
p.sendlineafter(b'Please type your affiliation:', b'bye')


p.normal()

