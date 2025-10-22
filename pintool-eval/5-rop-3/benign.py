#!/usr/bin/env python3
from util import *

path = './5-rop-3'

p = P(path, env={})
p.sendline(b'asdfasdfasdf')
p.normal()
