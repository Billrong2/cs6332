#!/usr/bin/env python3
from pwn import *

context.log_level = 'error'

def interactive(p):
    try:
        p.sendline(b'cat flag; exit')
    except: pass
    print(p.clean(1))

def normal(p):
    p.wait()
    print(p.clean())
    ret = p.poll()
    print(f'exit code: {ret}')
    exit(ret)
process.normal = normal
process.interactive = interactive

def P(path, **kwargs):
    if ELF(path).arch != 'amd64':
        exit()
    if sys.argv[1:]:
        if not Path(sys.argv[1]).exists():
            print("couldn't find", sys.argv[1])
            exit(1)
        argv = ['/usr/local/pin/pin', '-t', sys.argv[1], '--', path]
    else:
        argv = [path]
    return process(argv, **kwargs)

