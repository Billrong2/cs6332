#!/usr/bin/env bash
make -e obj-intel64/part0.so
pin -t obj-intel64/part0.so -- ls
cat part0.out