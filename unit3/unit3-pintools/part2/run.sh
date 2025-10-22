#!/usr/bin/env bash
set -e
g++ -c part2.cpp -o part2.o
g++ -o part2 part2.o
echo "Built ./part2"
./part2 /home/xxr230000/unit3/4-rop-2/4-rop-2
./part2 /home/xxr230000/unit3/5-rop-3/5-rop-3
./part2 /home/xxr230000/unit3/6-aw0-64/6-aw0-64
./part2 /home/xxr230000/unit3/7-aw1-64/7-aw1-64
./part2 /home/xxr230000/unit3/8-fs-aw-64/8-fs-aw-64
./part2 /home/xxr230000/unit3/9-fs-pie-64/9-fs-pie-64