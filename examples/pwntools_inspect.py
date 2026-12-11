"""Static ELF information only. Requires pwntools.
Usage: python examples/pwntools_inspect.py ./challenge
"""
import argparse
from pwn import ELF
parser=argparse.ArgumentParser();parser.add_argument('binary');args=parser.parse_args()
elf=ELF(args.binary,checksec=False)
print(elf.checksec())
print('Main:',hex(elf.symbols['main']) if 'main' in elf.symbols else 'not exported')
print('Imports:',', '.join(elf.got))
