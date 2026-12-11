"""Create reproducible toy challenges; no external packages needed."""
import base64
from pathlib import Path
root=Path(__file__).parent
root.joinpath('layered.txt').write_text(base64.b64encode(base64.b64encode(b'flag{follow_the_layers}')).decode()+'\n')
root.joinpath('xor.txt').write_text(bytes(c^42 for c in b'flag{xor_key_2a}').hex()+'\n')
root.joinpath('sample.bin').write_bytes(b'CTF-DEMO\x00'+base64.b64encode(b'flag{hidden_in_a_string}')+b'\x00')
root.joinpath('reverse_demo.c').write_text('#include <stdio.h>\n#include <string.h>\nint main(int argc,char **argv) {\n if(argc==2 && strcmp(argv[1],"jashper-ctf")==0) puts("flag{inspect_the_comparison}");\n else puts("Try again");\n return 0;\n}\n')
print('Created layered.txt, xor.txt, sample.bin, reverse_demo.c')
