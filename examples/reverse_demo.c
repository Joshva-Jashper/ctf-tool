#include <stdio.h>
#include <string.h>
int main(int argc,char **argv) {
 if(argc==2 && strcmp(argv[1],"jashper-ctf")==0) puts("flag{inspect_the_comparison}");
 else puts("Try again");
 return 0;
}
