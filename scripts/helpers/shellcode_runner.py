import ctypes
import struct
from keystone import Ks, KS_ARCH_X86, KS_MODE_32
import argparse, subprocess, os, platform
import re


DEBUG = False

def Parser():
    parser = argparse.ArgumentParser()
    parser.add_argument("-f", "--file", nargs=1, help="Shellcode file")
    parser.add_argument("-d", "--debug", action="store_true", help="Attach debugger")
    return parser

def strip_semicolon_comments(asm_text):
    # remove ;... until end-of-line (works for inline or whole-line ';' comments)
    return re.sub(r';.*', '', asm_text)


def main(file: str = "shellcode.txt"):
    print("platform.architecture():", platform.architecture())
    print("[+] Reading the shellcode")
    with open(file, encoding="utf-8") as f:
        data = f.read()

    asm_code = strip_semicolon_comments(data.strip())

    # Assemble shellcode
    ks = Ks(KS_ARCH_X86, KS_MODE_32)
    encoding, _ = ks.asm(asm_code)
    shellcode = bytearray(encoding)

    print(f"[+] Shellcode ({len(shellcode)} bytes): " +
        ''.join(f"\\x{b:02x}" for b in shellcode))

    if DEBUG:
        print("Attaching debugger to " + str(os.getpid()));
        subprocess.Popen(["WinDbgX", "/g","/p", str(os.getpid())], shell=True)
        input("Press any key to continue...")

    # Allocate executable memory
    size = len(shellcode)
    kernel32 = ctypes.windll.kernel32
    kernel32.VirtualAlloc.restype = ctypes.c_void_p
    space = kernel32.VirtualAlloc(None, size, 0x3000, 0x40)  # MEM_COMMIT|MEM_RESERVE, PAGE_EXECUTE_READWRITE
    if not space:
        raise OSError("VirtualAlloc failed")
    print(f"[+] Allocated executable memory at: 0x{space:x}")

    # Copy shellcode into memory
    buff = (ctypes.c_char * size).from_buffer_copy(shellcode)
    kernel32.RtlMoveMemory.argtypes = (ctypes.c_void_p, ctypes.c_void_p, ctypes.c_size_t)
    kernel32.RtlMoveMemory(space, buff, size)
    print(f"[+] Copied shellcode into memory")

    # Create a new thread to run shellcode
    thread_id = ctypes.c_uint32(0)
    kernel32.CreateThread.argtypes = (
        ctypes.c_void_p, ctypes.c_size_t, ctypes.c_void_p,
        ctypes.c_void_p, ctypes.c_uint32, ctypes.POINTER(ctypes.c_uint32)
    )
    handle = kernel32.CreateThread(
        None, 0, ctypes.c_void_p(space), None, 0, ctypes.byref(thread_id)
    )
    if not handle:
        raise OSError("CreateThread failed")
    print(f"[+] Thread handle: 0x{handle:x}, ID: {thread_id.value}")

    # Wait for shellcode to finish
    kernel32.WaitForSingleObject(handle, -1)
    print("[+] Shellcode execution finished (or stopped at INT3)")


parser = Parser()
args = parser.parse_args()

if args.debug:
    DEBUG = True

if args.file:
    main(args.file[0])
else:
    main()
