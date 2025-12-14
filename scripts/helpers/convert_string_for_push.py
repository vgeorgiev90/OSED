import argparse, platform



def Parser():
    parser = argparse.ArgumentParser()
    parser.add_argument("-s", "--string", nargs=1, help="String to prepare")
    return parser


def string_to_stack_push(s: str):
    # Pad string to multiple of 4 bytes
    arch = platform.architecture()
    size = 0
    if arch[0] == "64bit":
        print("[+] 64bit architecture detected, using 8 as size")
        size = 8
    elif arch[0] == "32bit":
        print("[+] 32bit architecture detected, using 4 as size")
        size = 4

    print(f"[+] Splitting the string to equal parts of {size} chars")
    pad_char = "\x61"
    while len(s.strip()) % size != 0:
        print(f"\tpart not multiple of {size}, padding with char: 0x61 (a)")
        s += "\x61"

    chunks = [s.strip()[i:i+size] for i in range(0, len(s), size)]

    parts = {}
    for chunk in reversed(chunks):  # reverse order for stack pushing
        # Reverse bytes for little-endian representation
        val = chunk[::-1].encode("latin1").hex()
        parts[chunk] = "0x" + val

    print("\n[+] Stack push sequence\n")
    i = 1
    for (k,v) in parts.items():
        print(f"\t[{i}] {k} = \"push {v}\"")
        i += 1
    print(f"\n[+] Total: {len(parts)} {'D' if size == 4 else 'Q'}WORDs")

    sp_reg = "esp" if size == 4 else "rsp"
    print(f"[+] To clear the stack, you can use:\n\n\"add {sp_reg}, {hex(len(parts) * size)}\"\n")
    print(f"[+] If you push null terminators instead use:\n\n\"add {sp_reg}, {hex(len(parts) * size + size)}\"")
    print("")


parser = Parser()
args = parser.parse_args()

if args.string:
    string_to_stack_push(args.string[0])
else:
    parser.print_help()