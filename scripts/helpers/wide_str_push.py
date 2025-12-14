import argparse

def Parser():
    parser = argparse.ArgumentParser()
    parser.add_argument('-s', '--string', nargs=1, help='String')
    return parser


def prepare(word: str):
    print(f"[+] Preparing: '{word}' to be pushed to the stack as a wide string")
    str_bytes = [ord(c) for c in reversed(word)]

    # If odd length, handle the last (leftover) byte first
    if len(str_bytes) % 2 == 1:
        last = str_bytes[0]           # first in reversed list = last original char
        # safely print whatever special handling you need
        print(f"xor ecx, ecx")
        print(f"mov cl, 0x{last:02x}")
        # then remove it so only even count remains
        str_bytes = str_bytes[1:]
    else:
        ## Null terminator
        print(f"xor ecx, ecx")
        print(f"push ecx")
    for i in range(0, len(str_bytes), 2):
        b1 = str_bytes[i]
        b2 = str_bytes[i+1]
        print("")
        print(f"mov ecx, 0x41{b1+1:02x}41{b2+1:02x}")
        print(f"sub ecx, 0x41014101")
        print(f"push ecx")

parser = Parser()
args = parser.parse_args()


if args.string:
    prepare(args.string[0])
else:
    parser.print_help()