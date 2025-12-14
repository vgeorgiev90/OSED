import argparse


def Parser():
    parser = argparse.ArgumentParser()
    parser.add_argument("-s", "--start", nargs=1, type=lambda x: int(x, 0), help="Start address")
    parser.add_argument("-d", "--destination", nargs=1, type=lambda x: int(x, 0), help="Destination address")
    return parser


def encode_jump(instr_addr, dest_addr, conditional=False):
    """
    Encode a jump instruction in x86.
    Returns bytes and a string describing the jump type.
    
    instr_addr: address of the jump instruction
    dest_addr: target address to jump to
    conditional: True if jump is conditional (e.g., jz, jne)
    """
    # Assume short conditional opcode = 0x7E (arbitrary example for jle)
    # Near conditional opcode = 0x0F 0x8E (jle rel32)
    # Unconditional short: 0xEB, unconditional near: 0xE9
    if conditional:
        short_opcode = 0x7E
        near_opcode = b'\x0F\x8E'
    else:
        short_opcode = 0xEB
        near_opcode = b'\xE9'

    # Short jump candidate
    instr_len_short = 2  # opcode + 1-byte rel
    rel8 = dest_addr - (instr_addr + instr_len_short)
    
    if -128 <= rel8 <= 127:
        # short jump
        return bytes([short_opcode, rel8 & 0xFF]), 'Short Jump'
    else:
        # near jump
        instr_len_near = 5 if not conditional else 6
        rel32 = dest_addr - (instr_addr + instr_len_near)
        return near_opcode + rel32.to_bytes(4, 'little', signed=True), 'Near Jump'



parser = Parser()
args = parser.parse_args()

if args.start and args.destination:
    bytes_out, jtype = encode_jump(int(args.start[0]), int(args.destination[0]))
    print(f"Jump type: {jtype}\nInstruction bytes:\n{bytes_out.hex()}")
else:
    parser.print_help()