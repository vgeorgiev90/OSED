from keystone import Ks, KS_ARCH_X86, KS_MODE_32, KsError
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from colorama import Style, Fore, init
import argparse, platform, sys, re





def Parser():
    parser = argparse.ArgumentParser()
    parser.add_argument("-f", "--file", nargs=1, help="Assembly file to be compiled")
    parser.add_argument("-b", "--bad-bytes", nargs='+', type=lambda s: [int(x, 0) for x in s.split(',') if x != ''], help="Comma separated bad chars")
    parser.add_argument("-d", "--disassemble", nargs=1, help='Disassemble bytecode')
    return parser



class GenerateShellcode():

    def __init__(self, **kwargs):
        ## Colorama init
        init()

        self.ANSI_ESCAPE = re.compile(r"\x1b\[[0-9;]*m")

        if kwargs.get('file'):
            file = kwargs.get('file')
            print(f"[+] Reading assembly code from: {Fore.BLUE}{file}{Style.RESET_ALL}")
            with open(file, encoding="utf-8") as f:
                data = f.read()
            self.asm_code = self.strip_semicolon_comments(data.strip())

        elif kwargs.get('bytecode'):
            bytecode_str = kwargs.get('bytecode')
            self.bytecode = bytes.fromhex(bytecode_str.replace("\\x", ""))

        self.bad_bytes = kwargs.get('bad_bytes', [0x00])


    def visible_len(self, s: str) -> int:
        """Return the printable length of a string without ANSI escape codes."""
        return len(self.ANSI_ESCAPE.sub("", s))


    def pad_ansi(self, s: str, width: int) -> str:
        """Pad a colored string to a visible width."""
        pad = width - self.visible_len(s)
        if pad > 0:
            return s + " " * pad
        return s


    def assemble(self):
        print("[+] Assembling shellcode")
        try:
            ks = Ks(KS_ARCH_X86, KS_MODE_32)
            encoding, _ = ks.asm(self.asm_code)

            self.bytecode = bytearray(encoding)
            self.shellcode = []

            has_bad = False

            print("[+] Checking for bad bytes")
            for b in self.bytecode:
                if b in self.bad_bytes:
                    has_bad = True
                    self.shellcode.append(f"{Fore.RED}\\x{b:02x}{Style.RESET_ALL}")
                else:
                    self.shellcode.append(f"\\x{b:02x}")
            
            if has_bad:
                print("[!] Bad bytes detected, printing dissasembly\n")
                self.disassemble()
            else:
                print(f"[+] No bad bytes detected\n[+] Shellcode ({Fore.BLUE}{len(self.shellcode)}{Style.RESET_ALL} bytes):\n")
                print("".join(self.shellcode))

        except KsError as e:
            print(f"[!] Error code: {Fore.RED}{e.errno}{Style.RESET_ALL}")
            print(f"[!] Error at statement index: {Fore.RED}{e.stat_count}{Style.RESET_ALL}")
            sys.exit(0)            


    def disassemble(self):
        md = Cs(CS_ARCH_X86, CS_MODE_32)
        
        for ins in md.disasm(self.bytecode, 0x00):
            # Highlight individual bytes in the instruction
            byte_str_list = []
            for b in ins.bytes:
                if b in self.bad_bytes:
                    byte_str_list.append(f"{Fore.RED}{b:02x}{Style.RESET_ALL}")
                else:
                    byte_str_list.append(f"{Fore.GREEN}{b:02x}{Style.RESET_ALL}")

            byte_str = " ".join(byte_str_list)
            padded = self.pad_ansi(byte_str, 18)
            print(f"{Fore.YELLOW}0x{ins.address:<4x}{Style.RESET_ALL} {padded}  {Fore.CYAN}{ins.mnemonic} {ins.op_str}{Style.RESET_ALL}")


    def strip_semicolon_comments(self, asm_text):
        # remove ;... until end-of-line (works for inline or whole-line ';' comments)
        return re.sub(r';.*', '', asm_text)    




if __name__ == '__main__':
    parser = Parser()
    args = parser.parse_args()

    if args.bad_bytes:
        bad_bytes = args.bad_bytes[0]
    else:
        bad_bytes = [ 0x00 ]

    if args.file:
        gs = GenerateShellcode(file=args.file[0], bad_bytes=bad_bytes)
        gs.assemble()
    elif args.disassemble:
        gs = GenerateShellcode(bytecode=args.disassemble[0], bad_bytes=bad_bytes)
        gs.disassemble()

    else:
        parser.print_help()