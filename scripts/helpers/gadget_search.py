#!/usr/bin/python

import subprocess, argparse
import re, sys, os, glob
from colorama import Style, Fore, init

## Colorama init
init()



INC_DEC_INCLUDE = False
ONLY_RET = True


def Parser():
    parent = argparse.ArgumentParser(add_help=False)
    parent.add_argument("-n", "--not-only-ret", action="store_true", help="Default is gadgets finishing on 'ret' (ignore call/jmp etc.)")


    parser = argparse.ArgumentParser(description="ROP Gadget search", epilog="END")
    subparsers = parser.add_subparsers(title="Subcommand parser", dest="subcommand", required=True)

    ## Parse RP++ file
    file_parser = subparsers.add_parser("parse", aliases=['parse-file'], parents=[parent], help="Parse RP++ generated file")
    file_parser.add_argument("-f", "--file", nargs=1, help="Output from RP++ stored in a file to parse", required=True)
    file_parser.add_argument("-e", "--extend-math", action="store_true", help="Extend math (add,sub) with inc/dec instructions as well")

    ## Search for gadget
    search_parser = subparsers.add_parser("search", aliases=['gadget-search'], parents=[parent], help="Search for a gadget trough parsed rop files")
    search_parser.add_argument("-q", "--query", nargs=1, help="Search based on regex input, eg. -s '.*mov eax.*'", required=True)
    search_parser.add_argument("-b", "--bad-bytes", nargs='+', type=lambda s: [int(x, 0) for x in s.split(',') if x != ''], help="Comma separated bad bytes for ROP addresses")


    return parser


def has_bad_bytes(addr_str, bad_bytes):
    s = str(addr_str).strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    # normalize to 8 hex chars (32-bit)
    s = s.zfill(8)
    b = bytes.fromhex(s)      # big-endian byte order (hex text)
    mem = b[::-1]             # little-endian memory layout

    # normalize forbidden to ints
    forb = set(int(x, 16) if isinstance(x, str) else int(x) for x in bad_bytes)
    return any(byte in forb for byte in mem)


class GadgetSearcher():

    def __init__(self, file = None):

        if file:
            self.output_dir = f"{os.path.dirname(os.path.realpath(__file__))}/rop_gadgets_{file.split(".")[0]}"
            self.base = f"{self.output_dir}/all-gadgets.txt"
            self.math_path = f"{self.output_dir}/math.txt"
            self.writers_path = f"{self.output_dir}/writers.txt"
            self.readers_path = f"{self.output_dir}/readers.txt"
            self.esp_related_path = f"{self.output_dir}/esp_related.txt"
            
            self.ensure_out_dir()

            print(f"[+] Converting file: {file}")
            try:
                subprocess.call(["dos2unix", "-n", file, self.base])
            except Exception as e:
                print(f"[!] Exception converting file: {e}")
                sys.exit()

            with open(self.base, 'r') as f:
                self.rops_data = f.read()

        ## Gadget regexes
        self.generic_read_gadget_pattern = r".*mov\s+[A-Za-z0-9]{3},\s+dword\s+\[[A-Za-z0-9]{3}\]\s.*"
        self.generic_write_gadget_pattern = r".*mov\s+dword\s\[[A-Za-z0-9]{3}\],\s+[A-Za-z0-9]{3}\s.*" 
        
        ## Basic math
        self.arithmetic_gadget_pattern = r".*\b(add|sub)\b\s[A-Za-z0-9]{3},\s+[A-Za-z0-9]{3}\s.*"
        self.negate_gadget_pattern = r".*neg\s+[A-Za-z0-9]{3}.*"
        self.inc_dec_pattern = r".*(inc|dec)\s+[a-z]{3}.*"

        ## ESP related
        self.push_esp = r".*push\s+esp.*"
        self.save_esp = r".*mov\s+[A-Za-z0-9]{3},\s+esp.*"
        self.lea_esp = r".*lea\s+[A-Za-z0-9]{3},\s*\[\s*esp(?:\s*[+\-]\s*0x?[0-9a-fA-F]+)?\s*\]\s.*"


    def ensure_out_dir(self):
        if not os.path.exists(self.output_dir):
            os.makedirs(self.output_dir)


    def filter_gadgets(self, gadget): 
        if not ONLY_RET:
            return True

        ## At the moment we dont want jmps and calls, only ret     
        instructions = [t.strip() for t in gadget.split(';') if t.strip()]
        if not instructions:
            return False

        # if the last token is an annotation like "(1 found)" or contains "found", remove it
        if re.search(r'found', instructions[-1], re.IGNORECASE):
            instructions.pop()
            if not instructions:
                return False

        last = instructions[-1]  # last meaningful token
        # match 'ret' or 'ret <imm>' etc., case-insensitive
        return bool(re.match(r'^\s*ret\b', last, re.IGNORECASE))


    def search_writer(self):
        f = open(self.writers_path, "a")
        print("[+] Searching for write gadgets")
        pattern = re.compile(self.generic_write_gadget_pattern, re.IGNORECASE)

        for m in pattern.finditer(self.rops_data):
            writer_gadget = m.group(0)
            if self.filter_gadgets(writer_gadget):
                f.write(f"{writer_gadget}\n")
        f.close()

     
    def search_arithm(self, search_all = False):
        f = open(self.math_path, "a")
        print("[+] Searching for arithmetic gadgets")
        pattern1 = re.compile(self.arithmetic_gadget_pattern, re.IGNORECASE)
        pattern2 = re.compile(self.negate_gadget_pattern, re.IGNORECASE)
        pattern3 = re.compile(self.inc_dec_pattern, re.IGNORECASE)

        f.write(f"\n{'-' * 50 + "BASIC MATH" + '-' * 50}\n\n")
        for m in pattern1.finditer(self.rops_data):
            math_gadget = m.group(0)
            if self.filter_gadgets(math_gadget):
                f.write(f"{math_gadget}\n") 
        
        f.write(f"\n{'-' * 50 + "NEGATE" + '-' * 50}\n\n")
        
        for m in pattern2.finditer(self.rops_data):
            math_gadget = m.group(0)
            if self.filter_gadgets(math_gadget):
                f.write(f"{math_gadget}\n")                

        if search_all:
            w = open(f"{self.output_path}/math_inc_dec.txt", "a")
            w.write(f"\n{'-' * 50 + "INC/DEC" + '-' * 50}\n\n")
        
            for m in pattern3.finditer(self.rops_data):
                math_gadget = m.group(0)
                if self.filter_gadgets(math_gadget):
                    f.write(f"{math_gadget}\n") 
            w.close()

        f.close()


    def search_reader(self):
        f = open(self.readers_path, "a")
        print("[+] Searching for read gadgets")
        pattern = re.compile(self.generic_read_gadget_pattern, re.IGNORECASE)

        for m in pattern.finditer(self.rops_data):
            reader_gadget = m.group(0)
            if self.filter_gadgets(reader_gadget):
                f.write(f"{reader_gadget}\n")
        f.close()


    def search_esp_related(self):
        f = open(self.esp_related_path, "a")
        print("[+] Searching for ESP related gadgets")
        pattern1 = re.compile(self.push_esp, re.IGNORECASE)
        pattern2 = re.compile(self.save_esp, re.IGNORECASE)
        pattern3 = re.compile(self.lea_esp, re.IGNORECASE)

        for m in pattern1.finditer(self.rops_data):
            esp_gadget = m.group(0)
            if self.filter_gadgets(esp_gadget):
                f.write(f"{esp_gadget}\n")

        for m in pattern2.finditer(self.rops_data):
            esp_gadget = m.group(0)
            if self.filter_gadgets(esp_gadget):
                f.write(f"{esp_gadget}\n")

        for m in pattern3.finditer(self.rops_data):
            esp_gadget = m.group(0)
            if self.filter_gadgets(esp_gadget):
                f.write(f"{esp_gadget}\n")

        f.close()


    def search_all(self):
        self.search_writer()
        self.search_reader()
        self.search_arithm(INC_DEC_INCLUDE)       ## Include inc/dec ?
        self.search_esp_related()


    def search(self, query, bad_bytes = [0x00]):
        search_files = glob.glob(f"{os.path.dirname(os.path.realpath(__file__))}/rop_gadgets_*/all-gadgets.txt")
        
        if not search_files:
            print("[!] No parsed gadget files detected")
            sys.exit()

        for file in search_files:
            with open(file, 'r') as f:
                rops_data = f.read()

            print(f"\n[+] Searching in file: {Fore.YELLOW}{file}{Style.RESET_ALL}")
            print(f"[+] Searching for {Fore.YELLOW}{query}{Style.RESET_ALL}\n")
            pattern = re.compile(query, re.IGNORECASE)
            for m in pattern.finditer(rops_data):
                gadget = m.group(0)
                if self.filter_gadgets(gadget):
                    colored_line = []
                    
                    address, parts = gadget.split(":", 1)
                    if has_bad_bytes(address, bad_bytes):
                        colored_line.append(f"{Fore.RED}{address}{Style.RESET_ALL}:")
                    else:
                        colored_line.append(f"{Fore.GREEN}{address}{Style.RESET_ALL}:")
                    
                    for part in parts.split(";"):
                        if pattern.search(part):
                            colored = f"{Fore.BLUE}{part.strip()}{Style.RESET_ALL} ;"
                            colored_line.append(colored)

                        colored_line.append(f"{part.strip()} ;")

                    print(' '.join(colored_line))





parser = Parser()
args = parser.parse_args()

if args.not_only_ret:
    ONLY_RET = False

if args.subcommand in ['parse', 'parse-file']:
    if args.extend_math:
        INC_DEC_INCLUDE = True

    g = GadgetSearcher(file = args.file[0].strip())
    g.search_all()

elif args.subcommand in ['search', 'gadget-search']:
    g = GadgetSearcher()
    
    if not args.bad_bytes:
        bad_bytes = [0x00]
    else:
        bad_bytes = args.bad_bytes[0]

    g.search(args.query[0].strip(), bad_bytes)
else:
    parser.print_help()

