import pefile
import argparse

def Parser():
    parser = argparse.ArgumentParser()
    parser.add_argument("-f", "--file", nargs=1, help="PE File to dump exports")
    parser.add_argument("-s", "--sections", action='store_true', help="Dump PE sections")
    parser.add_argument("-e", "--exports", action='store_true', help="Dump exports table")
    parser.add_argument("-i", "--imports", action='store_true', help="Dump IAT table")
    return parser


class PEDumper():

    def __init__(self, file):
        self.pe = pefile.PE(file)
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase
        print(f"[+] ImageBase: {hex(self.image_base)}")

    def dump_sections(self):
        print("[+] Dumping PE sections information\n")
        print(f"{'Name':<10} {'VirtAddr':<12} {'VirtSize':<12} {'RawSize':<12} {'RawOffset':<12}")
        print("-" * 60)
        for section in self.pe.sections:
            print(f"{section.Name.decode().rstrip(chr(0)):<10} "
                f"{hex(section.VirtualAddress):<12} "
                f"{hex(section.Misc_VirtualSize):<12} "
                f"{hex(section.SizeOfRawData):<12} "
                f"{hex(section.PointerToRawData):<12}")


    def dump_exports(self):
        print("[+] Dumping Exports table\n")
        print("Name".ljust(40), "RVA".ljust(10), "VA")
        print("-" * 70)

        for exp in self.pe.DIRECTORY_ENTRY_EXPORT.symbols:
            name = exp.name.decode() if exp.name else f"ord_{exp.ordinal}"
            rva  = exp.address
            va   = self.image_base + rva
            print(f"{name:<40} {hex(rva):<10} {hex(va)}")


    def dump_imports(self):
        print("[+] Dumping Imports table\n")
        print("\n[Imports / IAT]\n")
        if hasattr(self.pe, 'DIRECTORY_ENTRY_IMPORT'):
            for entry in self.pe.DIRECTORY_ENTRY_IMPORT:
                dll_name = entry.dll.decode()
                print(f"  DLL: {dll_name}")
                print(f"    {'Function':<40} {'Hint':<6} {'IAT RVA':<10} {'VA':<10}")
                print(f"    {'-' * 70}")
                for imp in entry.imports:
                    func_name = imp.name.decode() if imp.name else f"ord_{imp.ordinal}"
                    hint = getattr(imp, "hint", "")
                    rva = imp.address - self.image_base if imp.address else 0
                    va = self.image_base + rva if rva else 0
                    print(f"    {func_name:<40} {str(hint):<6} {hex(rva):<10} {hex(va):<10}")
                print()
        else:
            print("No imports found.")


    def dump_all(self):
        self.dump_sections()
        self.dump_exports()
        self.dump_imports()



parser = Parser()
args = parser.parse_args()

if not args.file:
    parser.print_help()
else:
    pd = PEDumper(args.file[0])

    if args.sections:
        pd.dump_sections()
    elif args.exports:
        pd.dump_exports()
    elif args.imports:
        pd.dump_imports()
    else:
        pd.dump_all()