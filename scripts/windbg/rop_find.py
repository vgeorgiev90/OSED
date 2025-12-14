## PYKD extension
from pykd import *
import sys




class rop_finder():

    def __init__(self, mod_name, max_gadget_size):
        print(f"[+] Searching for rop chains in module: {mod_name}, max gadget size: {max_gadget_size}")
        self.page_size = 0x1000     ## On x86 the default page size is 4096 bytes
        self.max_gadget_size = max_gadget_size
        self.mem_protections = {
            0x10: "PAGE_EXECUTE",
            0x20: "PAGE_EXECUTE_READ",
            0x40: "PAGE_EXECUTE_READWRITE",
            0x80: "PAGE_EXECUTE_WRITECOPY"
        }
        self.bad_instructions = [
            "clts", "hlt", "lmsw", "ltr", "lgdt", "lidt" ,"lldt", "mov cr", "mov dr",
            "mov tr", "in ", "ins", "invlpg", "invd", "out", "outs", "cli", "sti"
            "popf", "pushf", "int", "iret", "iretd", "swapgs", "wbinvd", "call",
            "jmp", "leave", "ja", "jb", "jc", "je", "jr", "jg", "jl", "jn", "jo",
            "jp", "js", "jz", "lock", "enter", "wait", "???"            
        ]

        self.mod_name = mod_name
        self.mod = module(mod_name)
        self.executable_pages = []
        self.returns_list = []


    def mem_page_count(self):
        self.page_count = int((self.mod.end() - self.mod.begin()) / self.page_size)
        print(f"[+] Total memory pages: {self.page_count}")


    def is_executable(self, address):
        try:
            protect = getVaProtect(address)
        except:
            protect = 0x1
        if protect in self.mem_protections.keys():
            return True
        else:
            return False


    def find_retn(self):
        for page in self.executable_pages:
            ptr = page
            while ptr < (page + self.page_size):
                byte = loadSignBytes(ptr, 1)[0] & 0xff
                if byte not in [0xc3, 0xc2]:
                    ptr += 1
                    continue
                else:
                    self.returns_list.append(ptr)
                    ptr += 1


    def get_gadgets(self, address):
        self.count = 0
        for i in range(1, self.max_gadget_size):
            gadget = []
            ptr = address - i
            dasm = disasm(ptr)
            gadget_size = dasm.length()
            while gadget_size <= self.max_gadget_size:
                instr = dasm.instruction()
                if any(bad in instr for bad in self.bad_instructions):
                    break
                gadget.append(instr)
                if instr.find("ret") != -1:
                    break
                dasm.disasm()
                gadget_size += dasm.length()
            matching = [i for i in gadget if "ret" in i] 
            if matching:
                self.count += 1
                #print("-" * 30 + "\r\n")
                self.log_file.write("-" * 50 + "\r\n")
                for instr in gadget:
                    #print(str(instr))
                    try:
                        self.log_file.write(str(instr) + "\r\n")
                    except UnicodeEncodeError:
                        pass


    def check_module(self):
        self.log_file = open("C:\\users\\offsec\\desktop\\rop.txt", "w")
        self.log_file.write("#" * 100 + "\r\n")
        self.log_file.write(f"Module: {self.mod_name}\t Start: {hex(self.mod.begin())}\t End: {hex(self.mod.end())}\n")
        self.log_file.write("#" * 100 + "\r\n\n")
        self.mem_page_count()
        for i in range(0, self.page_count):
            page = self.mod.begin() + i * self.page_size
            if self.is_executable(page):
                self.executable_pages.append(page)
        print(f"[+] Total executable memory pages: {len(self.executable_pages)}")

        self.find_retn()
        print(f"[+] Total returns: {len(self.returns_list)}")
        print("[+] Starting gadget discovery")
        for retn in self.returns_list:
            self.get_gadgets(retn)

        self.log_file.close()
        print("[+] Finished")




max_gadget_size = 8

try:
    mod_name = sys.argv[1].strip()
except IndexError:
    print("[!] Please provide a valid module name and/or max gadget size")
    sys.exit()

try:
    max_gadget_size = int(sys.argv[2].strip())
except IndexError:
    pass
except ValueError:
    print("[!] Argument 2 should be integer")
    sys.exit()


r = rop_finder(mod_name, max_gadget_size)
r.check_module()