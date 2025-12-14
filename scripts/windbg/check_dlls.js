"use strict";

const logger = msg => host.diagnostics.debugLog(msg);


function initializeScript()
{
    logger("[+] Script initialized");
}

function invokeScript()
{
    let show_all = true;
    enumDlls(show_all);
}


function checkSafeSeh(nt_headers, mod_base)
{
        // Check for SafeSEH entry
        const IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG = 10;
        let load_config_dir = nt_headers.OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_LOAD_CONFIG];

        let load_config_dir_rva = load_config_dir.VirtualAddress;

        if (load_config_dir_rva == 0) {
            return 0;
        }

        let load_config_va = mod_base.add(load_config_dir_rva);

        const SEHandlerCountOffset = 0x44;
        let sehCount = host.memory.readMemoryValues(load_config_va.add(SEHandlerCountOffset), 1, 4)[0];

        return sehCount;
}


function enumDlls(show_all) {
    // Get all the modules of the process
    let all_modules = host.currentProcess.Modules;

    for (let mod of all_modules) {

        // Create object for the DOS header and then NT headers
        let dos_hdr = host.createTypedObject(mod.BaseAddress, "ntdll", "_IMAGE_DOS_HEADER");
        let nt_hdr_addr = mod.BaseAddress.add(dos_hdr.e_lfanew);

        let nt_hdr = host.createTypedObject(nt_hdr_addr, "ntdll", "_IMAGE_NT_HEADERS")

        // Some information about the dll
        let flags = nt_hdr.OptionalHeader.DllCharacteristics;
        let mod_base = mod.BaseAddress.toString(16).padStart(8, "0");
        let mod_end = (mod.BaseAddress + mod.Size).toString(16).padStart(8, "0");

        var aslr, dep, cfg, safeseh;
        if (flags & 0x40) aslr = true;
        if (flags & 0x100) dep = true;
        if (flags & 0x4000) cfg = true; 

        let seh_entries_count = checkSafeSeh(nt_hdr, mod.BaseAddress);
        if (seh_entries_count != 0) safeseh = true;

        if (show_all) {
            logger(`\n[+] Module: ${mod.Name}\n`);
            logger(`\tBase Address: 0x${mod_base},\tEnd Address: 0x${mod_end}\n`);
            if (aslr) logger("\t- ASLR enabled (DynamicBase)\n");
            if (dep) logger("\t- DEP/NX enabled\n");
            if (cfg) logger("\t- Control Flow Guard enabled\n");
            if (safeseh) logger(`\t- SafeSEH enabled, entries: ${seh_entries_count}\n`);
        } else {
            if (!aslr && !dep && !cfg && !safeseh) {
                logger(`[+] Unprotected Module: ${mod.Name}\n`);
                logger(`\tBase Address: 0x${mod_base},\tEnd Address: 0x${mod_end}\n\n`);
            }
        }
    }

    logger(`[+] Finished`);
}