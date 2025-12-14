'use strict'

const logger = msg => host.diagnostics.debugLog(msg);

function initializeScript()
{
    logger("[+] Script initialized\n");
}


function invokeScript()
{
    logger("[+] Invoking script\n");

    let pattern = [0x43, 0x43, 0x43, 0x43, 0x90, 0x90, 0x90, 0x90];

    let teb = host.currentThread.Environment.EnvironmentBlock;
    let stack_end = teb.NtTib.StackBase.address;
    let stack_start = teb.NtTib.StackLimit.address;

    logger(`Stack start: ${stack_start}\nStack end; ${stack_end}\n`)

    let results = searchBytes(stack_start, stack_end, pattern);
    
    logger("[+] Results:\n");
    results.forEach((res) => {
        logger(`0x${res}\n`);    
    });
}



function searchBytes(start, end, pattern) {
    const results = [];
    const step = 0x200; // 512-byte reads

    for (let addr = start; addr < end; addr += step) {
        let buf = host.memory.readMemoryValues(addr, step, 1);

        // buf is a Uint8Array
        for (let i = 0; i <= buf.length - pattern.length; i++) {
            let match = true;
            for (let j = 0; j < pattern.length; j++) {
                if (buf[i+j] !== pattern[j]) { match = false; break; }
            }
            if (match) {
                results.push((addr + i).toString(16));
            }
        }
    }
    return results;
}