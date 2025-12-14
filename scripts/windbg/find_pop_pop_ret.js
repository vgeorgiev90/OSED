'use strict'

const logger = msg => host.diagnostics.debugLog(msg);

function initializeScript()
{
    logger("[+] Script initialized\n");
}


function invokeScript()
{
    logger("[+] Invoking script\n");

    // All possible pop REG32 instructions
    const possible_values = [0x58, 0x5b, 0x59, 0x5a, 0x5e, 0x5f, 0x5d];

    // Module start and end
    let start = 0x10000000;
    let end = 0x10226000;


    // All possible permutations and also a ret instruction 0xc3
    logger(`[+] Generating pop-pop-ret chains\n`);
    let permutations = generate_chain(possible_values, 0xc3);
    
    logger(`\tTotal combinations: ${permutations.length}\n`);

    logger("[+] Results:\n");
    for (let i = 0; i < permutations.length; i++) {

        let results = searchBytes(start, end, permutations[i]);

        if (results.length > 0) { 
            try {
                logger(`\t"0x${permutations[i][0].toString(16)}, 0x${permutations[i][1].toString(16)}, 0x${permutations[i][2].toString(16)}" => ${results}\n`);
            }
            catch(error) {
                logger(`\t"0x${permutations[i][0].toString(16)}, 0x${permutations[i][1].toString(16)}" => ${results}\n`);
            }
        }
    }

    logger("[+] Finished");
}


function generate_chain(possible_values, extra_instruction = 0)
{
    const permutations = [];

    for (let i = 0; i < possible_values.length; i++) {
        for (let j = 0; j < possible_values.length; j++) {
            if (i !== j) { // avoid pairing the same element with itself
                if (extra_instruction != 0) {
                    permutations.push([possible_values[i], possible_values[j], extra_instruction]);
                } else {
                    permutations.push([possible_values[i], possible_values[j]]);
                }
            }
        }
    }

    return permutations;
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