"use strict";

const logger = msg => host.diagnostics.debugLog(msg);
const windbg = cmd => host.namespace.Debugger.Utility.Control.ExecuteCommand(cmd);

function initializeScript() 
{
    logger(`[+] Script initialized\n`);
}

function invokeScript() 
{
    logger(`[+] Invoking script\n`);

    var registers = host.currentThread.Registers.User;
    let esp = registers['esp'];

    // Identified bad chars, removed from the payload send
    let skipList = [];

    check(esp, skipList);
    logger("[+] Detaching from the app\n");
    windbg(".detach");
}


function check(address, skipList) 
{
    logger("[+] Starting to check for bad characters\n");

    let max_values = 255;
    let expected = 1;

    for (let i = 0; i < max_values; i++) {

        let target = address.add(i);
        let byte = host.memory.readMemoryValues(target, 1, 1)[0];
        
        let expectedHex = expected.toString(16).padStart(2, "0");
        let actualHex = byte.toString(16).padStart(2, "0");

        if (actualHex !== expectedHex) {
            if (skipList.includes(expected)) {
                expected++;
                i--;
                continue;
            } else {
                logger(`[!] Missing byte: 0x${expectedHex}, at offset: ${address.toString(16)} + ${i}\n`);
                logger(`\tExpected: 0x${expectedHex}, Actual: 0x${actualHex}\n`);
                break;
            }
        }

        expected++;

        // Stop if we've reached 255
        if (expected > 0xff) break;
    }

    logger("[+] Check finished\n");
}