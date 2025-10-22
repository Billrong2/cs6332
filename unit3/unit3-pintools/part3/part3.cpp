/*
 * Copyright (C) 2004-2021 Intel Corporation.
 * SPDX-License-Identifier: MIT
 */

#include <iostream>
#include <fstream>
#include <elfio/elfio.hpp>
#include <elfio/elfio_dump.hpp>

#include "pin.H"

using namespace std;
using namespace ELFIO;

// --------------------------------------------------------------------------------------
// Constants & globals
// --------------------------------------------------------------------------------------
static const char* kLegitOverwriter = "_dl_rtld_di_serinfo";

static ofstream OutFile;
KNOB<string> KnobOutputFile(KNOB_MODE_WRITEONCE, "pintool", "o", "part3.out", "specify output file name");

// GOT range (non-PIE, per Part 3)
static ADDRINT gGotLow  = 0;
static ADDRINT gGotHigh = 0;

// --------------------------------------------------------------------------------------
// ELF helpers — compute min/max .rela.plt offsets in-place (no extra allocations)
// --------------------------------------------------------------------------------------
static bool GetGOTRange(char* elf_path, ADDRINT& gotLow, ADDRINT& gotHigh)
{
    elfio reader;
    if (!reader.load(elf_path)) {
        OutFile << "Can't find or process ELF file " << elf_path << std::endl;
        std::cerr << "Can't find or process ELF file " << elf_path << std::endl;
        return false;
    }

    bool found = false;
    Elf64_Addr minOff = ~Elf64_Addr(0);
    Elf64_Addr maxOff = 0;

    const std::string target = ".rela.plt";
    const Elf_Half sec_num = reader.sections.size();

    for (Elf_Half i = 0; i < sec_num; ++i) {
        section* psec = reader.sections[i];
        if (!psec || psec->get_name() != target) continue;

        const relocation_section_accessor reloc(reader, psec);
        const Elf_Xword n = reloc.get_entries_num();
        for (Elf_Xword j = 0; j < n; ++j) {
            Elf64_Addr r_offset{}, sym_val{};
            std::string sym_name; // unused content, but API requires passing it
            unsigned type{};
            Elf_Sxword addend{}, calc{};

            reloc.get_entry(j, r_offset, sym_val, sym_name, type, addend, calc);
            if (r_offset < minOff) minOff = r_offset;
            if (r_offset > maxOff) maxOff = r_offset;
            found = true;
        }
        break; // only one .rela.plt expected
    }

    if (!found) {
        OutFile << "No .rela.plt entries found." << std::endl;
        std::cerr << "No .rela.plt entries found." << std::endl;
        return false;
    }

    gotLow  = static_cast<ADDRINT>(minOff);
    gotHigh = static_cast<ADDRINT>(maxOff);

    std::cerr << std::hex << std::showbase
              << "[GOT-Guard] GOT range computed: " << gotLow << " - " << gotHigh << std::endl
              << std::noshowbase << std::dec;

    return true;
}

// --------------------------------------------------------------------------------------
// Detection
// --------------------------------------------------------------------------------------
static VOID DetectGotOverwritten(ADDRINT write_ea, ADDRINT ip, const CONTEXT* ctxt)
{
    // Fast bounds check first
    if (write_ea < gGotLow || write_ea > gGotHigh) return;

    // Fast path: if the current IP is already inside the whitelisted routine, accept.
    {
        std::string cur = RTN_FindNameByAddress(ip);
        if (!cur.empty() && cur == kLegitOverwriter) return;
    }

    // Slow path: walk the backtrace and search for the whitelisted routine.
    void* frames[128] = {};
    PIN_LockClient();
    PIN_Backtrace(ctxt, frames, 128);
    PIN_UnlockClient();

    for (size_t i = 0; i < 128; ++i) {
        if (!frames[i]) break;
        ADDRINT fip = VoidStar2Addrint(frames[i]);
        std::string fname = RTN_FindNameByAddress(fip);
        if (!fname.empty() && fname == kLegitOverwriter) return; // legitimate write
    }

    // Not from a legitimate context -> report and halt
    OutFile << "Suspicious attack detected at: " << std::showbase << std::hex
            << write_ea << std::dec << std::endl;

    std::cerr << std::showbase << std::hex
              << "[GOT-Guard] Suspicious GOT overwrite at: "
              << write_ea << "  (outside " << kLegitOverwriter << " context)"
              << std::endl << std::noshowbase << std::dec;

    PIN_ExitProcess(2);
}

// --------------------------------------------------------------------------------------
// Instrumentation
// --------------------------------------------------------------------------------------
static VOID Trace(TRACE trace, VOID*)
{
    for (BBL bbl = TRACE_BblHead(trace); BBL_Valid(bbl); bbl = BBL_Next(bbl)) {
        for (INS ins = BBL_InsHead(bbl); INS_Valid(ins); ins = INS_Next(ins)) {
            if (!INS_IsMemoryWrite(ins)) continue;

            // Insert exactly once per memory-writing instruction (more efficient, same behavior).
            INS_InsertCall(ins, IPOINT_BEFORE, AFUNPTR(DetectGotOverwritten),
                           IARG_MEMORYWRITE_EA,        // write address (first/only)
                           IARG_INST_PTR,              // current IP for fast-path check
                           IARG_CONST_CONTEXT,         // for backtrace on-demand
                           IARG_END);
        }
    }
}

// --------------------------------------------------------------------------------------
// Fini / Usage
// --------------------------------------------------------------------------------------
static VOID Fini(INT32, VOID*)
{
    OutFile.setf(ios::showbase);
    OutFile << "Fini: " << std::hex << gGotLow << " " << gGotHigh << " " << std::endl;
    OutFile.close();

    std::cerr << std::showbase << std::hex
              << "[GOT-Guard] Fini: " << gGotLow << " " << gGotHigh << " " << std::endl
              << std::noshowbase << std::dec;
}

static INT32 Usage()
{
    OutFile << "This tool counts the number of dynamic instructions executed" << endl;
    OutFile << endl << KNOB_BASE::StringKnobSummary() << endl;
    return -1;
}

// --------------------------------------------------------------------------------------
// Main
// --------------------------------------------------------------------------------------
int main(int argc, char* argv[])
{
    // Initialize Pin
    if (PIN_Init(argc, argv)) return Usage();

    OutFile.open(KnobOutputFile.Value().c_str());

    // Find the app path after "--"
    char* app_path = nullptr;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--") == 0) {
            if (i + 1 < argc) app_path = argv[i + 1];
            break;
        }
    }

    if (!GetGOTRange(app_path, gGotLow, gGotHigh)) {
        OutFile << "Failed to get GOT range" << std::endl;
        std::cerr << "[GOT-Guard] Failed to get GOT range" << std::endl;
        return -1;
    }
    OutFile << "Range: " << std::showbase << std::hex << gGotLow << " - " << gGotHigh << std::noshowbase << std::dec << endl;

    std::cerr << std::showbase << std::hex
              << "[GOT-Guard] Range: " << gGotLow << " - " << gGotHigh << std::endl
              << std::noshowbase << std::dec;

    // Symbols for RTN name resolution
    PIN_InitSymbols();

    TRACE_AddInstrumentFunction(Trace, nullptr);
    PIN_AddFiniFunction(Fini, nullptr);

    PIN_StartProgram(); // Never returns
    return 0;
}
