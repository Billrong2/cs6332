/*
 * Optimized: Shadow Stack + GOT Guard (PIE-aware)
 * - Part 1: Shadow stack
 * - Part 3: GOT overwrite detection with whitelist
 * - Part 4: PIE support via loader slide
 *
 * Efficiency tweaks:
 *   * If/Then predicate for GOT writes (avoid backtrace when not in GOT)
 *   * Single instrumentation per write-instruction
 *   * Single-pass ELF scan for .rela.plt min/max and .text VA
 *   * Early exit in whitelist scan
 *
 */

#include <algorithm>
#include <fstream>
#include <iostream>
#include <string>
#include <vector>
#include <cstring>

#include <execinfo.h>
#include <elfio/elfio.hpp>
#include <elfio/elfio_dump.hpp>

#include "pin.H"

using namespace std;
using namespace ELFIO;

// ---------------------------------------------------------------------
// Config / Output
// ---------------------------------------------------------------------
static const std::string kLegitOverwriter = "_dl_rtld_di_serinfo";

static ofstream OutFile;
KNOB<string> KnobOutputFile(KNOB_MODE_WRITEONCE, "pintool", "o", "part4.out",
                            "specify output file name");

// ---------------------------------------------------------------------
// Shadow Stack (per-thread)
// ---------------------------------------------------------------------
struct ThreadSS {
    std::vector<ADDRINT> stack;
};

static TLS_KEY g_tlsKey;

static inline ThreadSS* GetTLS(THREADID tid) {
    return static_cast<ThreadSS*>(PIN_GetThreadData(g_tlsKey, tid));
}

static VOID OnCall(THREADID tid, ADDRINT return_ip) {
    GetTLS(tid)->stack.push_back(return_ip);
}

static VOID OnRet(THREADID tid, ADDRINT ret_target) {
    ThreadSS* ss = GetTLS(tid);
    if (ss->stack.empty()) {
        std::cerr << "[ShadowStack] Underflow at RET, target="
                  << std::showbase << std::hex << ret_target << std::dec << std::endl;
        PIN_ExitProcess(1);
    }
    const ADDRINT expected = ss->stack.back();
    if (expected != ret_target) {
        std::cerr << "[ShadowStack] *** MISMATCH *** expected="
                  << std::showbase << std::hex << expected
                  << " actual=" << ret_target << std::dec
                  << "  ==> Possible ROP/control-flow hijack." << std::endl;
        PIN_ExitProcess(1);
    }
    ss->stack.pop_back();
}

// ---------------------------------------------------------------------
// GOT range (PIE-aware)
// ---------------------------------------------------------------------
static UINT64 g_gotLow  = 0;
static UINT64 g_gotHigh = 0;
static bool   g_gotReady = false;

static UINT64 g_elfTextVA  = 0;   // link-time .text VA from ELF
static UINT64 g_rtTextVA   = 0;   // runtime .text addr from IMG
static bool   g_haveRtText = false;

// Single-pass scan: gather .text VA and min/max .rela.plt offsets
static bool ScanElfRelaPltAndText(char* elf_path, UINT64& outRelaMin, UINT64& outRelaMax) {
    elfio reader;
    if (!reader.load(elf_path)) {
        OutFile << "Can't find or process ELF file " << elf_path << std::endl;
        std::cerr << "Can't find or process ELF file " << elf_path << std::endl;
        return false;
    }

    bool haveRela = false;
    UINT64 minOff = std::numeric_limits<UINT64>::max();
    UINT64 maxOff = 0;

    const Elf_Half nsec = reader.sections.size();
    for (int i = 0; i < nsec; ++i) {
        section* sec = reader.sections[i];
        if (!sec) continue;

        const std::string& nm = sec->get_name();
        if (nm == ".text") {
            g_elfTextVA = sec->get_address();
        } else if (nm == ".rela.plt") {
            const relocation_section_accessor reloc(reader, sec);
            const Elf_Xword n = reloc.get_entries_num();
            for (Elf_Xword j = 0; j < n; ++j) {
                Elf64_Addr r_offset{}, sym_val{};
                std::string sym_name;
                unsigned type{};
                Elf_Sxword addend{}, calc{};
                reloc.get_entry(j, r_offset, sym_val, sym_name, type, addend, calc);
                haveRela = true;
                if (r_offset < minOff) minOff = r_offset;
                if (r_offset > maxOff) maxOff = r_offset;
            }
        }
    }

    if (!haveRela) {
        OutFile << "No .rela.plt entries found." << std::endl;
        std::cerr << "No .rela.plt entries found." << std::endl;
        return false;
    }

    outRelaMin = minOff;
    outRelaMax = maxOff;

    OutFile << "[ELF] .text VA=" << std::showbase << std::hex << g_elfTextVA
            << "  .rela.plt range=" << outRelaMin << " - " << outRelaMax
            << std::noshowbase << std::dec << std::endl;

    std::cerr << std::showbase << std::hex
              << "[ELF] .text VA=" << g_elfTextVA
              << "  .rela.plt range=" << outRelaMin << " - " << outRelaMax
              << std::noshowbase << std::dec << std::endl;
    return true;
}

// Runtime image load: compute slide and GOT runtime range once main exe is known
static VOID OnImageLoad(IMG img, VOID*) {
    if (!IMG_Valid(img) || !IMG_IsMainExecutable(img)) return;

    for (SEC sec = IMG_SecHead(img); SEC_Valid(sec); sec = SEC_Next(sec)) {
        if (SEC_Name(sec) == ".text") {
            g_rtTextVA  = SEC_Address(sec);
            g_haveRtText = true;
            break;
        }
    }
    if (!g_haveRtText) return;

    const INT64 slide = static_cast<INT64>(g_rtTextVA) - static_cast<INT64>(g_elfTextVA);

    g_gotLow  = static_cast<UINT64>(static_cast<INT64>(g_gotLow)  + slide);
    g_gotHigh = static_cast<UINT64>(static_cast<INT64>(g_gotHigh) + slide);
    g_gotReady = true;

    OutFile << std::showbase << std::hex
            << "[PIE] runtime .text=" << g_rtTextVA
            << " slide=" << slide
            << "  GOT range=" << g_gotLow << " - " << g_gotHigh
            << std::noshowbase << std::dec << std::endl;

    std::cerr << std::showbase << std::hex
              << "[PIE] runtime .text=" << g_rtTextVA
              << " slide=" << slide
              << "  GOT range=" << g_gotLow << " - " << g_gotHigh
              << std::noshowbase << std::dec << std::endl;
}

// ---------------------------------------------------------------------
// GOT overwrite detection (If/Then: predicate + heavy check)
// ---------------------------------------------------------------------

// Fast predicate: return nonzero IARG_BOOL only if EA ∈ GOT range
static ADDRINT IsInGOT(void* write_ea) {
    if (!g_gotReady) return 0;
    return ((void*)g_gotLow <= write_ea && write_ea <= (void*)g_gotHigh) ? 1 : 0;
}

// Heavy path: backtrace whitelist; exit on violation
static VOID DetectLegitOrDie(const CONTEXT* ctxt, void* write_ea) {
    void* frames[128] = {};
    PIN_LockClient();
    PIN_Backtrace(ctxt, frames, sizeof(frames) / sizeof(frames[0]));
    PIN_UnlockClient();

    for (size_t i = 0; i < (sizeof(frames) / sizeof(frames[0])); ++i) {
        ADDRINT ip = VoidStar2Addrint(frames[i]);
        if (ip == 0) break;
        const std::string fn = RTN_FindNameByAddress(ip);
        if (fn == kLegitOverwriter) {
            return; // whitelisted
        }
    }

    OutFile << "Suspicious attack detected at: " << std::showbase << std::hex
            << VoidStar2Addrint(write_ea) << std::dec << std::endl;

    std::cerr << std::showbase << std::hex
              << "[GOT-Guard] Suspicious GOT overwrite at: "
              << VoidStar2Addrint(write_ea)
              << " (outside " << kLegitOverwriter << ")\n"
              << std::noshowbase << std::dec;

    PIN_ExitProcess(2);
}

// ---------------------------------------------------------------------
// Instrumentation
// ---------------------------------------------------------------------
static VOID InstrumentInstruction(INS ins, VOID*) {
    // Shadow stack: only when branch is actually taken (low overhead & correct)
    if (INS_IsCall(ins)) {
        INS_InsertCall(ins, IPOINT_TAKEN_BRANCH, AFUNPTR(OnCall),
                       IARG_THREAD_ID, IARG_RETURN_IP, IARG_END);
    } else if (INS_IsRet(ins)) {
        INS_InsertCall(ins, IPOINT_TAKEN_BRANCH, AFUNPTR(OnRet),
                       IARG_THREAD_ID, IARG_BRANCH_TARGET_ADDR, IARG_END);
    }

    // GOT writes: predicate + heavy path (exactly one hook per write-instruction)
    if (INS_IsMemoryWrite(ins)) {
        INS_InsertIfCall(ins, IPOINT_BEFORE, AFUNPTR(IsInGOT),
                         IARG_MEMORYWRITE_EA, IARG_END);

        INS_InsertThenCall(ins, IPOINT_BEFORE, AFUNPTR(DetectLegitOrDie),
                           IARG_CONST_CONTEXT, IARG_MEMORYWRITE_EA, IARG_END);
    }
}

// ---------------------------------------------------------------------
// Threads & Fini
// ---------------------------------------------------------------------
static VOID ThreadStart(THREADID tid, CONTEXT*, INT32, VOID*) {
    PIN_SetThreadData(g_tlsKey, new ThreadSS(), tid);
}

static VOID ThreadFini(THREADID tid, const CONTEXT*, INT32, VOID*) {
    ThreadSS* ss = GetTLS(tid);
    if (ss) {
        if (!ss->stack.empty()) {
            std::cerr << "[ShadowStack] T" << tid << " finished with "
                      << ss->stack.size() << " pending return(s). (noreturn paths may be normal)"
                      << std::endl;
        }
        delete ss;
    }
}

static VOID Fini(INT32, VOID*) {
    OutFile.setf(ios::showbase);
    OutFile << "Fini: " << std::hex << g_gotLow << " " << g_gotHigh << " " << std::endl;
    OutFile.close();

    std::cerr << std::showbase << std::hex
              << "[Fini] GOT range: " << g_gotLow << " " << g_gotHigh << std::endl
              << std::noshowbase << std::dec;
}

// ---------------------------------------------------------------------
// Usage & Main
// ---------------------------------------------------------------------
static INT32 Usage() {
    OutFile << "Shadow stack + GOT guard (PIE-aware, optimized)" << endl
            << KNOB_BASE::StringKnobSummary() << endl;
    return -1;
}

int main(int argc, char* argv[]) {
    if (PIN_Init(argc, argv)) return Usage();
    OutFile.open(KnobOutputFile.Value().c_str());

    // Get app path after "--"
    char* app_path = NULL;
    for (int i = 0; i < argc; ++i) {
        if (strcmp(argv[i], "--") == 0 && i + 1 < argc) {
            app_path = argv[i + 1];
            break;
        }
    }

    // ELF scan for image-relative GOT range & .text VA
    UINT64 elf_got_low = 0, elf_got_high = 0;
    if (!ScanElfRelaPltAndText(app_path, elf_got_low, elf_got_high)) {
        OutFile << "Failed to read ELF info" << std::endl;
        std::cerr << "[Init] Failed to read ELF info" << std::endl;
        return -1;
    }
    g_gotLow  = elf_got_low;
    g_gotHigh = elf_got_high;

    PIN_InitSymbols();

    // TLS for shadow stack
    g_tlsKey = PIN_CreateThreadDataKey(nullptr);
    if (g_tlsKey == INVALID_TLS_KEY) {
        std::cerr << "Failed to create TLS key." << std::endl;
        return 1;
    }

    // Register callbacks
    PIN_AddThreadStartFunction(ThreadStart, nullptr);
    PIN_AddThreadFiniFunction(ThreadFini, nullptr);
    IMG_AddInstrumentFunction(OnImageLoad, nullptr);
    INS_AddInstrumentFunction(InstrumentInstruction, 0);
    PIN_AddFiniFunction(Fini, 0);

    std::cerr << "[Init] Waiting for main image to load to finalize GOT range..." << std::endl;

    PIN_StartProgram(); // never returns
    return 0;
}
