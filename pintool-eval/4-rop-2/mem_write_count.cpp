/*
 * Pintool that counts dynamic instructions, memory writes, and blocks
 * return-oriented programming by ensuring returns target the matching
 * call site for each thread.
 */

#include <atomic>
#include <fstream>
#include <iostream>
#include <vector>

#include "pin.H"

using std::cerr;
using std::endl;
using std::ios;
using std::ofstream;
using std::string;

namespace
{
struct ThreadData
{
    std::vector<ADDRINT> callStack;
};

std::atomic<bool> gAttackDetected{ false };
TLS_KEY gTlsKey;
ofstream OutFile;

// Keep the instruction count in a separate variable so the compiler can
// optimise docount() into a simple increment without touching memory.
static UINT64 icount = 0;

// Track the number of dynamic memory write instructions.
static UINT64 memWriteCount = 0;

VOID PIN_FAST_ANALYSIS_CALL docount(ADDRINT c) { icount += c; }

// Increment the write counter for each dynamic memory write.
VOID PIN_FAST_ANALYSIS_CALL docount_write() { ++memWriteCount; }

ThreadData* GetThreadData(THREADID tid)
{
    return static_cast<ThreadData*>(PIN_GetThreadData(gTlsKey, tid));
}

VOID RecordCall(ADDRINT returnIp, THREADID tid)
{
    if (gAttackDetected.load(std::memory_order_acquire)) return;
    ThreadData* data = GetThreadData(tid);
    if (data != nullptr) data->callStack.push_back(returnIp);
}

[[noreturn]] VOID TerminateProcess()
{
    // Request a controlled shutdown so that Fini() still runs.
    PIN_ExitApplication(1);
    // PIN_ExitApplication never returns, but noreturn helps optimisation.
    __builtin_unreachable();
}

VOID HandleAttack(THREADID tid, ADDRINT expected, ADDRINT observed)
{
    // Ensure we only trigger the shutdown once.
    bool alreadySet = gAttackDetected.exchange(true, std::memory_order_acq_rel);
    if (!alreadySet)
    {
        // Emit a diagnostic so defenders can see why execution stopped.
        cerr << "[mem_write_count] ROP detected on thread " << tid
             << ": expected return to 0x" << std::hex << expected
             << " but saw 0x" << observed << std::dec << endl;
        TerminateProcess();
    }
}

VOID CheckReturn(ADDRINT target, THREADID tid)
{
    if (gAttackDetected.load(std::memory_order_acquire)) return;

    ThreadData* data = GetThreadData(tid);
    if (data == nullptr || data->callStack.empty())
    {
        HandleAttack(tid, 0, target);
        return;
    }

    ADDRINT expected = data->callStack.back();
    data->callStack.pop_back();
    if (expected != target)
    {
        HandleAttack(tid, expected, target);
    }
}

VOID Trace(TRACE trace, VOID* /*v*/)
{
    for (BBL bbl = TRACE_BblHead(trace); BBL_Valid(bbl); bbl = BBL_Next(bbl))
    {
        BBL_InsertCall(bbl, IPOINT_ANYWHERE, AFUNPTR(docount), IARG_FAST_ANALYSIS_CALL,
            IARG_UINT32, BBL_NumIns(bbl), IARG_END);

        for (INS ins = BBL_InsHead(bbl); INS_Valid(ins); ins = INS_Next(ins))
        {
            if (INS_IsCall(ins))
            {
                INS_InsertPredicatedCall(ins, IPOINT_BEFORE, AFUNPTR(RecordCall), IARG_RETURN_IP,
                    IARG_THREAD_ID, IARG_END);
            }

            if (INS_IsRet(ins))
            {
                INS_InsertPredicatedCall(ins, IPOINT_BEFORE, AFUNPTR(CheckReturn),
                    IARG_BRANCH_TARGET_ADDR, IARG_THREAD_ID, IARG_END);
            }

            if (INS_IsMemoryWrite(ins))
            {
                INS_InsertPredicatedCall(ins, IPOINT_BEFORE, AFUNPTR(docount_write),
                    IARG_FAST_ANALYSIS_CALL, IARG_END);
            }
        }
    }
}

KNOB<string> KnobOutputFile(KNOB_MODE_WRITEONCE, "pintool", "o", "mem_write_count.out",
    "specify output file name");

VOID ThreadStart(THREADID tid, CONTEXT* /*ctx*/, INT32 /*flags*/, VOID* /*v*/)
{
    auto* data = new ThreadData();
    PIN_SetThreadData(gTlsKey, data, tid);
}

VOID ThreadFini(THREADID tid, const CONTEXT* /*ctx*/, INT32 /*code*/, VOID* /*v*/)
{
    auto* data = GetThreadData(tid);
    delete data;
    PIN_SetThreadData(gTlsKey, nullptr, tid);
}

VOID Fini(INT32 /*code*/, VOID* /*v*/)
{
    OutFile.setf(ios::showbase);
    OutFile << "Count " << icount << endl;
    OutFile << "Memory writes " << memWriteCount << endl;
    OutFile << "Attack detected " << (gAttackDetected.load() ? 1 : 0) << endl;
    OutFile.close();
}

INT32 Usage()
{
    cerr << "This tool counts dynamic instructions, memory writes, and blocks ROP." << endl;
    cerr << endl << KNOB_BASE::StringKnobSummary() << endl;
    return -1;
}

} // namespace

int main(int argc, char* argv[])
{
    if (PIN_Init(argc, argv)) return Usage();

    OutFile.open(KnobOutputFile.Value().c_str());

    gTlsKey = PIN_CreateThreadDataKey(nullptr);
    if (gTlsKey == INVALID_TLS_KEY)
    {
        cerr << "[mem_write_count] Failed to allocate TLS key" << endl;
        return 1;
    }

    TRACE_AddInstrumentFunction(Trace, nullptr);
    PIN_AddThreadStartFunction(ThreadStart, nullptr);
    PIN_AddThreadFiniFunction(ThreadFini, nullptr);
    PIN_AddFiniFunction(Fini, nullptr);

    PIN_StartProgram();
    return 0;
}