#include "pin.H"
#include <iostream>
#include <vector>

// ----------------------------
// Per-thread shadow stack
// ----------------------------
struct ThreadSS {
    std::vector<ADDRINT> stack;
};

static TLS_KEY tls_key;

static inline ThreadSS* GetTLS(THREADID tid) {
    return static_cast<ThreadSS*>(PIN_GetThreadData(tls_key, tid));
}

// ----------------------------
// Analysis routines (FAST)
// ----------------------------

// On CALL: push fall-through address (return IP)
static VOID PIN_FAST_ANALYSIS_CALL OnCallFast(THREADID tid, ADDRINT return_ip) {
    ThreadSS* ss = GetTLS(tid);
    ss->stack.push_back(return_ip);
}

// On RET: compare dynamic target with top, pop on match
static VOID PIN_FAST_ANALYSIS_CALL OnRetFast(THREADID tid, ADDRINT ret_target) {
    ThreadSS* ss = GetTLS(tid);

    if (ss->stack.empty()) {
        std::cerr << "[ShadowStack] T" << tid
                  << " underflow at RET, target=0x" << std::hex << ret_target << std::dec
                  << ". Possible attack or missed CALL.\n";
        PIN_ExitProcess(1);
    }

    const ADDRINT expected = ss->stack.back();
    if (expected != ret_target) {
        std::cerr << "[ShadowStack] *** MISMATCH *** T" << tid
                  << " expected=0x" << std::hex << expected
                  << " actual=0x"   << ret_target << std::dec
                  << "  ==> Possible ROP/control-flow hijack.\n";
        PIN_ExitProcess(1);
    }

    ss->stack.pop_back();
}

// ----------------------------
// Instrumentation
// ----------------------------
static VOID Instruction(INS ins, VOID*) {
    if (INS_IsCall(ins)) {
        // Only when branch is actually taken; use fast analysis call.
        INS_InsertCall(ins, IPOINT_TAKEN_BRANCH,
                       AFUNPTR(OnCallFast),
                       IARG_FAST_ANALYSIS_CALL,
                       IARG_THREAD_ID,
                       IARG_RETURN_IP,
                       IARG_END);
    } else if (INS_IsRet(ins)) {
        // Compare with dynamic return target; use fast analysis call.
        INS_InsertCall(ins, IPOINT_TAKEN_BRANCH,
                       AFUNPTR(OnRetFast),
                       IARG_FAST_ANALYSIS_CALL,
                       IARG_THREAD_ID,
                       IARG_BRANCH_TARGET_ADDR,
                       IARG_END);
    }
}

// ----------------------------
// Thread lifecycle
// ----------------------------
static VOID ThreadStart(THREADID tid, CONTEXT*, INT32, VOID*) {
    // Allocate per-thread state and pre-reserve shadow stack capacity to avoid reallocs.
    auto* ss = new ThreadSS();
    ss->stack.reserve(4096);  // plenty for typical depths; grows if needed
    PIN_SetThreadData(tls_key, ss, tid);
}

static VOID ThreadFini(THREADID tid, const CONTEXT*, INT32, VOID*) {
    ThreadSS* ss = GetTLS(tid);
    if (ss) {
        if (!ss->stack.empty()) {
            std::cerr << "[ShadowStack] T" << tid
                      << " finished with " << ss->stack.size()
                      << " pending return(s). This can be normal for non-returning calls.\n";
        }
        delete ss;
    }
}

// ----------------------------
// Tool init/fini
// ----------------------------
static VOID Fini(INT32, VOID*) {
    std::cerr << "[ShadowStack] Finished.\n";
}

int main(int argc, char* argv[]) {
    if (PIN_Init(argc, argv)) {
        std::cerr << "Pin init failed.\n";
        return 1;
    }

    tls_key = PIN_CreateThreadDataKey(nullptr);
    if (tls_key == INVALID_TLS_KEY) {
        std::cerr << "Failed to create TLS key.\n";
        return 1;
    }

    PIN_AddThreadStartFunction(ThreadStart, nullptr);
    PIN_AddThreadFiniFunction(ThreadFini, nullptr);
    INS_AddInstrumentFunction(Instruction, nullptr);
    PIN_AddFiniFunction(Fini, nullptr);

    PIN_StartProgram(); // Never returns
    return 0;
}
