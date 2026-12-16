#ifndef EXCEPTIONUNWINDER_HPP
#define EXCEPTIONUNWINDER_HPP

#include <torito/System/WindowsSystemStruct.hpp>

/**
 * @class WindowsProcess
 * @brief Represents a Windows process.
 */
class WindowsProcess;

/**
 * @class ExceptionUnwinder
 * @brief Handles SEH/C++ exception unwinding, register contexts, and guest funclet execution.
 */
class ExceptionUnwinder {
private:
    WindowsProcess& process;            ///< Owning WindowsProcess reference

public:
    /**
     * @brief Constructs an ExceptionUnwinder bound to a WindowsProcess.
     * @param process The owning WindowsProcess instance.
     */
    explicit ExceptionUnwinder(WindowsProcess& process);

    /**
     * @brief Writes every register in a CONTEXT64 back to the CPU.
     * @param context The CONTEXT64 to apply.
     */
    void ApplyCONTEXT(const CONTEXT64& context);

    /**
     * @brief Writes every register in a CONTEXT32 back to the CPU.
     * @param context The CONTEXT32 to apply.
     */
    void ApplyCONTEXT32(const CONTEXT32& context);

    /**
     * @brief Gets the current thread's CONTEXT64 structure.
     * @return The current thread's CONTEXT64 structure.
     */
    [[nodiscard]] CONTEXT64 GetCONTEXT() const;

    /**
     * @brief Gets the current thread's CONTEXT32 structure.
     * @return The current thread's CONTEXT32 structure.
     */
    [[nodiscard]] CONTEXT32 GetCONTEXT32() const;

    /**
     * @brief Builds a CONTEXT64 representing the caller's view at the current API hook site.
     * @return The synthesized CONTEXT64.
     */
    [[nodiscard]] CONTEXT64 SynthesizeCallerContext() const;

    /**
     * @brief Synchronously calls an x64 SEH/C++ EH funclet and returns its RAX result.
     * @param funcletAddr The absolute address of the funclet to call.
     * @param rcx The first argument (RCX).
     * @param rdx The second argument (RDX).
     * @param r8 The third argument (R8).
     * @return The funclet's return value (RAX).
     */
    uint64_t CallFunclet(uint64_t funcletAddr, uint64_t rcx, uint64_t rdx, uint64_t r8);

    /**
     * @brief Synchronously calls an x86 SEH/C++ EH funclet and returns its EAX result.
     * @param funcletAddr The absolute address of the funclet to call.
     * @param ebpValue EBP to set for the call, 0 to leave unchanged.
     * @param ecx The value to pass in ECX.
     * @param stackArgs Arguments to push before the call.
     * @return The funclet's return value (EAX).
     */
    uint32_t CallFunclet32(uint64_t funcletAddr, uint32_t ebpValue, uint32_t ecx, const std::vector<uint32_t>& stackArgs);

    /**
     * @brief Synchronously invokes a guest function pointer on the current thread.
     * @param callback Address of the guest function to invoke.
     * @param args Arguments in guest calling convention order.
     * @param escaped Optional out-param set to true if execution escaped the callback frame.
     * @return Guest return value (RAX/EAX), or 0 on error or escape.
     */
    uint64_t CallGuestCallback(uint64_t callback, const std::vector<uint64_t>& args, bool* escaped = nullptr);

    /**
     * @brief Initiates an x64 SEH two-pass unwind.
     * @param targetFrame The target establisher frame pointer to unwind to.
     * @param targetIp The instruction pointer to resume execution at once unwinding completes.
     * @param exceptionRecordPtr Pointer to an optional EXCEPTION_RECORD64 in guest memory.
     * @param returnValue The value to set in RAX upon resumption.
     * @param contextRecordPtr Pointer to the CONTEXT64 to restore upon completion.
     */
    void PerformUnwind(uint64_t targetFrame, uint64_t targetIp, uint64_t exceptionRecordPtr, uint64_t returnValue, uint64_t contextRecordPtr);

    /**
     * @brief Resumes execution of a pending C++ catch block after an unwind.
     */
    void ResumeCxxCatch();

    /**
     * @brief Calculates the establisher frame pointer for an x64 stack frame.
     * @param unwindInfo The parsed UNWIND_INFO struct for the function.
     * @param pUnwindInfo Address of the UNWIND_INFO structure in guest memory.
     * @param context The CONTEXT structure to read the register value from.
     * @return The address of the establisher frame.
     */
    uint64_t GetEstablisherFrame(const UNWIND_INFO& unwindInfo, uint64_t pUnwindInfo, const CONTEXT64& context);

    /**
     * @brief Extracts the return address from the stack based on current process mode.
     * @return The extracted return address.
     */
    [[nodiscard]] uint64_t ExtractReturnAddress() const;
};

#endif
