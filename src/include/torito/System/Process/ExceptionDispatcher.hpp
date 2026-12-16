#ifndef EXCEPTIONDISPATCHER_HPP
#define EXCEPTIONDISPATCHER_HPP

#include <torito/Core/Common.hpp>
#include <torito/Format/PEFile.hpp>
#include <torito/Emulation/UnicornEngine.hpp>
#include <torito/System/WindowsStructs.hpp>
#include <torito/System/WindowsSystemStruct.hpp>

/**
 * @class WindowsProcess
 * @brief Windows process whose exceptions are dispatched.
 */
class WindowsProcess;

/**
 * @struct UnicornEngineException
 * @brief Exception reported by the Unicorn engine.
 */
struct UnicornEngineException;

/**
 * @class ExceptionDispatcher
 * @brief Handles exceptions in the environment.
 */
class TORITO_API ExceptionDispatcher {
private:
    WindowsProcess& process; ///< The associated Windows process
    

    /**
     * @brief Allocates and populates the guest EXCEPTION_RECORD/CONTEXT/EXCEPTION_POINTERS (bitness-appropriate) for a vectored dispatch, storing their addresses on processInfo.activeVectored.
     * @param proc The WindowsProcess to allocate/write into.
     * @param exceptionCode The exception code.
     * @param exceptionAddress The memory address where the exception occurred.
     * @param flags The exception flags.
     * @param args Additional arguments for the exception.
     */
    static void PopulateVectoredStructures(WindowsProcess& proc, uint32_t exceptionCode, uint64_t exceptionAddress, uint32_t flags, const std::vector<uint64_t>& args);

public:

    /**
     * @brief Associates the dispatcher with a Windows process.
     * @param process Process whose exceptions are dispatched.
     */
    explicit ExceptionDispatcher(WindowsProcess& process);

    /**
     * @brief Calls the next handler in the active vectored dispatch phase's snapshot.
     * @return True if a handler call was set up, false if the snapshot is exhausted.
     */
    bool CallNextVectoredHandler();

    /**
     * @brief Finishes an x64 unwind once the target frame has been reached: honours STATUS_UNWIND_CONSOLIDATE, writes the final context back to the caller's ContextRecord and physically restores the CPU to it.
     */
    void CompleteUnwindToTarget();

    /**
     * @brief Continues the unwinding process after a handler has executed.
     */
    void ContinueUnwind();

    /**
     * @brief Top-level first-chance exception dispatch: Vectored Exception Handlers, then SEH, then Vectored Continue Handlers, then the stored SetUnhandledExceptionFilter filter.
     * @param tid The Thread ID.
     * @param exceptionCode The exception code.
     * @param exceptionAddress The memory address where the exception occurred.
     * @param flags The exception flags.
     * @param args Additional arguments for the exception.
     * @return True if the exception was handled or a handler call is in flight, false if unhandled.
     */
    bool DispatchException(uint32_t tid, uint32_t exceptionCode, uint64_t exceptionAddress, uint32_t flags, const std::vector<uint64_t>& args);

    /**
     * @brief Dispatches a hardware-level structured exception.
     * @param tid The Thread ID.
     * @param ex The Unicorn engine exception details.
     * @return True if the exception was successfully dispatched.
     */
    bool DispatchHardwareSEH(uint32_t tid, UnicornEngineException& ex);

    /**
     * @brief Sets up and jumps to the x86 SEH search-pass call for one FS:0 node - shared by the initial dispatch (DispatchSoftwareSEH) and the continue-search loop in RegisterSehTrapHook.
     * @param node Guest address of the EXCEPTION_REGISTRATION_RECORD (FS:0 node) to call.
     * @return True if a handler call was set up, false if node is the chain sentinel (0xFFFFFFFF or 0).
     */
    bool DispatchSehHandler32(uint32_t node);

    /**
     * @brief Dispatches a software-level structured exception.
     * @param tid The Thread ID.
     * @param exceptionCode The exception code.
     * @param exceptionAddress The memory address where the exception occurred.
     * @param flags The exception flags.
     * @param args Additional arguments for the exception.
     * @return True if the exception was successfully dispatched.
     */
    bool DispatchSoftwareSEH(uint32_t tid, uint32_t exceptionCode, uint64_t exceptionAddress, uint32_t flags, const std::vector<uint64_t>& args);

    /**
     * @brief Sets up and jumps to one x86 RtlUnwind unwind-pass call (EXCEPTION_UNWINDING set) for the FS:0 node at processInfo.unwindState.currentFrame - shared by RtlUnwind's initial call and the continuation loop in RegisterSehUnwindTrapHook.
     * @param node Guest address of the EXCEPTION_REGISTRATION_RECORD (FS:0 node) to call.
     * @return True if a handler call was set up, false if node is the unwind target frame.
     */
    bool DispatchUnwindFrame32(uint32_t node);

    /**
     * @brief Looks up the RUNTIME_FUNCTION entry (if any) covering a given RIP, mirroring RtlLookupFunctionEntry.
     * @param proc The WindowsProcess to read from.
     * @param controlPc The RIP to look up.
     * @param imageBase Receives the owning module's image base (0 if not found).
     * @param entryGuestAddr Receives the guest address of the matching RUNTIME_FUNCTION entry (0 if not found).
     * @param unwindInfoRva Receives the matching entry's UnwindInfoAddress RVA (0 if not found / leaf function).
     * @return True if the module owning controlPc was resolved (an entry may still not exist - leaf function).
     */
    static bool LookupFunctionEntry(WindowsProcess& proc, uint64_t controlPc, uint64_t& imageBase, uint64_t& entryGuestAddr, uint32_t& unwindInfoRva);

    /**
     * @brief Reads the UNWIND_INFO structure for a function from the process's memory.
     * @param proc The WindowsProcess to read from.
     * @param imageBase The base address of the module.
     * @param unwindInfoRva The RVA of the UNWIND_INFO structure.
     * @return The UNWIND_INFO structure.
     */
    static UNWIND_INFO ReadUnwindInfo(WindowsProcess& proc, uint64_t imageBase, uint64_t unwindInfoRva);

    /**
     * @brief Called once the SEH search has concluded unhandled; starts the Vectored Continue Handler phase, or calls the stored SetUnhandledExceptionFilter filter if the VCH list is empty.
     * @return True if a guest call was launched (caller must not terminate), false otherwise.
     */
    bool OnSehSearchExhausted();

    /**
     * @brief Registers the SEH trap hook to catch and handle unwinds.
     */
    void RegisterSehTrapHook();

    /**
     * @brief Registers the MagicTrap::SehReturn trap hook used to continue an x86 RtlUnwind past intervening FS:0 frames once each one's unwind-pass handler call returns.
     */
    void RegisterSehUnwindTrapHook();

    /**
     * @brief Registers the MagicTrap::VectoredReturn trap hook used to resume after a VEH/VCH handler or the top-level unhandled-exception filter returns.
     */
    void RegisterVectoredTrapHook();

    /**
     * @brief Resolves the language handler of a frame, following UNW_FLAG_CHAININFO chains to the primary entry.
     * @param proc The WindowsProcess to read from.
     * @param imageBase The base address of the module.
     * @param unwindInfoRva The RVA of the UNWIND_INFO structure of the frame.
     * @param languageHandler Receives the absolute address of the language handler.
     * @param handlerData Receives the absolute address of the handler specific data.
     * @return True if a handler was found on the frame or anywhere along its chain, false otherwise.
     */
    static bool ResolveLanguageHandler(WindowsProcess& proc, uint64_t imageBase, uint32_t unwindInfoRva, uint64_t& languageHandler, uint64_t& handlerData);

    /**
     * @brief Performs a virtual unwind of the current frame based on the provided UNWIND_INFO and updates the context.
     * @param imageBase The base address of the module.
     * @param info The UNWIND_INFO struct for the current frame.
     * @param pUnwindInfo The address of the UNWIND_INFO in memory.
     * @param context The CONTEXT64 struct to update with the unwound state.
     */
    void VirtualUnwind(uint64_t imageBase, const UNWIND_INFO& info, uint64_t pUnwindInfo, CONTEXT64& context);};

#endif
