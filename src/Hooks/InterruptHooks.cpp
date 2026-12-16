#include <torito/Hooks/InterruptHooks.hpp>
#include <torito/Core/Utils.hpp>
#include <torito/System/Process/ExceptionDispatcher.hpp>
#include <format>

/**
 * @brief Hook for 0x2E.
 * @param proc The WindowsProcess instance.
 * @param number The interrupt number.
 */
void InterruptHooks::Int2E(WindowsProcess& proc, uint32_t number) {
	proc.GetEngine()->WriteRegister<uint32_t>(UC_X86_REG_EAX, proc.windowsSystem->HandleSyscall(proc.GetEngine()->ReadRegister<uint32_t>(UC_X86_REG_EAX), proc, false));
	proc.GetEngine()->Stop();
}

/**
 * @brief Hook for 0x3.
 * @param proc The WindowsProcess instance.
 * @param number The interrupt number.
 */
void InterruptHooks::Int3(WindowsProcess& proc, uint32_t number) {
	uint64_t addr = proc.Is64Mode() ? proc.GetEngine()->ReadRegister<uint64_t>(UC_X86_REG_RIP) : proc.GetEngine()->ReadRegister<uint32_t>(UC_X86_REG_EIP);
	proc.LogProcess(LogLevel::InsnHook, "INT 0x3 -> Breakpoint exception.");

	ExceptionDispatcher dispatcher(proc);
	bool handled = dispatcher.DispatchException(proc.GetCurrentThreadId(), EXCEPTION_BREAKPOINT, addr, 0, {});

	if (handled) {
		// Mirrors RaiseException: ExceptionDispatcher already modified the context (redirected
		// execution into the guest's own handler), so FinishHook must not overwrite it
		proc.processInfo.isContextSwitching = true;
	} else {
		proc.LogProcess(LogLevel::Fatal, "Unhandled EXCEPTION_BREAKPOINT. Terminating process.");
		proc.processInfo.programExited = true;
		proc.processInfo.exitCode = EXCEPTION_BREAKPOINT;
		proc.GetEngine()->Stop();
	}
}
