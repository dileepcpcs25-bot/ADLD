# Mini-QEMU (`XenoSandbox`) — Native x86-64 Dynamic Binary Translator & Malware Sandbox

**ADLD & CO Lab Domain b Project:** Pure Intel/AMD x86-64 Assembly CPU Virtual Machine, live JIT Machine-Code Emitter, and Memory-Safe Malware Detonation Sandbox.

## Native Assembly Architecture (`src/`)
- [arch_vm.s](file:///C:/Users/Admin/.gemini/antigravity/scratch/miniqemu-asm/src/arch_vm.s): `CPUID` ISA & NX/XD hardware probe, serialized `LFENCE; RDTSC` timer, and SSE4.2 hardware `CRC32C` segment fingerprinting.
- [elf_loader.s](file:///C:/Users/Admin/.gemini/antigravity/scratch/miniqemu-asm/src/elf_loader.s): ELF32 (`EM_RISCV`) binary parser, `VirtualAlloc` 1 MiB guest RAM manager, and Syscall Firewall (`SYS_WRITE`, `SYS_EXIT`, blocking `SYS_SOCKET`/`OPENAT`/`EXECVE`).
- [vm_interp.s](file:///C:/Users/Admin/.gemini/antigravity/scratch/miniqemu-asm/src/vm_interp.s): Scalar x86-64 fetch-decode-execute RV32IM interpreter with opcode profiling and memory bounds/W^X checks.
- [vm_jit.s](file:///C:/Users/Admin/.gemini/antigravity/scratch/miniqemu-asm/src/vm_jit.s): Live x86-64 Dynamic Binary Translator emitting raw `REX`/`ModRM`/`SIB` bytes into `VirtualAlloc(PAGE_READWRITE)` → `VirtualProtect(PAGE_EXECUTE_READ)` (`W^X`) pages with inline bounds guards, W^X store guards, 4KB page heatmap counters, and self-loop chaining.
- [miniqemu.s](file:///C:/Users/Admin/.gemini/antigravity/scratch/miniqemu-asm/src/miniqemu.s): Dual-engine equivalence verifier (`--mode compare --dump-jit`), register/heatmap reporter, and native x86-64 block hex dumper.

## Build & Run
```powershell
cd C:\Users\Admin\.gemini\antigravity\scratch\miniqemu-asm
powershell -ExecutionPolicy Bypass -File build.ps1
powershell -ExecutionPolicy Bypass -File run_miniqemu.ps1
powershell -ExecutionPolicy Bypass -File launch_ui.ps1
```
