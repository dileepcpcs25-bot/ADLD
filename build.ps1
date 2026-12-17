$ErrorActionPreference = "Stop"
$root = Split-Path -Parent $MyInvocation.MyCommand.Path
$as = (Get-Command as.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)
if (-not $as) { $as = @("C:\mingw64\bin\as.exe", "C:\msys64\ucrt64\bin\as.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1 }
$gcc = (Get-Command gcc.exe -ErrorAction SilentlyContinue | Select-Object -ExpandProperty Source -First 1)
if (-not $gcc) { $gcc = @("C:\mingw64\bin\gcc.exe", "C:\msys64\ucrt64\bin\gcc.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1 }
if (-not $as -or -not $gcc) { throw "Could not locate as.exe and gcc.exe on PATH or in standard MinGW/MSYS2 directories." }
$build = Join-Path $root "build"
if (!(Test-Path $build)) { New-Item -ItemType Directory -Path $build | Out-Null }

$modules = @("arch_vm", "elf_loader", "vm_interp", "vm_jit", "miniqemu")
foreach ($m in $modules) {
    $src = Join-Path $root "src\$m.s"
    $obj = Join-Path $build "$m.o"
    Write-Host "[AS] $m.s -> build\$m.o"
    & $as $src -o $obj
    if ($LASTEXITCODE -ne 0) { throw "Assembler failed on $m.s" }
}

Write-Host "[LD] miniqemu.exe"
& $gcc "$build\miniqemu.o" "$build\arch_vm.o" "$build\elf_loader.o" "$build\vm_interp.o" "$build\vm_jit.o" -lkernel32 -o "$root\miniqemu.exe"
if ($LASTEXITCODE -ne 0) { throw "Link failed on miniqemu.exe" }

Write-Host "Build succeeded: miniqemu.exe"
