param(
    [Parameter(Mandatory=$true)][string]$ProcessList,
    [Parameter(Mandatory=$true)][string]$Output,
    [ValidateRange(10,7200)][int]$Seconds = 300,
    [ValidateRange(1,30)][int]$IntervalSeconds = 5
)
$ErrorActionPreference = 'Stop'
if (Test-Path -LiteralPath $Output) { throw 'Cost output already exists' }
$targets = ConvertFrom-Json -InputObject ([IO.File]::ReadAllText($ProcessList))
if (@($targets).Count -eq 0) { throw 'Explicit process ownership is required' }
Add-Type -TypeDefinition @'
using System;
using System.ComponentModel;
using System.Diagnostics;
using System.Runtime.InteropServices;
public static class LoomCostReadback {
 [StructLayout(LayoutKind.Sequential)] public struct Memory {
  public uint cb, PageFaultCount;
  public UIntPtr PeakWorkingSetSize, WorkingSetSize, QuotaPeakPagedPoolUsage,
   QuotaPagedPoolUsage, QuotaPeakNonPagedPoolUsage, QuotaNonPagedPoolUsage,
   PagefileUsage, PeakPagefileUsage, PrivateUsage, PrivateWorkingSetSize;
  public ulong SharedCommitUsage;
 }
 [StructLayout(LayoutKind.Sequential)] public struct IO {
  public ulong ReadOperations, WriteOperations, OtherOperations, ReadBytes, WriteBytes, OtherBytes;
 }
 [DllImport("psapi.dll", SetLastError=true)] static extern bool GetProcessMemoryInfo(IntPtr h, ref Memory m, uint size);
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetProcessIoCounters(IntPtr h, out IO io);
 [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetSystemTimes(out long idle, out long kernel, out long user);
 public static Memory ReadMemory(Process p) {
  Memory m = new Memory(); m.cb = (uint)Marshal.SizeOf(typeof(Memory));
  if (!GetProcessMemoryInfo(p.Handle, ref m, m.cb)) throw new Win32Exception();
  return m;
 }
 public static IO ReadIO(Process p) { IO io; if (!GetProcessIoCounters(p.Handle, out io)) throw new Win32Exception(); return io; }
 public static long[] SystemTimes() { long idle,kernel,user; if (!GetSystemTimes(out idle,out kernel,out user)) throw new Win32Exception(); return new long[]{idle,kernel,user}; }
}
'@
$owned = @()
foreach ($target in $targets) {
    $process = [Diagnostics.Process]::GetProcessById([int]$target.process_id)
    if ($process.StartTime.ToUniversalTime().Ticks -ne [long]$target.start_utc_ticks) { throw 'Owned process was replaced' }
    $owned += @{label=[string]$target.label; process=$process; start=[long]$target.start_utc_ticks}
}
$sampler = [Diagnostics.Process]::GetCurrentProcess()
$owned += @{label='sampler'; process=$sampler; start=$sampler.StartTime.ToUniversalTime().Ticks}
$clock = [Diagnostics.Stopwatch]::StartNew()
$writer = New-Object IO.StreamWriter($Output, $false, (New-Object Text.UTF8Encoding $false))
try {
    $next = 0.0
    do {
        $began = $clock.Elapsed.TotalSeconds
        $rows = @()
        foreach ($item in $owned) {
            $process = $item.process
            $process.Refresh()
            if ($process.HasExited -or $process.StartTime.ToUniversalTime().Ticks -ne $item.start) { throw 'Owned process exited during the declared window' }
            $memory = [LoomCostReadback]::ReadMemory($process)
            $io = [LoomCostReadback]::ReadIO($process)
            $rows += @{
                label=$item.label; process_id=$process.Id; start_utc_ticks=$item.start
                cpu_seconds=$process.TotalProcessorTime.TotalSeconds
                user_cpu_seconds=$process.UserProcessorTime.TotalSeconds
                kernel_cpu_seconds=$process.PrivilegedProcessorTime.TotalSeconds
                working_set_bytes=$memory.WorkingSetSize.ToUInt64()
                private_working_set_bytes=$memory.PrivateWorkingSetSize.ToUInt64()
                private_commit_bytes=$memory.PrivateUsage.ToUInt64()
                paged_pool_bytes=$memory.QuotaPagedPoolUsage.ToUInt64()
                nonpaged_pool_bytes=$memory.QuotaNonPagedPoolUsage.ToUInt64()
                handles=$process.HandleCount; threads=$process.Threads.Count
                io_read_bytes=$io.ReadBytes; io_write_bytes=$io.WriteBytes
                io_read_operations=$io.ReadOperations; io_write_operations=$io.WriteOperations
            }
        }
        $raw = Get-CimInstance Win32_PerfRawData_PerfOS_Processor -Filter "Name='_Total'"
        $system = [LoomCostReadback]::SystemTimes()
        $row = @{
            elapsed_seconds=$began; utc=[DateTime]::UtcNow.ToString('o')
            logical_processors=[Environment]::ProcessorCount; processes=$rows
            system_idle_100ns=$system[0]; system_kernel_100ns=$system[1]; system_user_100ns=$system[2]
            processor_raw=@{timestamp_100ns=$raw.Timestamp_Sys100NS; dpc_100ns=$raw.PercentDPCTime; interrupt_100ns=$raw.PercentInterruptTime; interrupts_per_sec_raw=$raw.InterruptsPersec}
            collection_wall_seconds=$clock.Elapsed.TotalSeconds-$began
        }
        $writer.WriteLine((ConvertTo-Json -InputObject $row -Depth 6 -Compress))
        $writer.Flush()
        $next += $IntervalSeconds
        $delay = [Math]::Min($next,[double]$Seconds)-$clock.Elapsed.TotalSeconds
        if ($delay -gt 0) { Start-Sleep -Milliseconds ([int]($delay*1000)) }
    } while ($began -lt $Seconds)
} finally {
    $writer.Dispose()
    foreach ($item in $owned) { $item.process.Dispose() }
}
