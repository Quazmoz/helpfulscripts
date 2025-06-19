<#
Get-Process -Name powershell | Get-ProcessWorkingDirectory
Get-Process -Id $ProcId | Get-ProcessWorkingDirectory

#>

function Get-ProcessWorkingDirectory {
    [CmdletBinding()]
    param (
        [Parameter(Mandatory=$true, ValueFromPipeline=$true, ValueFromPipelineByPropertyName=$true)]
        [System.Diagnostics.Process]$Process
    )

    begin {
        $signature = @'
[DllImport("kernel32.dll", SetLastError = true)]
public static extern IntPtr OpenProcess(uint dwDesiredAccess, bool bInheritHandle, uint dwProcessId);

[DllImport("kernel32.dll", SetLastError = true)]
[return: MarshalAs(UnmanagedType.Bool)]
public static extern bool CloseHandle(IntPtr hObject);

[DllImport("kernel32.dll", SetLastError = true)]
[return: MarshalAs(UnmanagedType.Bool)]
public static extern bool IsWow64Process(IntPtr hProcess, out bool Wow64Process);

[DllImport("ntdll.dll", SetLastError=true)]
public static extern int NtQueryInformationProcess(IntPtr processHandle, int processInformationClass, IntPtr processInformation, uint processInformationLength, out uint returnLength);

[DllImport("kernel32.dll", SetLastError=true)]
public static extern bool ReadProcessMemory(IntPtr hProcess, IntPtr lpBaseAddress, byte[] lpBuffer, int dwSize, out int lpNumberOfBytesRead);

// Constants
public const uint PROCESS_QUERY_LIMITED_INFORMATION = 0x1000;
public const uint PROCESS_VM_READ = 0x0010;
'@

        if (-not $global:ProcessHelper) {
            $global:ProcessHelper = Add-Type -MemberDefinition $signature -Name "ProcessHelper" -Namespace "Win32" -PassThru
        }
    }

    process {
        $handle = [IntPtr]::Zero
        $pbi = [IntPtr]::Zero
        try {
            $handle = $global:ProcessHelper::OpenProcess(
                $global:ProcessHelper::PROCESS_QUERY_LIMITED_INFORMATION -bor $global:ProcessHelper::PROCESS_VM_READ,
                $false,
                $Process.Id
            )

            if ($handle -eq [IntPtr]::Zero) { throw (New-Object System.ComponentModel.Win32Exception) }

            $isWow64 = $false
            if (-not $global:ProcessHelper::IsWow64Process($handle, [ref]$isWow64)) { throw (New-Object System.ComponentModel.Win32Exception) }
            
            if ($isWow64) {
                throw "Cannot get CWD from a 32-bit process (Wow64); this script only supports processes with the same architecture as the 64-bit host."
            }

            # Get Process Environment Block (PEB) address
            $pbiSize = [IntPtr]::Size * 6
            $pbi = [System.Runtime.InteropServices.Marshal]::AllocHGlobal($pbiSize)
            $retLength = 0
            $status = $global:ProcessHelper::NtQueryInformationProcess($handle, 0, $pbi, $pbiSize, [ref]$retLength)
            if ($status -ne 0) { throw "NtQueryInformationProcess failed with status: 0x$($status.ToString('X'))" }
            
            $pebAddress = [System.Runtime.InteropServices.Marshal]::ReadIntPtr($pbi, [IntPtr]::Size)

            # Get ProcessParameters address from PEB (offset 0x20 for 64-bit) by using the safe IntPtr.Add method
            $processParametersAddress = [System.IntPtr]::Add($pebAddress, 0x20)
            $processParametersPointer = [System.Runtime.InteropServices.Marshal]::ReadIntPtr($processParametersAddress)
            
            # Get the CurrentDirectory UNICODE_STRING address from ProcessParameters (offset 0x38 for 64-bit)
            $currentDirectoryUnicodeStringOffset = [System.IntPtr]::Add($processParametersPointer, 0x38)

            $buffer = New-Object byte[] 16 # Size of UNICODE_STRING struct
            [int]$bytesRead = 0
            if (-not $global:ProcessHelper::ReadProcessMemory($handle, $currentDirectoryUnicodeStringOffset, $buffer, $buffer.Length, [ref]$bytesRead)) {
                throw (New-Object System.ComponentModel.Win32Exception "Failed to read UNICODE_STRING")
            }

            $length = [BitConverter]::ToUInt16($buffer, 0)
            $cwdAddress = [System.Runtime.InteropServices.Marshal]::ReadIntPtr($buffer, 8)

            $cwdBuffer = New-Object byte[] $length
            if (-not $global:ProcessHelper::ReadProcessMemory($handle, $cwdAddress, $cwdBuffer, $cwdBuffer.Length, [ref]$bytesRead)) {
                throw (New-Object System.ComponentModel.Win32Exception "Failed to read directory string buffer")
            }

            $workingDirectory = [System.Text.Encoding]::Unicode.GetString($cwdBuffer)

            [PSCustomObject]@{
                ProcessId        = $Process.Id
                ProcessName      = $Process.Name
                WorkingDirectory = $workingDirectory
                Error            = $null
            }

        } catch {
            [PSCustomObject]@{
                ProcessId        = $Process.Id
                ProcessName      = $Process.Name
                WorkingDirectory = $null
                Error            = "Failed to get CWD. Reason: $($_.Exception.Message)"
            }
        } finally {
            if ($handle -ne [IntPtr]::Zero) { $global:ProcessHelper::CloseHandle($handle) }
            if ($pbi -ne [IntPtr]::Zero) { [System.Runtime.InteropServices.Marshal]::FreeHGlobal($pbi) }
        }
    }
}