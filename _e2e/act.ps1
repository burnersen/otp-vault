# act.ps1 <what> <pid>: crash = access violation in a thread of the process,
# toggle = left click on the tray icon, minimise = minimise the main window.
param([string]$What, [int]$Id)
Add-Type @"
using System; using System.Runtime.InteropServices;
public class A {
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern IntPtr FindWindow(string c, string t);
 [DllImport("user32.dll")] public static extern bool PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
 [DllImport("user32.dll")] public static extern bool ShowWindowAsync(IntPtr h, int n);
 [DllImport("kernel32.dll")] public static extern IntPtr OpenProcess(uint a, bool i, int p);
 [DllImport("kernel32.dll")] public static extern IntPtr CreateRemoteThread(IntPtr p, IntPtr a, IntPtr s, IntPtr f, IntPtr x, uint c, IntPtr t);
}
"@
switch ($What) {
 "crash" { $t=[A]::CreateRemoteThread([A]::OpenProcess(0x1FFFFF,$false,$Id),[IntPtr]::Zero,[IntPtr]::Zero,[IntPtr]0x10,[IntPtr]::Zero,0,[IntPtr]::Zero); Write-Host "crash thread $t in $Id ($((Get-Process -Id $Id -EA SilentlyContinue).ProcessName))" }
 "toggle" { $h=[A]::FindWindow("OtpVaultTrayWindow",[NullString]::Value); Write-Host "toggle $h $([A]::PostMessage($h,0x8001,[IntPtr]1,[IntPtr]0x202))" }
 "minimise" { $h=[A]::FindWindow([NullString]::Value,"otp-vault"); Write-Host "minimise $h $([A]::ShowWindowAsync($h,6))" }
 "restore" { $h=[A]::FindWindow([NullString]::Value,"otp-vault"); Write-Host "restore $h $([A]::ShowWindowAsync($h,9))" }
}
