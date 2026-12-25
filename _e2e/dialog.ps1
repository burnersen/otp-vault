# Waits for a native file dialog, then types a path (or presses Escape).
param([string]$Text, [switch]$WaitOnly)
Add-Type @"
using System; using System.Text; using System.Runtime.InteropServices;
public class U { 
 public delegate bool P(IntPtr h, IntPtr l);
 [DllImport("user32.dll")] public static extern bool EnumWindows(P p, IntPtr l);
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetClassName(IntPtr h, StringBuilder s, int n);
 [DllImport("user32.dll", CharSet=CharSet.Unicode)] public static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
 [DllImport("user32.dll")] public static extern bool IsWindowVisible(IntPtr h);
 [DllImport("user32.dll")] public static extern bool SetForegroundWindow(IntPtr h);
 [DllImport("user32.dll")] public static extern uint GetWindowThreadProcessId(IntPtr h, out uint p);
 public static string Last="";
 public static IntPtr Find(){ IntPtr r=IntPtr.Zero; EnumWindows((h,l)=>{ var s=new StringBuilder(99); GetClassName(h,s,99); if(s.ToString()=="#32770"&&IsWindowVisible(h)){ var t=new StringBuilder(200); GetWindowText(h,t,200); uint p; GetWindowThreadProcessId(h,out p); try { if(System.Diagnostics.Process.GetProcessById((int)p).ProcessName!="otp-vault") return true; } catch { return true; } Last=t+" pid "+p; r=h; return false;} return true;}, IntPtr.Zero); return r; }
}
"@
Add-Type -AssemblyName System.Windows.Forms
$h=[IntPtr]::Zero
for($i=0;$i -lt 60 -and $h -eq [IntPtr]::Zero;$i++){ Start-Sleep -Milliseconds 250; $h=[U]::Find() }
if($h -eq [IntPtr]::Zero){ Write-Host "NO DIALOG"; exit 2 }
Start-Sleep -Milliseconds 1500
$pidn=[int](([U]::Last -split ' pid ')[-1]); $pn=(Get-Process -Id $pidn).ProcessName
Write-Host "dialog: $([U]::Last) ($pn)"
if($WaitOnly){ Write-Host "PID=$pidn"; exit 0 }
[void][U]::SetForegroundWindow($h); Start-Sleep -Milliseconds 300
if($Text){ [System.Windows.Forms.SendKeys]::SendWait(($Text -replace '[+^%~(){}]','{$0}')); Start-Sleep -Milliseconds 300; [System.Windows.Forms.SendKeys]::SendWait("{ENTER}") } else { [System.Windows.Forms.SendKeys]::SendWait("{ESC}") }
