#Requires -Version 5.1
# Starts the real console in Windows PowerShell 5.1 and records what an operator would see.
[CmdletBinding()]
param(
    [ValidateSet('module','wsus','launch','restart')][string]$Scenario='module',
    [int]$Seconds=20
)
$ErrorActionPreference='Stop'
$scriptPath=Join-Path $PSScriptRoot 'WSUS-Manager.ps1'
$desktop=Join-Path $env:WINDIR 'System32/WindowsPowerShell/v1.0/powershell.exe'

$probe=@'
param($Target,[double]$Seconds,$Culture,$ArgsJson)
Add-Type -AssemblyName System.Windows.Forms,System.Drawing
if ($Culture) {
    [Threading.Thread]::CurrentThread.CurrentCulture=$Culture
    [Threading.Thread]::CurrentThread.CurrentUICulture=$Culture
}
Add-Type @"
using System;
using System.Text;
using System.Collections.Generic;
using System.Runtime.InteropServices;
public static class Probe {
    delegate bool Callback(IntPtr h, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumThreadWindows(uint t, Callback c, IntPtr l);
    [DllImport("user32.dll")] static extern bool EnumChildWindows(IntPtr h, Callback c, IntPtr l);
    [DllImport("kernel32.dll")] static extern uint GetCurrentThreadId();
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetClassName(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll", CharSet=CharSet.Unicode)] static extern int GetWindowText(IntPtr h, StringBuilder s, int n);
    [DllImport("user32.dll")] static extern IntPtr PostMessage(IntPtr h, uint m, IntPtr w, IntPtr l);
    static string Cls(IntPtr h) { var s=new StringBuilder(256); GetClassName(h,s,256); return s.ToString(); }
    static string Txt(IntPtr h) { var s=new StringBuilder(4096); GetWindowText(h,s,4096); return s.ToString(); }
    public static string[] CloseMessageBoxes() {
        var found=new List<string>();
        EnumThreadWindows(GetCurrentThreadId(),(h,l)=>{
            if (Cls(h)=="#32770") {
                var text=Txt(h)+": ";
                EnumChildWindows(h,(c,x)=>{ if (Cls(c)=="Static") text+=Txt(c); return true; },IntPtr.Zero);
                found.Add(text);
                PostMessage(h,0x10,IntPtr.Zero,IntPtr.Zero);
            }
            return true;
        },IntPtr.Zero);
        return found.ToArray();
    }
}
"@
[Windows.Forms.Application]::add_ThreadException({ param($s,$e) Write-Host "PROBE THREADEXCEPTION $($e.Exception.GetType().Name): $($e.Exception.Message) || $($e.Exception.ErrorRecord.InvocationInfo.PositionMessage) || $($e.Exception.ErrorRecord.ScriptStackTrace)" })
$probeStart=[datetime]::UtcNow
$probeSeen=@{}; $probeSteps=@{Tab=0;Last=[datetime]::UtcNow}
$probeTimer=[Windows.Forms.Timer]::new(); $probeTimer.Interval=300
function ProbeTexts($control) {
    foreach ($c in $control.Controls) {
        if ($c -is [Windows.Forms.StatusStrip]) { foreach ($i in $c.Items) { if ($i.Text) { "status: $($i.Text)" } } }
        elseif ($c -is [Windows.Forms.Label] -and $c.Text -and $c.Visible) { "label: $($c.Text)" }
        ProbeTexts $c
    }
}
$probeTimer.Add_Tick({
    try {
        foreach ($m in [Probe]::CloseMessageBoxes()) { Write-Host "PROBE MESSAGEBOX $m" }
        $forms=@([Windows.Forms.Application]::OpenForms)
        $age=([datetime]::UtcNow-$probeStart).TotalSeconds
        foreach ($f in $forms) {
            foreach ($t in (ProbeTexts $f)) { if (!$probeSeen.ContainsKey($t)) { $probeSeen[$t]=1; Write-Host ("PROBE {0:N1}s {1}" -f $age,$t) } }
            if ($f.GetType().Name -like '*ThreadException*') { Write-Host "PROBE EXCEPTIONDIALOG"; $f.Close() }
        }
        if ($age -gt $Seconds*0.6) { $probeSteps.N++; if ($probeSteps.N % 5 -eq 1) { Write-Host "PROBE FORMS $(@($forms | ForEach-Object { $_.Text }) -join ' ; ')" } }
        $main=$forms | Where-Object { $_.Text -like 'WSUS Manager v*' } | Select-Object -First 1
        if ($main -and $age -gt $Seconds*0.6) {
            $tabControl=$main.Controls | ForEach-Object { if ($_ -is [Windows.Forms.SplitContainer]) { $_.Panel2.Controls[0] } }
            if ($probeSteps.Tab -lt $tabControl.TabPages.Count-1 -and $tabControl.Enabled) {
                $probeSteps.Tab++; $watch=[Diagnostics.Stopwatch]::StartNew(); $tabControl.SelectedIndex=$probeSteps.Tab; Write-Host "PROBE SWITCH $($watch.ElapsedMilliseconds) ms"
                Write-Host "PROBE TAB $($tabControl.SelectedTab.Text)"
            } elseif ($probeSteps.N % 5 -eq 1) { Write-Host "PROBE WAIT step=$($probeSteps.Tab) count=$($tabControl.TabPages.Count) enabled=$($tabControl.Enabled)" }
        }
        if ($age -gt $Seconds) {
            foreach ($f in $forms) { if (!$f.Modal -or $f.Text -notlike 'WSUS Manager v*') { $f.Close() } }
            if ($main) { Write-Host "PROBE CLOSING"; $main.Close() }
        }
    } catch { Write-Host "PROBE INTERNAL $($_.Exception.Message) $($_.InvocationInfo.PositionMessage)" }
})
$probeTimer.Start()
$launchArgs=@{}
if ($ArgsJson) { (ConvertFrom-Json $ArgsJson).PSObject.Properties | ForEach-Object { $launchArgs[$_.Name]=$_.Value } }
$global:Error.Clear()
try { & $Target @launchArgs } catch { Write-Host "PROBE STARTFAIL $($_.Exception.Message) || $($_.InvocationInfo.PositionMessage)" }
foreach ($e in $global:Error) { Write-Host "PROBE ERRORRECORD $($e.Exception.Message) || $($e.InvocationInfo.PositionMessage)" }
Write-Host 'PROBE END'
'@
$probePath=Join-Path $env:TEMP 'wsus-probe.ps1'
[IO.File]::WriteAllText($probePath,$probe,[Text.UTF8Encoding]::new($true))
function Run($name,$culture,$arguments) {
    Write-Host "##### $name"
    $json=if ($arguments) { (ConvertTo-Json $arguments -Compress).Replace('"','\"') } else { '' }
    $argLine="-NoProfile -STA -ExecutionPolicy Bypass -File `"$probePath`" -Target `"$scriptPath`" -Seconds $Seconds"
    if ($culture) { $argLine+=" -Culture $culture" }
    if ($json) { $argLine+=" -ArgsJson `"$json`"" }
    $out=Join-Path $env:TEMP 'probe-out.txt'; $err=Join-Path $env:TEMP 'probe-err.txt'
    $p=Start-Process $desktop -ArgumentList $argLine -PassThru -RedirectStandardOutput $out -RedirectStandardError $err -NoNewWindow
    if (!$p.WaitForExit(($Seconds+90)*1000)) { Write-Host 'TIMEOUT'; $p.Kill() }
    Get-Content $out; Get-Content $err
    Write-Host "exit=$($p.ExitCode)"
}
$cache=Join-Path $env:LOCALAPPDATA 'WSUS-Manager'
Write-Host "Scenario: $Scenario | Desktop policy: $(& $desktop -NoProfile -Command Get-ExecutionPolicy)"
switch ($Scenario) {
    'module' {
        & $desktop -NoProfile -Command 'Install-WindowsFeature UpdateServices-RSAT -IncludeAllSubFeature | Format-List Success,RestartNeeded,ExitCode'
        Run 'Module, no server' 'de-DE'
        Run 'Module, unknown remote server' 'de-DE' @{Server='wsus.invalid';UseSsl=$true}
    }
    'wsus' {
        Install-WindowsFeature UpdateServices -IncludeManagementTools | Format-List Success,ExitCode | Out-String | Write-Host
        New-Item C:\WSUS -ItemType Directory -Force | Out-Null
        & "$env:ProgramFiles\Update Services\Tools\wsusutil.exe" postinstall CONTENT_DIR=C:\WSUS | Out-String | Write-Host
        $server=Get-WsusServer
        foreach ($name in 'Pilot','Produktion') { [void]$server.CreateComputerTargetGroup($name) }
        $server | Format-List Name,PortNumber,Version | Out-String | Write-Host
        Run 'Real WSUS, first start' 'de-DE'
        Run 'Real WSUS, second start' 'de-DE'
        Run 'Real WSUS, explicit server' 'de-DE' @{Server=$env:COMPUTERNAME}
        Get-ChildItem $cache -Recurse -File | ForEach-Object { "--- $($_.FullName)"; Get-Content -LiteralPath $_.FullName -TotalCount 12 }
    }
    'restart' {
        $t=$null;$e=$null
        $ast=[Management.Automation.Language.Parser]::ParseFile($scriptPath,[ref]$t,[ref]$e)
        foreach ($n in 'ReadUserSessions','RestartEndpoint','CaseTime','RestartVerified','Bar','Button','Preview','RestartNeedsAcknowledgement','RestartPreviewLines','ConfirmRestart') {
            . ([scriptblock]::Create($ast.Find({param($i) $i -is [Management.Automation.Language.FunctionDefinitionAst] -and $i.Name -eq $n},$true).Extent.Text))
        }
        Enable-PSRemoting -Force -SkipNetworkProfileCheck | Out-Null
        $key='HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate'
        New-ItemProperty $key -Name SusClientId -Value 'runner-client' -Force | Out-Null
        $session=New-PSSession -ComputerName localhost
        $reader=${function:ReadUserSessions}.ToString()
        function Ask($request,$approved,$unknown,$id='runner-client') {
            try { Invoke-Command -Session $session -ScriptBlock ${function:RestartEndpoint} -ArgumentList @($id,$reader,$request,@($approved),$unknown) -ErrorAction Stop }
            catch { "THROWN $($_.Exception.GetType().Name): $($_.Exception.Message)" }
        }
        Write-Host '--- preview'; $p=Ask $false @() $false; $p | ConvertTo-Json | Write-Host
        Write-Host '--- wrong client'; Ask $true @() $false 'other' | Out-String | Write-Host
        Write-Host '--- unseen user'; Ask $true @('nobody') $false | Out-String | Write-Host
        Write-Host '--- request'; $r=Ask $true @($p.Sessions) (!$p.SessionsKnown); & shutdown.exe /a; Write-Host "abort exit=$LASTEXITCODE"
        $r | ConvertTo-Json | Write-Host
        Write-Host "verified without reboot: $(RestartVerified @{BootUtc=$p.BootUtc;RequestedUtc=$r.CheckedUtc} (Ask $false @() $false).BootUtc)"
        Add-Type -AssemblyName System.Windows.Forms,System.Drawing
        $form=[Windows.Forms.Form]::new(); $form.Font=[Drawing.Font]::new('Segoe UI',9.5); $form.Show()
        $highContrast=$false; $palette=@{Surface=[Drawing.Color]::FromArgb(240,245,250);Accent=[Drawing.Color]::Navy}
        $appIcon=[Drawing.SystemIcons]::Application; $supersededFilter=@{Margin=[Windows.Forms.Padding]::new(7,7,4,5)}
        $plans=@([pscustomobject]@{Name='pc-01.example.org';KB='5061234';Status='Ready';Sessions=@();SessionsKnown=$true;SessionStatus='No signed-in users.';RebootStatus='Windows Update reports a restart pending (not attributed to a KB).'}
            [pscustomobject]@{Name='pc-02.example.org';KB='5061234, 5062000';Status='Ready';Sessions=@('anna | Session 2 (RDP-Tcp#1) | Active','bernd | Session 3 () | Disconnected');SessionsKnown=$true;SessionStatus='Signed-in users found.';RebootStatus=''}
            [pscustomobject]@{Name='pc-03.example.org';KB='';Status='Blocked';Message='WinRM cannot complete the operation.';Sessions=@();SessionsKnown=$false})
        foreach ($case in 'cancel','accept','idle') {
            $steps=@{N=0;Case=$case}
            $timer=[Windows.Forms.Timer]::new(); $timer.Interval=400
            $timer.Add_Tick({
                $d=@([Windows.Forms.Application]::OpenForms) | Where-Object Text -eq 'Restart selected devices'
                if (!$d) { return }
                $steps.N++
                $c=@($d.Controls | ForEach-Object { $_.Controls })
                $go=$c | Where-Object Text -eq 'Restart now'; $box=$c | Where-Object { $_ -is [Windows.Forms.CheckBox] }
                if ($steps.N -eq 1) {
                    Write-Host "$($steps.Case): enabled=$($go.Enabled) ack=$([bool]$box) focus=$($d.ActiveControl.Text)"
                    if ($steps.Case -eq 'cancel') {
                        $b=[Drawing.Bitmap]::new($d.Width,$d.Height); $d.DrawToBitmap($b,[Drawing.Rectangle]::new(0,0,$d.Width,$d.Height))
                        $m=[IO.MemoryStream]::new(); $b.Save($m,[Drawing.Imaging.ImageFormat]::Png); Write-Host "PNG:$([Convert]::ToBase64String($m.ToArray()))"
                    }
                } elseif ($steps.N -eq 2) {
                    if ($box) { $box.Checked=$true; Write-Host "$($steps.Case): after ack enabled=$($go.Enabled)" }
                    if ($steps.Case -eq 'cancel') { ($c | Where-Object Text -eq 'Cancel').PerformClick() } else { $go.PerformClick() }
                }
            })
            $timer.Start(); $answer=ConfirmRestart $(if ($case -eq 'idle') { @($plans[0]) } else { $plans }); $timer.Dispose()
            Write-Host "$case -> $answer"
        }
    }
    'launch' {
        $zone=Join-Path $env:TEMP 'zone'; New-Item $zone -ItemType Directory -Force | Out-Null
        Copy-Item $scriptPath $zone; $z=Join-Path $zone 'WSUS-Manager.ps1'
        $ErrorActionPreference='Continue'
        foreach ($marked in $false,$true) {
            if ($marked) { Set-Content -LiteralPath $z -Stream Zone.Identifier -Value "[ZoneTransfer]`r`nZoneId=3" }
            foreach ($policy in 'Restricted','RemoteSigned') {
                foreach ($shell in $desktop,'pwsh') {
                    Write-Host "##### $shell | $policy | downloaded=$marked"
                    # Clear the inherited process policy so that the machine policy decides, as on an operator PC.
                    Remove-Item Env:PSExecutionPolicyPreference -ErrorAction SilentlyContinue
                    & $desktop -NoProfile -ExecutionPolicy Bypass -Command "Set-ExecutionPolicy $policy -Scope LocalMachine -Force" 2>&1 | Out-String | Write-Host
                    & $shell -NoProfile -File $z 2>&1 | Out-String | Write-Host
                    Write-Host "exit=$LASTEXITCODE"
                }
            }
        }
        exit 0
    }
}
exit 0
