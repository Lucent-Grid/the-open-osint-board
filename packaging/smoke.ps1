# Starts the built TOOB.exe on a real Windows machine and checks that its window opens. Used by the GitHub workflows.
$ErrorActionPreference = 'Stop'
$log = 'backend/data/toob.log'
$app = Start-Process ./TOOB.exe -ArgumentList '--port', '5099' -PassThru
$open = $false
foreach ($i in 1..60) {
  Start-Sleep 2
  if ((Test-Path $log) -and (Select-String -Path $log -SimpleMatch '[window] Open' -Quiet)) { $open = $true; break }
  if ($app.HasExited) { break }
}
Start-Sleep 5
Add-Type -AssemblyName System.Windows.Forms, System.Drawing
$b = [System.Windows.Forms.Screen]::PrimaryScreen.Bounds
$p = New-Object System.Drawing.Bitmap $b.Width, $b.Height
[System.Drawing.Graphics]::FromImage($p).CopyFromScreen($b.Location, [System.Drawing.Point]::Empty, $b.Size)
$p.Save("$PWD/window.png")
if (Test-Path $log) { Get-Content $log -TotalCount 60 }
$v = (Invoke-RestMethod http://localhost:5099/api/status).version
Get-Process TOOB -ErrorAction SilentlyContinue | Stop-Process -Force
if (-not $open) { throw 'The window did not open' }
"TOOB $v opened in its own window"
