# Relocate %TEMP% to E: (junction swap)

The temp folder could not be renamed while the current Droid session held its
own log files open inside it. Contents were copied to `E:\Sys\SYSTEMKONSIK\Temp`
and npm/pnpm caches cleared, raising C: free space; the junction swap is the one
remaining step. Run this from a shell outside Droid (Win+R `powershell`), or have
an admin run it:

```powershell
$src = 'C:\Users\Admin\AppData\Local\Temp'
$dst = 'E:\Sys\SYSTEMKONSIK\Temp'
$old = 'C:\Users\Admin\AppData\Local\Temp.old'
robocopy $src $dst /E /NFL /NDL /NJH /NJS /R:0 /W:0 | Out-Null
if (Test-Path $old) { Remove-Item $old -Recurse -Force }
Rename-Item -Path $src -NewName 'Temp.old'
cmd /c mklink /J "$src" "$dst"
Remove-Item $old -Recurse -Force
```

Afterwards `Get-Item $env:TEMP | Select LinkType,Target` shows `Junction` ->
`E:\Sys\SYSTEMKONSIK\Temp`, and new processes write temp data to E:.

This file lives in the repo so the step survives the session; delete it once
the junction is in place.
