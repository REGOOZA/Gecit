# gecit.ico dosyasını üretir: yeşil zemin üzerinde kemerli geçit.
Add-Type -AssemblyName System.Drawing
$pngs = foreach ($s in 16,20,24,32,48,64,256) {
  $b = New-Object Drawing.Bitmap $s,$s; $g = [Drawing.Graphics]::FromImage($b); $g.SmoothingMode = 'AntiAlias'
  $p = New-Object Drawing.Drawing2D.GraphicsPath; $d = $s*0.44; $e = $s-$d
  $p.AddArc(0,0,$d,$d,180,90); $p.AddArc($e,0,$d,$d,270,90); $p.AddArc($e,$e,$d,$d,0,90); $p.AddArc(0,$e,$d,$d,90,90); $p.CloseFigure()
  $g.FillPath((New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(52,195,143))), $p)
  $a = New-Object Drawing.Drawing2D.GraphicsPath; $l=$s*0.27; $w=$s*0.46
  $a.AddArc($l,$s*0.20,$w,$w,180,180); $a.AddLine($l+$w,$s*0.80,$l,$s*0.80); $a.CloseFigure()
  $g.FillPath((New-Object Drawing.SolidBrush ([Drawing.Color]::FromArgb(12,31,24))), $a); $g.Dispose()
  $m = New-Object IO.MemoryStream; $b.Save($m,'Png'); ,@($s,$m.ToArray())
}
$o = New-Object IO.MemoryStream; $w = New-Object IO.BinaryWriter $o
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$pngs.Count); $off = 6+16*$pngs.Count
foreach ($x in $pngs) { $n=[byte]($x[0] % 256); $w.Write($n); $w.Write($n); $w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]32); $w.Write([uint32]$x[1].Length); $w.Write([uint32]$off); $off += $x[1].Length }
foreach ($x in $pngs) { $w.Write([byte[]]$x[1]) }
[IO.File]::WriteAllBytes("$PSScriptRoot\gecit.ico", $o.ToArray())
