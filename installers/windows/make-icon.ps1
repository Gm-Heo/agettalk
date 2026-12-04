# Makes every app icon source from the repository's icon.png. Run again after icon.png changes;
# the results are committed.
#   assets\windows\agettalk.ico, .res   installer and Windows exes (needs rc.exe, Windows SDK)
#   apps\desktop\assets\icon-256.png    admin program window
#   apps\mobile\assets\icon\icon-full.png  opaque square for Android and iOS; afterwards run
#                                          `dart run flutter_launcher_icons` in apps\mobile
# icon.png has faint coloured specks around the shape; they are cleared here, because dropping
# the alpha channel (iOS) would make them visible.
$ErrorActionPreference = 'Stop'
Add-Type -AssemblyName System.Drawing
Add-Type -ReferencedAssemblies System.Drawing -TypeDefinition @'
using System;
using System.Drawing;
using System.Drawing.Imaging;
using System.Runtime.InteropServices;
public static class IconClean {
    // Clears faint pixels and everything outside the shape; returns the shape's bounds (square).
    public static Rectangle Clean(Bitmap b) {
        var all = new Rectangle(0, 0, b.Width, b.Height);
        var d = b.LockBits(all, ImageLockMode.ReadWrite, PixelFormat.Format32bppArgb);
        var p = new byte[d.Stride * b.Height];
        Marshal.Copy(d.Scan0, p, 0, p.Length);
        var cols = new int[b.Width]; var rows = new int[b.Height];
        for (int y = 0; y < b.Height; y++)
            for (int x = 0; x < b.Width; x++)
                if (p[y * d.Stride + x * 4 + 3] >= 200) { cols[x]++; rows[y]++; }
        int need = b.Width / 5;
        int l = Array.FindIndex(cols, c => c > need), r = Array.FindLastIndex(cols, c => c > need);
        int t = Array.FindIndex(rows, c => c > need), u = Array.FindLastIndex(rows, c => c > need);
        for (int y = 0; y < b.Height; y++)
            for (int x = 0; x < b.Width; x++) {
                int a = y * d.Stride + x * 4 + 3;
                if (p[a] < 64 || x < l - 1 || x > r + 1 || y < t - 1 || y > u + 1) {
                    p[a] = 0; p[a - 1] = 0; p[a - 2] = 0; p[a - 3] = 0;
                }
            }
        Marshal.Copy(p, 0, d.Scan0, p.Length);
        b.UnlockBits(d);
        int side = Math.Max(r - l, u - t) + 1;
        return new Rectangle((l + r + 1 - side) / 2, (t + u + 1 - side) / 2, side, side);
    }
}
'@

$Root = (Resolve-Path (Join-Path $PSScriptRoot '..\..')).Path
$Out = Join-Path $Root 'assets\windows'
New-Item -ItemType Directory -Force -Path $Out | Out-Null

$loaded = [System.Drawing.Image]::FromFile((Join-Path $Root 'icon.png'))
$source = New-Object System.Drawing.Bitmap($loaded.Width, $loaded.Height, [System.Drawing.Imaging.PixelFormat]::Format32bppArgb)
$g = [System.Drawing.Graphics]::FromImage($source)
$g.DrawImage($loaded, 0, 0, $loaded.Width, $loaded.Height)
$g.Dispose(); $loaded.Dispose()
$shape = [IconClean]::Clean($source)

# Draws the part `$from` of the cleaned icon over a `$size` square, optionally on a background.
function New-Icon([int]$size, [System.Drawing.Rectangle]$from, $back) {
    $format = if ($back) { 'Format24bppRgb' } else { 'Format32bppArgb' }
    $bitmap = New-Object System.Drawing.Bitmap($size, $size, [System.Drawing.Imaging.PixelFormat]$format)
    $g = [System.Drawing.Graphics]::FromImage($bitmap)
    $g.InterpolationMode = [System.Drawing.Drawing2D.InterpolationMode]::HighQualityBicubic
    $g.PixelOffsetMode = [System.Drawing.Drawing2D.PixelOffsetMode]::HighQuality
    $g.CompositingQuality = [System.Drawing.Drawing2D.CompositingQuality]::HighQuality
    if ($back) {
        $brush = New-Object System.Drawing.Drawing2D.LinearGradientBrush(
            (New-Object System.Drawing.Rectangle(0, 0, $size, $size)), $back[0], $back[1], 60.0)
        $g.FillRectangle($brush, 0, 0, $size, $size)
        $brush.Dispose()
    }
    $wrap = New-Object System.Drawing.Imaging.ImageAttributes
    $wrap.SetWrapMode([System.Drawing.Drawing2D.WrapMode]::TileFlipXY)
    $g.DrawImage($source, (New-Object System.Drawing.Rectangle(0, 0, $size, $size)),
        $from.X, $from.Y, $from.Width, $from.Height, [System.Drawing.GraphicsUnit]::Pixel, $wrap)
    $g.Dispose()
    $bitmap
}
function Get-Png($bitmap) {
    $stream = New-Object System.IO.MemoryStream
    $bitmap.Save($stream, [System.Drawing.Imaging.ImageFormat]::Png)
    $bitmap.Dispose()
    , $stream.ToArray()
}

# Transparent icons keep a small margin around the shape.
$framed = $shape
$framed.Inflate([int]($shape.Width * 0.03), [int]($shape.Height * 0.03))
$sizes = 16, 20, 24, 32, 40, 48, 64, 128, 256
$images = foreach ($size in $sizes) { , (Get-Png (New-Icon $size $framed $null)) }
[System.IO.File]::WriteAllBytes((Join-Path $Root 'apps\desktop\assets\icon-256.png'), $images[-1])

# The phones cut their own corners: fill the whole square, with the shape's own colours behind
# its rounded corners, and crop its edge highlight away.
$inner = $shape
$inset = [int]($shape.Width * 0.018)
$inner.Inflate(-$inset, -$inset)
$top = $source.GetPixel($shape.X + [int]($shape.Width * 0.22), $shape.Y + [int]($shape.Height * 0.07))
$bottom = $source.GetPixel($shape.X + [int]($shape.Width * 0.30), $shape.Y + [int]($shape.Height * 0.93))
$full = New-Icon 1024 $inner @($top, $bottom)
$full.Save((Join-Path $Root 'apps\mobile\assets\icon\icon-full.png'), [System.Drawing.Imaging.ImageFormat]::Png)
$full.Dispose()
$source.Dispose()

# ICO container with PNG entries (Windows Vista and later).
$ico = New-Object System.IO.MemoryStream
$w = New-Object System.IO.BinaryWriter($ico)
$w.Write([uint16]0); $w.Write([uint16]1); $w.Write([uint16]$sizes.Count)
$offset = 6 + 16 * $sizes.Count
for ($i = 0; $i -lt $sizes.Count; $i++) {
    $dim = [byte]($sizes[$i] % 256)   # 0 means 256
    $w.Write($dim); $w.Write($dim); $w.Write([byte]0); $w.Write([byte]0)
    $w.Write([uint16]1); $w.Write([uint16]32)
    $w.Write([uint32]$images[$i].Length); $w.Write([uint32]$offset)
    $offset += $images[$i].Length
}
foreach ($image in $images) { $w.Write([byte[]]$image) }
$w.Flush()
[System.IO.File]::WriteAllBytes((Join-Path $Out 'agettalk.ico'), $ico.ToArray())

$rc = Get-ChildItem "${env:ProgramFiles(x86)}\Windows Kits\10\bin\*\x64\rc.exe" | Sort-Object FullName | Select-Object -Last 1
if (-not $rc) { throw 'rc.exe (Windows SDK) not found' }
Push-Location $Out
try {
    Set-Content -LiteralPath 'agettalk.rc' -Value '1 ICON "agettalk.ico"' -Encoding Ascii
    & $rc.FullName /nologo /fo agettalk.res agettalk.rc
    if ($LASTEXITCODE -ne 0) { throw "rc.exe failed ($LASTEXITCODE)" }
} finally { Pop-Location }
"shape: $shape"
