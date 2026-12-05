# Renders the generative art of every article in _posts/ with headless Edge.
# Same slug, same picture: re-running is safe.
#   pwsh tools/covers/render.ps1            # covers, all posts  -> assets/img/covers/<slug>.png (1600x1000)
#   pwsh tools/covers/render.ps1 -Slug foo  # cover, one post
#   pwsh tools/covers/render.ps1 -Og        # social cards       -> assets/img/og/<slug>.png (1200x630)
# Each article picks its plate with `cover_motif:` in the front matter (see cover.html).
# Social cards take title, date and the first two stack items from the article's front matter;
# point the article's `image:` at /assets/img/og/<slug>.png.
param([string]$Slug, [switch]$Og)

$repo  = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$page  = (Join-Path $PSScriptRoot 'cover.html') -replace '\\', '/'
$out   = Join-Path $repo ($(if ($Og) { 'assets\img\og' } else { 'assets\img\covers' }))
$edge  = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
           "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $edge) { throw 'Microsoft Edge not found' }
New-Item -ItemType Directory -Force $out | Out-Null

$posts = Get-ChildItem (Join-Path $repo '_posts') -Filter '*.md' |
  Where-Object { -not $Slug -or $_.BaseName -match "^\d{4}-\d{2}-\d{2}-$([regex]::Escape($Slug))$" }

function Get-FrontMatter([string]$file, [string]$key) {
  $fm = ((Get-Content $file -Raw -Encoding utf8) -split '(?m)^---\s*$')[1]
  if ($fm -match "(?m)^${key}:\s*`"?(.*?)`"?\s*$") { $Matches[1] -replace '\\"', '"' }
}

foreach ($p in $posts) {
  $s   = $p.BaseName -replace '^\d{4}-\d{2}-\d{2}-', ''
  $png = Join-Path $out "$s.png"
  $motif = Get-FrontMatter $p.FullName 'cover_motif'
  if ($Og) {
    $date   = [datetime]::ParseExact(($p.BaseName.Substring(0, 10)), 'yyyy-MM-dd', $null).ToString('MMM d, yyyy', [Globalization.CultureInfo]::InvariantCulture)
    $kicker = ((Get-FrontMatter $p.FullName 'stack') -split ' · ' | Select-Object -First 2) -join ' · '
    $query  = 'mode=og&slug=' + [uri]::EscapeDataString($s) + '&motif=' + [uri]::EscapeDataString("$motif") +
              '&title=' + [uri]::EscapeDataString((Get-FrontMatter $p.FullName 'title')) +
              '&kicker=' + [uri]::EscapeDataString($kicker) + '&date=' + [uri]::EscapeDataString($date)
    $size   = '1200,630'
  } else {
    $query = 'mode=cover&slug=' + [uri]::EscapeDataString($s) + '&motif=' + [uri]::EscapeDataString("$motif")
    $size  = '1600,1000'
  }
  & $edge --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 `
          --virtual-time-budget=4000 --window-size=$size --screenshot="$png" "file:///$page`?$query" 2>&1 | Out-Null
  Write-Output "$s -> $png"
}
