# Renders the generative cover of every article in _posts/ to assets/img/covers/<slug>.png
# (1600x1000) using headless Edge. Same slug, same picture: re-running is safe.
#   pwsh tools/covers/render.ps1            # all posts
#   pwsh tools/covers/render.ps1 -Slug foo  # one post
param([string]$Slug)

$repo  = Resolve-Path (Join-Path $PSScriptRoot '..\..')
$page  = (Join-Path $PSScriptRoot 'cover.html') -replace '\\', '/'
$out   = Join-Path $repo 'assets\img\covers'
$edge  = @("${env:ProgramFiles(x86)}\Microsoft\Edge\Application\msedge.exe",
           "$env:ProgramFiles\Microsoft\Edge\Application\msedge.exe") | Where-Object { Test-Path $_ } | Select-Object -First 1
if (-not $edge) { throw 'Microsoft Edge not found' }
New-Item -ItemType Directory -Force $out | Out-Null

$slugs = if ($Slug) { @($Slug) } else {
  Get-ChildItem (Join-Path $repo '_posts') -Filter '*.md' |
    ForEach-Object { $_.BaseName -replace '^\d{4}-\d{2}-\d{2}-', '' }
}

foreach ($s in $slugs) {
  $png = Join-Path $out "$s.png"
  $url = "file:///$page" + '?mode=cover&slug=' + [uri]::EscapeDataString($s)
  & $edge --headless=new --disable-gpu --hide-scrollbars --force-device-scale-factor=1 `
          --virtual-time-budget=4000 --window-size=1600,1000 --screenshot="$png" $url 2>&1 | Out-Null
  Write-Output "$s -> $png"
}
