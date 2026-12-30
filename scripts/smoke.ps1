# HTTP smoke test for the authority (Windows PowerShell 5.1+).
#
# Builds idmeshd, starts it on a local port with a temporary data dir,
# calls the public endpoints and the admin API, then stops it.
#
# Usage (from the idmesh-authority directory):
#   powershell -ExecutionPolicy Bypass -File scripts/smoke.ps1

$ErrorActionPreference = 'Stop'
$env:VJOBS = '1'

$root = Split-Path -Parent $PSScriptRoot
$tmp = Join-Path $env:TEMP 'idmesh-smoke'
New-Item -ItemType Directory -Force $tmp | Out-Null
$v = if ($env:VEXE) { $env:VEXE } else { 'v' }

Push-Location $root
try {
    & $v -o "$tmp/idmeshd.exe" cmd/idmeshd
    if ($LASTEXITCODE -ne 0) { throw 'build failed' }

    $env:IDMESH_NODE_ID = 'idm:s1.corp'
    $env:IDMESH_LISTEN = '127.0.0.1:18080'
    $env:IDMESH_ADMIN_TOKEN = 'smoke-admin'
    $env:IDMESH_DATA_DIR = $tmp

    $proc = Start-Process -FilePath "$tmp/idmeshd.exe" `
        -ArgumentList '--config', "$tmp/missing.toml" `
        -NoNewWindow -RedirectStandardOutput "$tmp/out.log" `
        -RedirectStandardError "$tmp/err.log" -PassThru
    Start-Sleep -Seconds 3
    try {
        $health = curl.exe -s http://127.0.0.1:18080/healthz
        if ($health -ne 'ok') { throw "healthz returned '$health'" }

        $discovery = curl.exe -s http://127.0.0.1:18080/.well-known/identity-node.json
        if ($discovery -notmatch 'idm:s1.corp') { throw 'discovery lacks node id' }

        $jwks = curl.exe -s http://127.0.0.1:18080/oauth/jwks.json
        if ($jwks -notmatch 'Ed25519') { throw 'jwks lacks a key' }

        $federationStatus = curl.exe -s -o NUL -w '%{http_code}' http://127.0.0.1:18080/federation/v1/events
        if ($federationStatus -ne '401') { throw "federation without token returned $federationStatus" }

        $userBody = '{\"username\":\"alice\",\"password\":\"secret12345\",\"display_name\":\"Alice\"}'
        $user = curl.exe -s -X POST -H 'X-Admin-Token: smoke-admin' -H 'Content-Type: application/json' `
            -d $userBody `
            http://127.0.0.1:18080/admin/v1/users
        if ($user -notmatch 'alice@') { throw "user creation failed: $user" }

        $clientBody = '{\"client_id\":\"shop\",\"name\":\"Shop\",\"redirect_uris\":[\"http://shop.local/cb\"]}'
        $client = curl.exe -s -X POST -H 'X-Admin-Token: smoke-admin' -H 'Content-Type: application/json' `
            -d $clientBody `
            http://127.0.0.1:18080/admin/v1/clients
        if ($client -notmatch 'client_secret') { throw "client creation failed: $client" }

        $authorizeStatus = curl.exe -s -o NUL -w '%{http_code}' `
            'http://127.0.0.1:18080/oauth/authorize?client_id=shop&redirect_uri=http%3A%2F%2Fshop.local%2Fcb&response_type=code&state=x&code_challenge=abc&code_challenge_method=S256'
        if ($authorizeStatus -ne '200') { throw "authorize page returned $authorizeStatus" }

        Write-Output 'SMOKE OK'
    } finally {
        Stop-Process -Id $proc.Id -Force
    }
} finally {
    Pop-Location
}
