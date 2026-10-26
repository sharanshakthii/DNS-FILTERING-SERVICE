<#
  make_https_cert.ps1 -- one-time HTTPS setup for the PRJ_112 console.

      & "E:\prj112 (26)\prj112\tools\make_https_cert.ps1"

  Creates certs\server.crt and certs\server.key, which start.ps1 picks up
  automatically to serve the console at https://127.0.0.1:8000 with the
  browser padlock.

  How the trust is kept safe:
    * A small local certificate authority (CA) signs the server certificate,
      and Windows is asked to trust that CA for your user account only.
    * The CA is name-constrained: it can only ever vouch for localhost,
      127.0.0.0/8 and ::1, never for a real website.
    * The CA's private key is deleted as soon as the server certificate is
      signed, so nothing can use it to sign anything else.

  Windows shows a "Security Warning ... install this certificate?" box;
  choose Yes. Each laptop that runs the console runs this script once.
  The certs\ folder is excluded from git; the private key never leaves
  this machine.

  To undo: certmgr.msc > Trusted Root Certification Authorities >
  Certificates > delete "PRJ112 Local Dev CA", then delete certs\.
#>

$ErrorActionPreference = "Stop"

$ProjectRoot = Split-Path $PSScriptRoot -Parent
$CertDir     = Join-Path $ProjectRoot "certs"

$openssl = (Get-Command openssl -ErrorAction SilentlyContinue).Source
if (-not $openssl) {
    $openssl = @("$env:ProgramFiles\Git\usr\bin\openssl.exe",
                 "$env:ProgramFiles\Git\mingw64\bin\openssl.exe") |
               Where-Object { Test-Path $_ } | Select-Object -First 1
}
if (-not $openssl) { throw "openssl not found. It ships with Git for Windows; install Git and rerun." }

New-Item -ItemType Directory -Force $CertDir | Out-Null
$work = Join-Path $env:TEMP ("prj112-cert-" + [guid]::NewGuid())
New-Item -ItemType Directory $work | Out-Null

function Invoke-OpenSsl {
    # openssl writes progress to stderr, which Windows PowerShell 5.1 would
    # treat as an error under "Stop"; judge success by the exit code instead.
    $ErrorActionPreference = "Continue"
    $out = & $openssl @args 2>&1
    if ($LASTEXITCODE -ne 0) {
        $out | ForEach-Object { Write-Host "$_" }
        throw "openssl $($args[0]) failed (exit $LASTEXITCODE)"
    }
}

try {
    $caCnf = Join-Path $work "ca.cnf"
    @"
[req]
distinguished_name = dn
prompt = no
x509_extensions = v3_ca
[dn]
CN = PRJ112 Local Dev CA
O = PRJ_112 DNS Filtering Service
[v3_ca]
basicConstraints = critical, CA:TRUE, pathlen:0
keyUsage = critical, keyCertSign, cRLSign
subjectKeyIdentifier = hash
nameConstraints = critical, permitted;DNS:localhost, permitted;IP:127.0.0.0/255.0.0.0, permitted;IP:0:0:0:0:0:0:0:1/FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF:FFFF
"@ | Set-Content -Encoding ascii $caCnf

    $leafCnf = Join-Path $work "leaf.cnf"
    @"
[req]
distinguished_name = dn
prompt = no
[dn]
CN = localhost
O = PRJ_112 DNS Filtering Service
[v3_leaf]
basicConstraints = critical, CA:FALSE
keyUsage = critical, digitalSignature, keyEncipherment
extendedKeyUsage = serverAuth
subjectAltName = DNS:localhost, IP:127.0.0.1, IP:0:0:0:0:0:0:0:1
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
"@ | Set-Content -Encoding ascii $leafCnf

    $caKey  = Join-Path $work "ca.key"
    $caCrt  = Join-Path $CertDir "prj112-local-ca.crt"
    $key    = Join-Path $CertDir "server.key"
    $csr    = Join-Path $work "server.csr"
    $crt    = Join-Path $CertDir "server.crt"

    Invoke-OpenSsl req -x509 -new -newkey rsa:2048 -nodes -sha256 -days 397 `
        -keyout $caKey -out $caCrt -config $caCnf
    Invoke-OpenSsl req -new -newkey rsa:2048 -nodes -sha256 `
        -keyout $key -out $csr -config $leafCnf
    # 397 days: the longest validity browsers accept for a server certificate.
    Invoke-OpenSsl x509 -req -in $csr -CA $caCrt -CAkey $caKey -CAcreateserial -CAserial (Join-Path $work "ca.srl") `
        -days 397 -sha256 -out $crt -extfile $leafCnf -extensions v3_leaf
}
finally {
    # The CA key goes with the temp folder: nothing can sign another certificate.
    Remove-Item -Recurse -Force $work -ErrorAction SilentlyContinue
}

# Replace any CA from an earlier run, then trust the new one (current user only).
Get-ChildItem Cert:\CurrentUser\Root |
    Where-Object { $_.Subject -match "(^|, )CN=PRJ112 Local Dev CA(,|$)" } |
    ForEach-Object { Remove-Item $_.PSPath }
Write-Host "Windows will ask whether to install 'PRJ112 Local Dev CA'. Choose Yes." -ForegroundColor Yellow
Import-Certificate -FilePath $caCrt -CertStoreLocation Cert:\CurrentUser\Root | Out-Null

Write-Host "HTTPS certificate ready in $CertDir" -ForegroundColor Green
Write-Host "Restart the console with start.ps1 and open https://127.0.0.1:8000/login" -ForegroundColor Green
