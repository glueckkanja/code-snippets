<#
.SYNOPSIS
    Creates a self-signed certificate and exports it as PFX (with private key) and CER (public key).

.DESCRIPTION
    Creates a 4096-bit self-signed certificate in the current user's store, writes <CertName>.pfx
    (password protected) and <CertName>.cer (DER, public key only) to CertPath, prints the Base64
    value of the .cer (e.g. for the RealmJoin "Upload certificate (public key)" credential type),
    and removes the certificate from the local store once both files exist, so the PFX is the
    only copy of the private key.

    Windows only (PKI module: New-SelfSignedCertificate, Export-PfxCertificate, Export-Certificate).

.PARAMETER PfxPassword
    Password protecting the PFX, as plain string or SecureString. Optional: when not supplied a random
    12-character password is generated and printed once at the end.

.PARAMETER Subject
    Certificate subject, e.g. myapp.acme.com. Written as CN=<Subject>. Prompted for when not supplied.

.PARAMETER CertName
    File name (without extension) of the .pfx and .cer. Default: Subject with characters that are
    illegal in file names replaced by "_" (e.g. "*.acme.com" -> "_.acme.com"). Evaluated in the script body.

.PARAMETER CertPath
    Target folder for the files. Default: the Desktop of the current user. Created if missing.

.PARAMETER ValidityYears
    Validity in years. Default: 2.

.EXAMPLE
    .\Create-SelfSignedCertificate.ps1 -Subject myapp.acme.com

.EXAMPLE
    .\Create-SelfSignedCertificate.ps1 -Subject myapp.acme.com -CertName MyApp -CertPath C:\Temp -ValidityYears 1 -PfxPassword (Read-Host "PFX password" -AsSecureString)
#>
#Requires -Version 5.1

[CmdletBinding()]
param(
    [object]$PfxPassword,

    [Parameter(Mandatory = $true, HelpMessage = "Certificate subject e.g. myapp.acme.com")]
    [ValidateNotNullOrEmpty()]
    [string]$Subject,

    [string]$CertName,

    [string]$CertPath = [Environment]::GetFolderPath('Desktop'),

    [ValidateRange(1, 50)]
    [int]$ValidityYears = 2
)

$ErrorActionPreference = "Stop"

# PfxPassword: SecureString or plain string; a random 12-character one is generated when not supplied
$generatedPassword = $null
if ($null -eq $PfxPassword -or ($PfxPassword -is [string] -and [string]::IsNullOrEmpty($PfxPassword))) {
    # No ambiguous characters (0/O, 1/l/I); cryptographic RNG with rejection sampling (no modulo bias)
    $alphabet = 'ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz23456789!#%+-=?@'
    $limit = 256 - (256 % $alphabet.Length)
    $rng = [System.Security.Cryptography.RandomNumberGenerator]::Create()
    $buffer = New-Object byte[] 1
    $chars = New-Object System.Collections.Generic.List[char]
    while ($chars.Count -lt 12) {
        $rng.GetBytes($buffer)
        if ($buffer[0] -lt $limit) { $chars.Add($alphabet[$buffer[0] % $alphabet.Length]) }
    }
    $rng.Dispose()
    $generatedPassword = -join $chars
    $PfxPassword = ConvertTo-SecureString -String $generatedPassword -AsPlainText -Force
}
elseif ($PfxPassword -is [string]) {
    $PfxPassword = ConvertTo-SecureString -String $PfxPassword -AsPlainText -Force
}
elseif ($PfxPassword -isnot [System.Security.SecureString]) {
    throw "PfxPassword must be a string or a SecureString."
}

if ([string]::IsNullOrWhiteSpace($CertName)) {
    # Default: Subject with characters illegal in file names replaced by "_"
    $illegalChars = [regex]::Escape(-join [System.IO.Path]::GetInvalidFileNameChars())
    $CertName = ([regex]::Replace($Subject, "[$illegalChars]", '_')).Trim()
}
if ([string]::IsNullOrWhiteSpace($CertName)) { throw "CertName is empty after removing illegal characters. Please supply -CertName." }
if (-not (Test-Path -LiteralPath $CertPath)) { New-Item -ItemType Directory -Path $CertPath -Force | Out-Null }

$pfxFile = Join-Path $CertPath "$CertName.pfx"
$cerFile = Join-Path $CertPath "$CertName.cer"
foreach ($file in @($pfxFile, $cerFile)) {
    if (Test-Path -LiteralPath $file) { throw "'$file' already exists. Use another -CertName or -CertPath." }
}

$cert = New-SelfSignedCertificate -Subject "CN=$Subject" -CertStoreLocation Cert:\CurrentUser\My -KeyExportPolicy Exportable -KeySpec Signature -KeyLength 4096 -NotAfter (Get-Date).AddYears($ValidityYears)
try {
    Export-PfxCertificate -Cert $cert -FilePath $pfxFile -Password $PfxPassword | Out-Null
    Export-Certificate -Cert $cert -FilePath $cerFile | Out-Null
}
catch {
    Write-Warning "Export failed - the certificate stays in Cert:\CurrentUser\My ($($cert.Thumbprint))."
    throw
}

"Certificate Base64:"
[System.Convert]::ToBase64String([System.IO.File]::ReadAllBytes($cerFile))
if ($generatedPassword) { "PFX password (generated, shown only now): $generatedPassword" }
"Please find $CertName.cer and $CertName.pfx in $CertPath (valid until $($cert.NotAfter.ToString('yyyy-MM-dd')), thumbprint $($cert.Thumbprint))"

# Both files exist -> the PFX is the only copy of the private key, remove it from the local store.
if ((Test-Path -LiteralPath $cerFile) -and (Test-Path -LiteralPath $pfxFile)) {
    Remove-Item "Cert:\CurrentUser\My\$($cert.Thumbprint)"
}
