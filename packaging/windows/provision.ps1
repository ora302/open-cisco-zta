# Rust-native provisioning for the open-cisco-zta Windows client.
#
# Creates the per-machine identity with `open-cisco-zta enroll`, so the target
# machine does NOT need the official Cisco Secure Client or Duo Desktop.
#
# Design rules:
#   * Validate before changing anything; stop on the first failure.
#   * Never destroy an existing identity without -Force.
#   * Enrollment is the only step that needs a browser: it completes the
#     corporate SSO and mints a PEM client certificate via Cisco ACME.
#
# Known server-side limit: Cisco ACME rejects certificate issuance for a device
# that never completed an official enrollment (`rejectedIdentifier`), even when
# its TPM computer key was self-created and DHA registration succeeded. That is
# a server policy, not a client bug; this script reports the failure verbatim
# and leaves the machine unprovisioned.
#
# Usage:
#   powershell -ExecutionPolicy Bypass -File provision.ps1 `
#       [-ExePath <stage>\open-cisco-zta.exe] [-ConfigDir ...] [-KeysDir ...] `
#       [-TokenFile <elb-sso-jwt>] [-SkipEnroll] [-AcceptNoPosture] [-Force]

[CmdletBinding(SupportsShouldProcess = $true, ConfirmImpact = 'Medium')]
param(
    [string]$ExePath,
    [string]$ConfigDir = 'C:\ProgramData\open-cisco-zta\config',
    [string]$KeysDir = 'C:\ProgramData\open-cisco-zta\keys',
    [string]$TokenFile,
    [switch]$SkipEnroll,
    [switch]$AcceptNoPosture,
    [switch]$Force
)

$ErrorActionPreference = 'Stop'

function Fail([string]$Message) {
    throw $Message
}

function Assert-Admin {
    # Well-known SID S-1-5-32-544 (built-in Administrators) avoids depending on
    # the localized enum member name.
    $principal = New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())
    $adminSid = New-Object Security.Principal.SecurityIdentifier('S-1-5-32-544')
    if (-not $principal.IsInRole($adminSid)) {
        Fail 'This script must run from an elevated (Administrator) PowerShell.'
    }
}

function Assert-SafePath([string]$Path, [string]$Name) {
    if ([string]::IsNullOrWhiteSpace($Path)) { Fail "$Name is empty." }
    $full = [IO.Path]::GetFullPath($Path).TrimEnd('\')
    if ($full -notmatch '^[A-Za-z]:\\') { Fail "$Name must be an absolute local path: $Path" }
    if ($full -match '^[A-Za-z]:$') { Fail "$Name must not be a drive root: $full" }
    if ($full -match '\\\.\.?(\\|$)') { Fail "$Name must not contain a relative segment: $full" }
    $parts = @($full -split '\\' | Where-Object { $_ -ne '' })
    if ($parts.Count -lt 3) { Fail "$Name must be at least two levels below the drive root: $full" }

    $blocked = @(
        $env:SystemRoot,
        (Join-Path $env:SystemRoot 'System32'),
        ('C:' + [char]92 + 'tmp'),
        ('C:' + [char]92 + 'Temp'),
        ('C:' + [char]92 + 'Users')
    )
    foreach ($b in $blocked) {
        if ([string]::IsNullOrWhiteSpace($b)) { continue }
        $b = $b.TrimEnd('\')
        if ($full -eq $b -or $full.StartsWith($b + '\', [StringComparison]::OrdinalIgnoreCase)) {
            Fail "$Name resolves to a blocked location: $full"
        }
    }
    return $full
}

function Test-PathOverlap([string]$A, [string]$B) {
    $a = $A.TrimEnd('\')
    $b = $B.TrimEnd('\')
    return ($a -eq $b) -or
        $a.StartsWith($b + '\', [StringComparison]::OrdinalIgnoreCase) -or
        $b.StartsWith($a + '\', [StringComparison]::OrdinalIgnoreCase)
}

function Set-StrictAclTree([string]$Path) {
    # Same policy as install.ps1: SYSTEM + Administrators only. Do NOT use /T:
    # on this Windows build it can leave freshly copied files with an empty
    # DACL (os error 5). Grant the directory first, then each entry.
    & icacls.exe $Path /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
    if ($LASTEXITCODE -ne 0) { Fail "icacls failed on $Path" }
    foreach ($d in @(Get-ChildItem -LiteralPath $Path -Recurse -Directory -Force -ErrorAction SilentlyContinue)) {
        & icacls.exe $d.FullName /inheritance:r /grant:r '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-544:(OI)(CI)F' | Out-Null
        if ($LASTEXITCODE -ne 0) { Fail "icacls failed on $($d.FullName)" }
    }
    foreach ($f in @(Get-ChildItem -LiteralPath $Path -Recurse -File -Force -ErrorAction SilentlyContinue)) {
        & icacls.exe $f.FullName /inheritance:r /grant:r '*S-1-5-18:F' '*S-1-5-32-544:F' | Out-Null
        if ($LASTEXITCODE -ne 0) { Fail "icacls failed on $($f.FullName)" }
    }
}

# ---------------------------------------------------------------------------
# 1. Preflight
# ---------------------------------------------------------------------------

Assert-Admin

if (-not $ExePath) {
    $staged = Join-Path $PSScriptRoot 'open-cisco-zta.exe'
    if (Test-Path -LiteralPath $staged) {
        $ExePath = $staged
    } else {
        $ExePath = 'C:\Program Files\open-cisco-zta\open-cisco-zta.exe'
    }
}
if (-not (Test-Path -LiteralPath $ExePath)) {
    Fail "Client binary not found: $ExePath (run from the build stage directory or pass -ExePath)"
}

# -Force removes ConfigDir recursively; refuse roots, system dirs and paths
# that are only one level below a drive root.
$ConfigDir = Assert-SafePath $ConfigDir 'ConfigDir'
$KeysDir = Assert-SafePath $KeysDir 'KeysDir'
if (Test-PathOverlap $ConfigDir $KeysDir) { Fail 'ConfigDir and KeysDir must not overlap.' }

$enrollFile = Join-Path $ConfigDir 'enrollment.json'
$certFile = Join-Path $ConfigDir 'client_cert.pem'
$keyFile = Join-Path $ConfigDir 'client_key.pem'

$existing = Test-Path -LiteralPath $enrollFile
if ($existing -and -not $SkipEnroll -and -not $Force) {
    Fail "Identity already exists: $enrollFile. Re-run with -SkipEnroll to only wire posture keys, or -Force to re-enroll."
}

if (-not $SkipEnroll) {
    # `enroll` registers the device against Duo's DHA with the machine's TPM
    # "SSE computer" key. The key pair can be self-created
    # (`open-cisco-zta tpm-create-key`) and DHA accepts it, but Cisco ACME
    # still refuses to issue a certificate to a device that never completed
    # official enrollment. Fail here with the real reason instead of six
    # minutes into an SSO round-trip.
    $duoKeys = 'C:\ProgramData\Duo\Keys'
    $computerKeys = @()
    if (Test-Path -LiteralPath $duoKeys) {
        $computerKeys = @(Get-ChildItem -LiteralPath $duoKeys -Filter 'privatekey-*' -File -ErrorAction SilentlyContinue)
    }
    if ($computerKeys.Count -eq 0) {
        Fail @"
No TPM computer key pair in $duoKeys (privatekey-*).
'open-cisco-zta enroll' performs the Duo DHA device registration with the
machine's TPM 'SSE computer' key. You can create one in place with:

    open-cisco-zta tpm-create-key --sign-test

DHA accepts a self-created key, but Cisco ACME still returns
rejectedIdentifier for a device that never completed official enrollment, so
this does not by itself provision a brand-new machine.

  * This machine already has an identity? Skip enrollment:
        provision.ps1 -SkipEnroll
  * Brand-new machine? The identity must be minted by an official enrollment
    first (see DEPLOY.md), then this bundle runs without the official client.
"@
    }
}

Write-Host "Client      : $ExePath"
Write-Host "ConfigDir   : $ConfigDir"
Write-Host "KeysDir     : $KeysDir"
Write-Host "Identity    : $(if ($existing) { 'existing' } else { 'absent' })"
Write-Host ''

# ---------------------------------------------------------------------------
# 2. Enroll (Rust). Creates enrollment.json + client_cert.pem + client_key.pem.
# ---------------------------------------------------------------------------

if (-not $SkipEnroll) {
    if ($Force -and (Test-Path -LiteralPath $ConfigDir)) {
        if ($PSCmdlet.ShouldProcess($ConfigDir, 'Remove the existing identity before re-enrolling')) {
            Remove-Item -LiteralPath $ConfigDir -Recurse -Force
        } else {
            return
        }
    }
    if (-not (Test-Path -LiteralPath $ConfigDir)) {
        if ($PSCmdlet.ShouldProcess($ConfigDir, 'Create the configuration directory')) {
            New-Item -ItemType Directory -Force -Path $ConfigDir | Out-Null
        } else {
            return
        }
    }

    if (-not $PSCmdlet.ShouldProcess($ExePath, 'Run Rust enrollment (browser SSO + Cisco ACME)')) {
        return
    }

    $enrollArgs = @('-c', $ConfigDir, 'enroll')
    if ($TokenFile) {
        if (-not (Test-Path -LiteralPath $TokenFile)) {
            Fail "Token file not found: $TokenFile"
        }
        $enrollArgs += @('--token-file', $TokenFile)
    }

    Write-Host '=== ENROLL ==='
    & $ExePath @enrollArgs
    if ($LASTEXITCODE -ne 0) {
        Fail "Enrollment failed (exit $LASTEXITCODE). If the log shows rejectedIdentifier, the Cisco ACME CA refused to issue for this self-enrolled device; that cannot be worked around client-side."
    }
}

# ---------------------------------------------------------------------------
# 3. Verify the issued identity
# ---------------------------------------------------------------------------

if (-not (Test-Path -LiteralPath $enrollFile)) {
    Fail "enrollment.json missing: $enrollFile. Run without -SkipEnroll first."
}

try {
    $enroll = Get-Content -LiteralPath $enrollFile -Raw | ConvertFrom-Json
} catch {
    Fail "enrollment.json is not valid JSON: $($_.Exception.Message)"
}
if ($enroll.cert_source -eq 'windows-store') {
    # Identity imported from the official client (machine store + TPM). Nothing
    # to validate here; install.ps1 checks the store entries.
    Write-Host '[+] identity: windows-store (imported from the official client)'
} else {
    foreach ($p in @($certFile, $keyFile)) {
        if (-not (Test-Path -LiteralPath $p)) {
            Fail "Enrollment incomplete, missing: $p"
        }
    }
    if ((Get-Content -LiteralPath $keyFile -Raw) -notmatch 'PRIVATE KEY') {
        Fail "client_key.pem does not look like a PEM private key: $keyFile"
    }
    Write-Host "[+] identity: PEM (enrollment.json + client_cert.pem + client_key.pem)"
}

# The private key landed in ConfigDir; restrict it before the install step.
if ($PSCmdlet.ShouldProcess($ConfigDir, 'Restrict ConfigDir ACL to SYSTEM + Administrators')) {
    Set-StrictAclTree $ConfigDir
    Write-Host '[+] ConfigDir ACL: SYSTEM + Administrators only'
}

# ---------------------------------------------------------------------------
# 4. ConfigSync must reach the ZTNA proxy with that identity
# ---------------------------------------------------------------------------

if ($PSCmdlet.ShouldProcess($ConfigDir, 'Validate ConfigSync against the ZTNA proxy')) {
    Write-Host '=== CONFIG SYNC ==='
    & $ExePath -c $ConfigDir sync
    if ($LASTEXITCODE -ne 0) {
        Fail "ConfigSync failed (exit $LASTEXITCODE). The certificate was issued but the proxy rejected it."
    }
}

# ---------------------------------------------------------------------------
# 5. Posture key pair
# ---------------------------------------------------------------------------

$private = $null
if (Test-Path -LiteralPath $KeysDir) {
    $private = Get-ChildItem -LiteralPath $KeysDir -Filter 'privatekey-zo-*' -File -ErrorAction SilentlyContinue |
        Sort-Object LastWriteTime -Descending | Select-Object -First 1
}

if (-not $private) {
    if (-not $AcceptNoPosture) {
        Fail @"
No posture key pair in $KeysDir.
The Rust identity does not create one: posture reports must be signed by the
TPM device key pair (privatekey-zo-* / publickey-zo-*). Without it posture
self-report is skipped and the device drops out of compliance after ~15-25 min.

  * Supply the key pair, then re-run with -SkipEnroll:
        Copy-Item <backup>\privatekey-zo-* $KeysDir\
        powershell -File provision.ps1 -SkipEnroll
  * Or accept the degraded state explicitly:  -AcceptNoPosture
"@
    }
    Write-Warning 'No posture key pair: posture self-report will be skipped (-AcceptNoPosture).'
} else {
    $pubName = $private.Name -replace '^privatekey', 'publickey'
    $public = Get-Item -LiteralPath (Join-Path $KeysDir $pubName) -ErrorAction SilentlyContinue
    if (-not $public) { Fail "Private key $($private.Name) has no matching $pubName in $KeysDir." }
    Write-Host "[+] posture key pair: $($private.Name) / $pubName"
}

# ---------------------------------------------------------------------------
# 6. Summary
# ---------------------------------------------------------------------------

Write-Host ''
Write-Host 'PROVISION OK'
Write-Host "ConfigDir : $ConfigDir"
Write-Host "KeysDir   : $KeysDir"
Write-Host 'Next      : install.ps1 -PayloadDir <this directory>'
