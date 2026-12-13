# Remote signing helper for `cert_source = "remote"`.
#
# The macOS client keeps the certificate chain locally but the private key
# stays in this machine's TPM/CNG store. The client sends a framed TLS
# CertificateVerify message over its `ssh` child; this script signs
# SHA-256(message) with the certificate key and writes the raw 64-byte P1363
# signature back. It never exports the key.
#
# Frame:   uint32 LE length | message          (request)
#          uint32 LE length | raw signature    (response, 64 bytes for P-256)
#
# Usage:
#   powershell -NoProfile -ExecutionPolicy Bypass -File signer-serve.ps1 `
#       -Thumbprint A2491960E93263816259C3C46EADF4EA54ECCE20

param(
    [Parameter(Mandatory = $true)]
    [string]$Thumbprint
)

$ErrorActionPreference = 'Stop'

function Read-Exact {
    param(
        [System.IO.Stream]$Stream,
        [int]$Count
    )
    $buffer = New-Object byte[] $Count
    $offset = 0
    while ($offset -lt $Count) {
        $read = $Stream.Read($buffer, $offset, $Count - $offset)
        if ($read -le 0) {
            return $null
        }
        $offset += $read
    }
    return ,$buffer
}

try {
    $thumb = ($Thumbprint -replace '[\s:]', '').ToUpperInvariant()
    $store = New-Object System.Security.Cryptography.X509Certificates.X509Store('My', 'LocalMachine')
    $store.Open('ReadOnly')
    $cert = $store.Certificates |
        Where-Object { $_.Thumbprint -eq $thumb } |
        Select-Object -First 1
    if (-not $cert) {
        throw "certificate $thumb not found in LocalMachine\My"
    }
    $key = [System.Security.Cryptography.X509Certificates.ECDsaCertificateExtensions]::GetECDsaPrivateKey($cert)
    if (-not $key) {
        throw "certificate $thumb has no accessible ECDsa private key (run as an administrator/SYSTEM)"
    }
    if ($key.KeySize -ne 256) {
        throw "certificate $thumb uses a $($key.KeySize)-bit key; only P-256 is supported"
    }

    $sha = [System.Security.Cryptography.SHA256]::Create()
    $stdin = [Console]::OpenStandardInput()
    $stdout = [Console]::OpenStandardOutput()

    while ($true) {
        $lengthBytes = [byte[]](Read-Exact -Stream $stdin -Count 4)
        if ($lengthBytes.Length -ne 4) {
            break
        }
        $length = [BitConverter]::ToUInt32($lengthBytes, 0)
        # TLS 1.2 signs the full handshake transcript, which exceeds 1 KiB.
        if ($length -lt 1 -or $length -gt 65536) {
            throw "invalid frame length $length"
        }
        $message = [byte[]](Read-Exact -Stream $stdin -Count ([int]$length))
        if ($message.Length -ne $length) {
            break
        }

        $hash = $sha.ComputeHash($message)
        $signature = $key.SignHash($hash)   # ECDsaCng returns IEEE P1363 r||s
        if ($signature.Length -ne 64) {
            throw "unexpected signature length $($signature.Length)"
        }
        $outLength = [BitConverter]::GetBytes([uint32]$signature.Length)
        $stdout.Write($outLength, 0, 4)
        $stdout.Write($signature, 0, $signature.Length)
        $stdout.Flush()
    }
}
catch {
    [Console]::Error.WriteLine("signer-serve: $($_.Exception.Message)")
    exit 1
}
