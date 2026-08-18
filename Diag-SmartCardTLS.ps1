<#
.SYNOPSIS
    Diagnoses TLS client-certificate authentication with a smart card (Windows 11).

.DESCRIPTION
    Collects the state of the smart card, the Windows certificate store, browser
    configuration and the network path, then probes the target server to read the
    list of certificate authorities it accepts. Compares that list against the
    user's certificates and issues a reasoned finding.

    Produces a full session log, a JSON file and an HTML report.

.PARAMETER Url
    URL of the affected site. Prompted for if omitted.

.PARAMETER OutputDir
    Output folder. Defaults to Desktop\Diag-SmartCardTLS_<host>_<timestamp>.

.PARAMETER Proxy
    Force a proxy (host:port) instead of the system one.

.PARAMETER NoProxy
    Ignore proxy configuration and force a direct connection.

.PARAMETER NonInteractive
    Skip the guided questions. Automatic collection only.

.PARAMETER SkipProbe
    Make no network connection to the target site.

.PARAMETER CheckUrls
    Extra URLs or host names to resolve against this machine's automatic-selection rules.
    For each one the report states, per browser family, whether a certificate is used
    without a dialog and which one: the Chrome/Edge policy rules, and the per-site choices
    Firefox has been told to remember.

.PARAMETER AnswersFile
    Path to the preset answers file. Defaults to guided-answers.json next to the script.
    Besides the guided answers, its "options" node can preset -Url, -CheckUrls and
    -LiveAuthTest:

        "options": {
            "url": "https://site.example.com/app",
            "checkUrls": ["https://www.site1.com", "intranet.example.org"],
            "liveAuthTest": false
        }

    A value given on the command line always wins over the file; null or absent means
    "not configured". The file never enables liveAuthTest on its own.

.PARAMETER SmartCardOnly
    Restrict the live authentication test to certificates whose key is held on a smart
    card. Off by default: a certificate that looks irrelevant is the control group, and
    two unrelated certificates drawing the same reply is what shows none was sent. If no
    offerable certificate is on a card, nothing is tested and the report says so.

.EXAMPLE
    .\Diag-SmartCardTLS.ps1 -Url https://site.example.com/app

.EXAMPLE
    .\Diag-SmartCardTLS.ps1 -Url https://site.example.com/app -LiveAuthTest -SmartCardOnly

.NOTES
    No administrator rights required. No system changes: this script is read-only.
#>

[CmdletBinding()]
param(
    [string] $Url,
    [string] $OutputDir,
    [string] $Proxy,
    [switch] $NoProxy,
    [switch] $NonInteractive,
    [switch] $SkipProbe,
    [switch] $NoCertExport,
    [string] $AnswersFile,
    [switch] $LiveAuthTest,
    [switch] $SmartCardOnly,
    [string[]] $CheckUrls
)

$ErrorActionPreference = 'Continue'
$ProgressPreference    = 'SilentlyContinue'

$script:VERSION        = '1.0'
$script:OID_CLIENTAUTH = '1.3.6.1.5.5.7.3.2'

#region ---------------------------------------------------------- infrastructure

$script:R = [ordered]@{
    Meta         = [ordered]@{}
    System       = [ordered]@{}
    Services     = @()
    Readers      = @()
    Middleware   = @()
    CertStores   = @()
    Certificates = @()
    Browsers     = [ordered]@{}
    Network      = [ordered]@{}
    Probe        = [ordered]@{}
    LiveAuth     = $null
    LiveAuthExcluded = 0
    Findings     = @()
    Guided       = @()
    Attachments  = @()
}

function Write-Section($Text) {
    Write-Host ''
    Write-Host ('  ' + $Text) -ForegroundColor Cyan
    Write-Host ('  ' + ('-' * $Text.Length)) -ForegroundColor DarkCyan
}

function Write-Info($Text) { Write-Host "    $Text" -ForegroundColor Gray }
function Write-Ok($Text)   { Write-Host "    [ok]  $Text" -ForegroundColor Green }
function Write-Warn($Text) { Write-Host "    [!]   $Text" -ForegroundColor Yellow }
function Write-Fail($Text) { Write-Host "    [X]   $Text" -ForegroundColor Red }

# Records a reasoned finding. Level: critical | warning | info | ok | inconclusive
function Add-Finding {
    param(
        [Parameter(Mandatory)][string] $Level,
        [Parameter(Mandatory)][string] $Title,
        [string]   $Detail   = '',
        [string[]] $Evidence = @(),
        [string]   $Action   = '',
        # Background detail: still recorded in full, but folded away at the end of the
        # report so it does not compete with the findings that need a decision.
        [switch]   $Collapsed
    )
    $script:R.Findings += [pscustomobject]@{
        Level     = $Level
        Title     = $Title
        Detail    = $Detail
        Evidence  = $Evidence
        Action    = $Action
        Collapsed = [bool]$Collapsed
    }
    switch ($Level) {
        'critical'     { Write-Fail $Title }
        'warning'      { Write-Warn $Title }
        'inconclusive' { Write-Warn $Title }
        'ok'           { Write-Ok   $Title }
        default        { Write-Info $Title }
    }
}

# Runs a binary with a timeout, returning stdout+stderr and never blocking the script.
function Invoke-External {
    param(
        [Parameter(Mandatory)][string] $Program,
        [string[]] $Arguments = @(),
        [int]      $TimeoutMs = 20000
    )
    try {
        $psi = New-Object System.Diagnostics.ProcessStartInfo
        $psi.FileName               = $Program
        $psi.Arguments              = ($Arguments -join ' ')
        $psi.RedirectStandardOutput = $true
        $psi.RedirectStandardError  = $true
        $psi.UseShellExecute        = $false
        $psi.CreateNoWindow         = $true
        $p = [System.Diagnostics.Process]::Start($psi)
        $so = $p.StandardOutput.ReadToEndAsync()
        $se = $p.StandardError.ReadToEndAsync()
        if (-not $p.WaitForExit($TimeoutMs)) {
            try { $p.Kill() } catch {}
            return "[timed out after $([int]($TimeoutMs/1000)) s]"
        }
        $out = $so.Result
        $err = $se.Result
        if ($err) { $out = $out + "`n[stderr]`n" + $err }
        return $out
    } catch {
        return "[execution failed: $($_.Exception.Message)]"
    }
}

function Save-Attachment {
    param([string] $Name, [string] $Content)
    $path = Join-Path $script:OutDir $Name
    try {
        Set-Content -LiteralPath $path -Value $Content -Encoding UTF8 -ErrorAction Stop
        $script:R.Attachments += $Name
    } catch {
        Write-Warn "Could not write $Name : $($_.Exception.Message)"
    }
}

$script:PresetAnswers  = @{}
$script:AnswersToWrite = [ordered]@{}
$script:AnswersPath    = $null
$script:AnswersDirty   = $false

# Answers are keyed by a stable Id, never by the question text, so rewording a question
# does not orphan an answer already recorded in the file.
function Ask-Guided {
    param(
        [Parameter(Mandatory)][string] $Id,
        [Parameter(Mandatory)][string] $Question,
        [string] $Hint = ''
    )
    $answer = $null
    $source = 'typed'

    if ($script:PresetAnswers.ContainsKey($Id) -and $null -ne $script:PresetAnswers[$Id]) {
        $answer = [string]$script:PresetAnswers[$Id]
        $source = 'file'
        Write-Host ''
        Write-Host "  > $Question" -ForegroundColor White
        Write-Host "    $answer" -ForegroundColor DarkCyan
        Write-Host "    (preset)" -ForegroundColor DarkGray
    }
    elseif ($NonInteractive) {
        return $null
    }
    else {
        Write-Host ''
        Write-Host "  > $Question" -ForegroundColor White
        if ($Hint) { Write-Host "    $Hint" -ForegroundColor DarkGray }
        $answer = Read-Host '    Answer'
        $script:AnswersDirty = $true
    }

    $script:R.Guided += [pscustomobject]@{
        Time     = (Get-Date).ToString('s')
        Id       = $Id
        Question = $Question
        Answer   = $answer
        Source   = $source
    }
    $script:AnswersToWrite[$Id] = [ordered]@{ question = $Question; answer = $answer }
    return $answer
}

function Resolve-AnswersPath {
    if ($AnswersFile) { return $AnswersFile }
    # Next to the script, not in the output folder: the output folder is timestamped
    # per run, so a file left there would never be found again.
    $base = if ($PSScriptRoot) { $PSScriptRoot } else { (Get-Location).Path }
    return (Join-Path $base 'guided-answers.json')
}

function ConvertTo-PresetBool {
    # Returns @{ Ok = ...; Value = ... }. A value that is neither recognisably true nor
    # false is rejected rather than coerced: silently reading "maybe" as false would turn
    # a requested live test into a skipped one with no trace.
    param($Raw)
    if ($null -eq $Raw) { return @{ Ok = $true; Value = $null } }
    if ($Raw -is [bool]) { return @{ Ok = $true; Value = $Raw } }
    $s = ([string]$Raw).Trim().ToLowerInvariant()
    if ($s -eq '') { return @{ Ok = $true; Value = $null } }
    if ('true','yes','y','1','on'   -contains $s) { return @{ Ok = $true; Value = $true } }
    if ('false','no','n','0','off'  -contains $s) { return @{ Ok = $true; Value = $false } }
    return @{ Ok = $false; Value = $null }
}

$script:PresetOptionNotes = @()
$script:PresetOptionsRaw  = $null

function Import-PresetOptions {
    # Read the "options" node BEFORE anything depends on -Url: the output folder name, the
    # probe and the whole report derive from it. Messages are collected rather than printed
    # because the transcript does not exist yet at this point - they are emitted once the
    # log is running, so session.log records what the file changed.
    #
    # A parameter given on the command line always wins. The script's own
    # $PSBoundParameters is what makes that exact - it distinguishes "not passed" from
    # "passed empty or false", which a truth test cannot - and it must be handed in:
    # inside a function $PSBoundParameters describes THAT function, not the script.
    # IDictionary, not hashtable: $PSBoundParameters is a PSBoundParametersDictionary.
    param([System.Collections.IDictionary] $Bound = @{})

    $script:AnswersPath = Resolve-AnswersPath
    if (-not (Test-Path -LiteralPath $script:AnswersPath)) { return }

    $doc = $null
    try { $doc = (Get-Content -LiteralPath $script:AnswersPath -Raw -ErrorAction Stop) | ConvertFrom-Json -ErrorAction Stop }
    catch {
        $script:PresetOptionNotes += "Cannot read $($script:AnswersPath) ($($_.Exception.Message)) - options ignored"
        return
    }
    if (($doc.PSObject.Properties.Name -notcontains 'options') -or (-not $doc.options)) { return }
    $o = $doc.options
    $script:PresetOptionsRaw = $o

    if ($o.PSObject.Properties.Name -contains 'url' -and $o.url) {
        if ($Bound.ContainsKey('Url')) {
            $script:PresetOptionNotes += "options.url ignored: -Url was given on the command line"
        } else {
            $script:Url = [string]$o.url
            $script:PresetOptionNotes += "options.url applied: $($script:Url)"
        }
    }

    if ($o.PSObject.Properties.Name -contains 'checkUrls' -and $o.checkUrls) {
        if ($Bound.ContainsKey('CheckUrls')) {
            $script:PresetOptionNotes += "options.checkUrls ignored: -CheckUrls was given on the command line"
        } else {
            # A JSON array is the documented form; a single string and a comma-separated
            # string are accepted too, because both are what people actually type.
            $list = @()
            if ($o.checkUrls -is [string]) { $list = @($o.checkUrls -split ',') }
            else                           { $list = @($o.checkUrls) }
            $list = @($list | ForEach-Object { ([string]$_).Trim() } | Where-Object { $_ })
            if ($list.Count -gt 0) {
                $script:CheckUrls = $list
                $script:PresetOptionNotes += "options.checkUrls applied: $($list -join ', ')"
            }
        }
    }

    if ($o.PSObject.Properties.Name -contains 'liveAuthTest') {
        $b = ConvertTo-PresetBool -Raw $o.liveAuthTest
        if (-not $b.Ok) {
            $script:PresetOptionNotes += "options.liveAuthTest is not a boolean ('$($o.liveAuthTest)') - ignored, the live test will NOT run"
        } elseif ($null -ne $b.Value) {
            if ($Bound.ContainsKey('LiveAuthTest')) {
                $script:PresetOptionNotes += "options.liveAuthTest ignored: -LiveAuthTest was given on the command line"
            } else {
                $script:LiveAuthTest = [switch]$b.Value
                # Worth saying out loud: this one uses the private key and makes Windows
                # ask for the card PIN, so it must never be a silent side effect of a file.
                if ($b.Value) { $script:PresetOptionNotes += 'options.liveAuthTest applied: the live test WILL run and Windows will ask for the card PIN' }
                else          { $script:PresetOptionNotes += 'options.liveAuthTest applied: false' }
            }
        }
    }
}

function Initialize-GuidedAnswers {
    $script:PresetAnswers  = @{}
    $script:AnswersToWrite = [ordered]@{}
    $script:AnswersDirty   = $false

    if (-not $script:AnswersPath) { $script:AnswersPath = Resolve-AnswersPath }
    $script:R.Meta.AnswersFile = $script:AnswersPath

    if (-not (Test-Path -LiteralPath $script:AnswersPath)) { return }
    try {
        $doc = (Get-Content -LiteralPath $script:AnswersPath -Raw -ErrorAction Stop) | ConvertFrom-Json -ErrorAction Stop
        $node = if ($doc.answers) { $doc.answers } else { $doc }
        foreach ($p in $node.PSObject.Properties) {
            if ($p.Name -like '_*') { continue }
            $v = $p.Value
            # Accept both {"id":{"question":...,"answer":...}} and the flat {"id":"answer"}.
            $a = if ($null -ne $v -and $v.PSObject.Properties.Name -contains 'answer') { $v.answer } else { $v }
            if ($null -ne $a) { $script:PresetAnswers[$p.Name] = [string]$a }
        }
        Write-Info "Preset answers loaded from $($script:AnswersPath) ($($script:PresetAnswers.Count) of 7)"
    } catch {
        Write-Warn "Cannot read $($script:AnswersPath) ($($_.Exception.Message)) - the questions will be asked"
    }
}

function Complete-GuidedAnswers {
    if (-not $script:AnswersPath -or $script:AnswersToWrite.Count -eq 0) { return }
    # Only write when something was actually typed, or when no file exists yet: a curated
    # file that fully answered this run is left exactly as the operator wrote it.
    $exists = Test-Path -LiteralPath $script:AnswersPath
    if ($exists -and -not $script:AnswersDirty) { return }
    # The options node is carried across verbatim. Rewriting the file because an answer was
    # typed must never silently discard the operator's run configuration - that would be a
    # data-loss bug that only shows up on the NEXT run, when the target quietly changes.
    $options = $script:PresetOptionsRaw
    if (-not $options) {
        # No options yet: write the keys out as nulls so the feature is discoverable, and
        # so nothing is enabled that the operator did not ask for. In particular
        # liveAuthTest stays null - it uses the private key and prompts for the card PIN,
        # which must never switch itself on because a previous run happened to use it.
        $options = [ordered]@{ url = $null; checkUrls = @(); liveAuthTest = $null }
    }
    $doc = [ordered]@{
        _note    = 'Preset answers for Diag-SmartCardTLS. Delete an entry, or set its answer to null, to be asked again next run. Ids are stable; the question text is repeated for readability only.'
        _options = 'options: url (string), checkUrls (array of strings), liveAuthTest (true/false). A value given on the command line always wins over the file. null or absent means "not configured".'
        options  = $options
        answers  = $script:AnswersToWrite
    }
    try {
        $doc | ConvertTo-Json -Depth 6 | Set-Content -LiteralPath $script:AnswersPath -Encoding UTF8 -ErrorAction Stop
        if ($exists) { Write-Ok "Answers updated in $($script:AnswersPath)" }
        else         { Write-Ok "Answers saved to $($script:AnswersPath) - reused on the next run" }
    } catch {
        Write-Warn "Cannot write $($script:AnswersPath): $($_.Exception.Message)"
    }
}

#endregion

#region ---------------------------------------------------------- key provider

# Reads CERT_KEY_PROV_INFO, a certificate PROPERTY. It does not open or use the private
# key, so it can never trigger a PIN prompt. Guarded: if Add-Type is blocked on a locked
# down machine the script degrades to "unknown" instead of failing.
$script:KeyProvApi = $false
function Initialize-KeyProviderApi {
    $cs = @'
using System;
using System.Runtime.InteropServices;
public class CertKeyProv {
    [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)]
    public struct CRYPT_KEY_PROV_INFO {
        public string pwszContainerName;
        public string pwszProvName;
        public uint dwProvType;
        public uint dwFlags;
        public uint cProvParam;
        public IntPtr rgProvParam;
        public uint dwKeySpec;
    }
    [DllImport("crypt32.dll", SetLastError=true)]
    static extern bool CertGetCertificateContextProperty(IntPtr pCertContext, uint dwPropId, IntPtr pvData, ref uint pcbData);
    public static string[] Get(IntPtr ctx) {
        uint cb = 0;
        if (!CertGetCertificateContextProperty(ctx, 2, IntPtr.Zero, ref cb)) return null;
        IntPtr p = Marshal.AllocHGlobal((int)cb);
        try {
            if (!CertGetCertificateContextProperty(ctx, 2, p, ref cb)) return null;
            CRYPT_KEY_PROV_INFO i = (CRYPT_KEY_PROV_INFO)Marshal.PtrToStructure(p, typeof(CRYPT_KEY_PROV_INFO));
            return new string[] { i.pwszProvName, i.pwszContainerName };
        } finally { Marshal.FreeHGlobal(p); }
    }
}
'@
    try { Add-Type -TypeDefinition $cs -ErrorAction Stop; $script:KeyProvApi = $true }
    catch { $script:KeyProvApi = $false }
}

# Known smart card middleware key storage / crypto providers. Vendor KSP names do not
# necessarily contain "Smart Card", so they are listed explicitly.
$script:ScProviders = 'Smart Card|Gemalto|Thales|IDEMIA|Oberthur|ActivIdentity|ActivClient|SafeNet|eToken|Yubico|YubiKey|Charismathics|Bit4id|Watchdata|AWP|Morpho|Athena|Feitian|Aruba|InfoCert|Namirial|OpenSC|Nexus'
$script:SwProviders = 'Software Key Storage|Enhanced Cryptographic|Base Cryptographic|Strong Cryptographic|RSA SChannel|Enhanced RSA and AES'

function Get-KeyProviderInfo {
    param($Certificate)
    $r = [ordered]@{ Provider = $null; Container = $null; Kind = 'unknown' }
    if (-not $Certificate.HasPrivateKey) { $r.Kind = 'no private key'; return $r }
    if (-not $script:KeyProvApi) { return $r }
    $info = $null
    try { $info = [CertKeyProv]::Get($Certificate.Handle) } catch {}
    if (-not $info -or -not $info[0]) { return $r }
    $r.Provider  = $info[0]
    $r.Container = $info[1]
    # Classify on the provider name only. dwKeySpec is 0 for every CNG key, so it
    # cannot discriminate. The raw provider name is always reported either way.
    if     ($r.Provider -match $script:ScProviders)   { $r.Kind = 'smart card' }
    elseif ($r.Provider -match 'Platform Crypto')     { $r.Kind = 'TPM' }
    elseif ($r.Provider -match $script:SwProviders)   { $r.Kind = 'software' }
    else                                              { $r.Kind = 'unrecognised provider' }
    return $r
}

# Certificate policies (2.5.29.32). There is no typed wrapper for this extension in
# .NET Framework - unlike X509EnhancedKeyUsageExtension for EKUs - so the decoded text
# from Format() is the only route without an ASN.1 parser. The LABELS in that text are
# localised by Windows; the OIDs and the notice text are carried inside the certificate
# and are not. Match on those two, never on the labels.
#
# 1.3.6.1.5.5.7.2.1 (id-qt-cps) and 1.3.6.1.5.5.7.2.2 (id-qt-unotice) are RFC 5280
# QUALIFIER TYPE identifiers - they say "a CPS pointer follows" / "a user notice
# follows". They appear in certificates from every CA that attaches either, so they
# identify nothing about the holder and are excluded here.
$script:OID_QUALIFIER_ARC = '^1\.3\.6\.1\.5\.5\.7\.2\.\d+$'

# The Italian TS-CNS. 1.3.76.16.2.1 is the policy OID whose own explicit text names the
# CNS project on the cards seen so far - it is NOT a verified registry value covering
# every Italian issuer, so the notice text is matched as well and either is enough.
# This classification only labels and orders; no verdict depends on it.
$script:OID_CNS_POLICY = '1.3.76.16.2.1'

function Get-CertificateSan {
    # Subject Alternative Name, extension 2.5.29.17. .NET Framework has no typed reader for
    # it, and Format() labels every entry in the WINDOWS UI LANGUAGE - "DNS Name=" here,
    # "Nome DNS=" on an Italian machine. The label is therefore discarded and only the value
    # after '=' is kept, since that part comes from the certificate and not from Windows.
    param($Certificate)
    $out = @()
    foreach ($e in $Certificate.Extensions) {
        if ($e.Oid.Value -ne '2.5.29.17') { continue }
        $txt = ''
        try { $txt = $e.Format($true) } catch { continue }
        if (-not $txt) { continue }
        # Each value runs to the next comma or line break. DNS names and IP addresses -
        # what a TLS server certificate actually carries - contain neither.
        foreach ($m in [regex]::Matches($txt, '=\s*([^\r\n,]+)')) {
            $v = $m.Groups[1].Value.Trim()
            if ($v -and ($out -notcontains $v)) { $out += $v }
        }
    }
    return $out
}

function Get-CertificatePolicies {
    param($Certificate)
    $r = [ordered]@{ Oids = @(); IsCns = $false; Notice = $null }
    $ext = $null
    foreach ($e in $Certificate.Extensions) { if ($e.Oid.Value -eq '2.5.29.32') { $ext = $e; break } }
    if (-not $ext) { return $r }
    $txt = ''
    try { $txt = $ext.Format($true) } catch { return $r }
    if (-not $txt) { return $r }

    # Four components minimum: real policy OIDs are deep leaves, while a version string
    # such as "2.1.3" loose in the notice text is not, so the depth requirement keeps
    # free text out without needing to know where in the layout an OID may appear.
    $found = @()
    foreach ($m in [regex]::Matches($txt, '\b[0-2](?:\.\d+){3,}\b')) {
        $v = $m.Value
        if ($v -match $script:OID_QUALIFIER_ARC) { continue }
        if ($found -notcontains $v) { $found += $v }
    }
    $r.Oids = $found

    foreach ($line in ($txt -split "`r?`n")) {
        if ($line -match 'National Service Card|Carta Nazionale dei Servizi') {
            $r.IsCns  = $true
            $r.Notice = $line.Trim()
            break
        }
    }
    if (-not $r.IsCns -and ($found -contains $script:OID_CNS_POLICY)) { $r.IsCns = $true }
    return $r
}

#endregion

#region ---------------------------------------------------------- PEM export

# Turns an arbitrary certificate subject into something usable as a file name.
function ConvertTo-SafeFileName {
    param([string] $Text, [int] $MaxLength = 32)
    if ([string]::IsNullOrWhiteSpace($Text)) { return 'certificate' }
    $s = $Text -replace '[\\/:*?"<>|]', '-'
    $s = $s -replace '[\x00-\x1F]', ''
    $s = ($s -replace '\s+', ' ').Trim(' ', '.', '-')
    if ($s.Length -gt $MaxLength) { $s = $s.Substring(0, $MaxLength).TrimEnd(' ', '.', '-') }
    if ([string]::IsNullOrWhiteSpace($s)) { return 'certificate' }
    return $s
}

# Pulls the CN out of a subject, falling back to the first RDN, then to a constant.
function Get-SubjectLabel {
    param([string] $Subject)
    if ([string]::IsNullOrWhiteSpace($Subject)) { return 'certificate' }
    $m = [regex]::Match($Subject, 'CN=(?:"([^"]*)"|([^,]*))')
    if ($m.Success) {
        $v = if ($m.Groups[1].Success -and $m.Groups[1].Value) { $m.Groups[1].Value } else { $m.Groups[2].Value }
        if ($v -and $v.Trim()) { return $v.Trim() }
    }
    $first = ($Subject -split ',')[0]
    if ($first -match '=\s*(.+)$') { return $Matches[1].Trim() }
    return 'certificate'
}

# Renders the PUBLIC certificate as PEM.
#
# X509ContentType::Cert exports the DER-encoded public certificate and nothing else.
# The private key is never touched, never read and never written - which is also why a
# smart card key (non-exportable by construction) poses no problem here. Do NOT change
# this to Pfx/Pkcs12: that would write key material into a folder meant to be zipped up
# and attached to a ticket.
function ConvertTo-Pem {
    param($Certificate)
    $der = $Certificate.Export([System.Security.Cryptography.X509Certificates.X509ContentType]::Cert)
    $b64 = [Convert]::ToBase64String($der)
    $sb  = New-Object System.Text.StringBuilder
    [void]$sb.AppendLine('-----BEGIN CERTIFICATE-----')
    for ($i = 0; $i -lt $b64.Length; $i += 64) {
        $len = [Math]::Min(64, $b64.Length - $i)
        [void]$sb.AppendLine($b64.Substring($i, $len))
    }
    [void]$sb.AppendLine('-----END CERTIFICATE-----')
    return $sb.ToString()
}

$script:PemDir            = $null
$script:PemIndex          = @()
$script:PemBundleAll      = $null
$script:PemBundlePersonal = $null
$script:PemCount          = 0
$script:PemFailed         = 0

function Initialize-PemExport {
    if ($NoCertExport) { return }
    $script:PemDir = Join-Path $script:OutDir 'certificates'
    try {
        New-Item -ItemType Directory -Path $script:PemDir -Force -ErrorAction Stop | Out-Null
        $script:PemBundleAll      = New-Object System.Text.StringBuilder
        $script:PemBundlePersonal = New-Object System.Text.StringBuilder
    } catch {
        Write-Warn "Cannot create the certificates folder: $($_.Exception.Message)"
        $script:PemDir = $null
    }
}

function Export-CertificatePem {
    param($Certificate, [string] $StoreLabel, [bool] $Personal)
    if (-not $script:PemDir) { return $null }
    try {
        $safe  = ConvertTo-SafeFileName -Text (Get-SubjectLabel -Subject $Certificate.Subject) -MaxLength 32
        $tp    = if ($Certificate.Thumbprint) { $Certificate.Thumbprint.Substring(0, 8) } else { 'nothumb' }
        $folder = $StoreLabel -replace '\\', '-'
        $dir    = Join-Path $script:PemDir $folder
        if (-not (Test-Path $dir)) { New-Item -ItemType Directory -Path $dir -Force -ErrorAction Stop | Out-Null }

        $name = "${safe}_$tp.pem"
        $full = Join-Path $dir $name
        $n = 1
        while (Test-Path $full) { $name = "${safe}_${tp}_$n.pem"; $full = Join-Path $dir $name; $n++ }

        $pem = ConvertTo-Pem -Certificate $Certificate
        # ASCII-compatible, no BOM: some PEM parsers choke on a byte order mark.
        [System.IO.File]::WriteAllText($full, $pem, (New-Object System.Text.UTF8Encoding($false)))

        $rel = "certificates\$folder\$name"
        $header = "# $StoreLabel | $($Certificate.Subject)`r`n"
        [void]$script:PemBundleAll.Append($header).Append($pem)
        if ($Personal) { [void]$script:PemBundlePersonal.Append($header).Append($pem) }

        $script:PemIndex += [pscustomobject]@{
            File          = $rel
            Store         = $StoreLabel
            Personal      = $Personal
            Subject       = $Certificate.Subject
            Issuer        = $Certificate.Issuer
            SerialNumber  = $Certificate.SerialNumber
            Thumbprint    = $Certificate.Thumbprint
            NotBefore     = $Certificate.NotBefore.ToString('yyyy-MM-dd')
            NotAfter      = $Certificate.NotAfter.ToString('yyyy-MM-dd')
            HasPrivateKey = $Certificate.HasPrivateKey
        }
        $script:PemCount++
        return $rel
    } catch {
        $script:PemFailed++
        return $null
    }
}

function Complete-PemExport {
    if (-not $script:PemDir) { return }
    try {
        $script:PemIndex | Export-Csv -LiteralPath (Join-Path $script:PemDir 'index.csv') -NoTypeInformation -Encoding UTF8
    } catch { Write-Warn "Certificate index: $($_.Exception.Message)" }
    try {
        if ($script:PemBundleAll.Length -gt 0) {
            [System.IO.File]::WriteAllText((Join-Path $script:PemDir 'bundle-all.pem'), $script:PemBundleAll.ToString(), (New-Object System.Text.UTF8Encoding($false)))
        }
        if ($script:PemBundlePersonal.Length -gt 0) {
            [System.IO.File]::WriteAllText((Join-Path $script:PemDir 'bundle-personal.pem'), $script:PemBundlePersonal.ToString(), (New-Object System.Text.UTF8Encoding($false)))
        }
    } catch { Write-Warn "Certificate bundles: $($_.Exception.Message)" }

    if ($script:PemFailed -gt 0) { Write-Warn "$($script:PemFailed) certificate(s) could not be exported" }
    Write-Ok "$($script:PemCount) certificate(s) exported as PEM to certificates\ (public certificates only, no private keys)"
    $script:R.Attachments += "certificates\ ($($script:PemCount) PEM files)"
}

#endregion

#region ---------------------------------------------------------- binary reading

# WARNING: in PowerShell 5.1, [byte] -shl 8 returns a [byte] and TRUNCATES the result
# to zero. Every length read MUST go through these two helpers, which force [int].
function Get-U16 { param($a, [int]$i) (([int]$a[$i] -shl 8) -bor [int]$a[$i+1]) }
function Get-U24 { param($a, [int]$i) (([int]$a[$i] -shl 16) -bor ([int]$a[$i+1] -shl 8) -bor [int]$a[$i+2]) }

function Read-Exact {
    param($Stream, [int]$Count)
    $buf = New-Object byte[] $Count
    $off = 0
    while ($off -lt $Count) {
        try { $n = $Stream.Read($buf, $off, $Count - $off) } catch { return $null }
        if ($n -le 0) { return $null }
        $off += $n
    }
    return ,$buf
}

#endregion

#region ---------------------------------------------------------- TLS 1.2 ClientHello

# Builds a TLS 1.2 ClientHello. The supported_versions extension is deliberately
# ABSENT: without it a server cannot negotiate TLS 1.3, so the CertificateRequest
# message stays in cleartext and is therefore readable.
function New-ClientHello {
    param([Parameter(Mandatory)][string] $Sni)

    $ms = New-Object System.IO.MemoryStream
    $w  = New-Object System.IO.BinaryWriter($ms)
    $W16 = { param($v) $w.Write([byte](([int]$v -shr 8) -band 0xFF)); $w.Write([byte]([int]$v -band 0xFF)) }

    $w.Write([byte]0x03); $w.Write([byte]0x03)          # client_version = TLS 1.2
    $rnd = New-Object byte[] 32
    ([System.Security.Cryptography.RandomNumberGenerator]::Create()).GetBytes($rnd)
    $w.Write($rnd)
    $w.Write([byte]0)                                    # empty session_id

    $suites = @(0xC02F,0xC030,0xC02B,0xC02C,0xC027,0xC028,0xC013,0xC014,
                0x009C,0x009D,0x003C,0x003D,0x002F,0x0035)
    & $W16 ($suites.Count * 2)
    foreach ($s in $suites) { & $W16 $s }
    $w.Write([byte]1); $w.Write([byte]0)                 # compression: null

    $em = New-Object System.IO.MemoryStream
    $ew = New-Object System.IO.BinaryWriter($em)
    $E16 = { param($v) $ew.Write([byte](([int]$v -shr 8) -band 0xFF)); $ew.Write([byte]([int]$v -band 0xFF)) }

    $nb = [System.Text.Encoding]::ASCII.GetBytes($Sni)   # server_name
    & $E16 0x0000; & $E16 ($nb.Length + 5); & $E16 ($nb.Length + 3)
    $ew.Write([byte]0); & $E16 $nb.Length; $ew.Write($nb)

    & $E16 0x000A; & $E16 8; & $E16 6                     # supported_groups
    & $E16 0x001D; & $E16 0x0017; & $E16 0x0018
    & $E16 0x000B; & $E16 2; $ew.Write([byte]1); $ew.Write([byte]0)   # ec_point_formats

    $sigs = @(0x0403,0x0503,0x0603,0x0804,0x0805,0x0806,0x0401,0x0501,0x0601,0x0201)
    & $E16 0x000D; & $E16 ($sigs.Count * 2 + 2); & $E16 ($sigs.Count * 2)
    foreach ($s in $sigs) { & $E16 $s }

    & $E16 0xFF01; & $E16 1; $ew.Write([byte]0)          # renegotiation_info
    & $E16 0x0017; & $E16 0                              # extended_master_secret

    $ew.Flush()
    $ext = $em.ToArray()
    & $W16 $ext.Length
    $w.Write($ext)
    $w.Flush()
    $body = $ms.ToArray()

    $hs = New-Object byte[] (4 + $body.Length)
    $hs[0] = 1
    $hs[1] = [byte](($body.Length -shr 16) -band 0xFF)
    $hs[2] = [byte](($body.Length -shr 8)  -band 0xFF)
    $hs[3] = [byte]( $body.Length          -band 0xFF)
    [Array]::Copy($body, 0, $hs, 4, $body.Length)

    $rec = New-Object byte[] (5 + $hs.Length)
    $rec[0] = 22; $rec[1] = 3; $rec[2] = 1
    $rec[3] = [byte](($hs.Length -shr 8) -band 0xFF)
    $rec[4] = [byte]( $hs.Length         -band 0xFF)
    [Array]::Copy($hs, 0, $rec, 5, $hs.Length)
    return ,$rec
}

$script:AlertDesc = @{
    0='close_notify'; 10='unexpected_message'; 20='bad_record_mac'; 40='handshake_failure'
    42='bad_certificate'; 43='unsupported_certificate'; 44='certificate_revoked'
    45='certificate_expired'; 46='certificate_unknown'; 47='illegal_parameter'
    48='unknown_ca'; 49='access_denied'; 50='decode_error'; 51='decrypt_error'
    70='protocol_version'; 71='insufficient_security'; 80='internal_error'
    86='inappropriate_fallback'; 90='user_canceled'; 112='unrecognized_name'
    116='certificate_required'; 120='no_application_protocol'
}

#endregion

#region ---------------------------------------------------------- TLS probe

function Connect-ViaProxy {
    param([string] $TargetHost, [int] $TargetPort, [int] $TimeoutMs = 10000)

    $res = [ordered]@{ Client = $null; Path = 'direct'; Proxy = $null; Error = $null }

    $uri = [Uri]"https://$TargetHost`:$TargetPort"
    $proxyUri = $null
    if ($script:ProxyOverride) {
        # Proxy forced on the command line (-Proxy). Lets you compare the corporate
        # path against the direct path from the same machine.
        $po = $script:ProxyOverride
        if ($po -notmatch '^https?://') { $po = "http://$po" }
        try { $proxyUri = [Uri]$po } catch { $res.Error = "invalid -Proxy value: $($script:ProxyOverride)"; return $res }
    }
    elseif (-not $script:ProxyIgnore) {
        try {
            $sys = [System.Net.WebRequest]::GetSystemWebProxy()
            $cand = $sys.GetProxy($uri)
            if ($cand -and $cand.Authority -ne $uri.Authority) { $proxyUri = $cand }
        } catch {}
    }

    try {
        $c = New-Object System.Net.Sockets.TcpClient
        $c.ReceiveTimeout = $TimeoutMs
        $c.SendTimeout    = $TimeoutMs

        if ($proxyUri) {
            $res.Path  = 'proxy'
            $res.Proxy = "$($proxyUri.Host):$($proxyUri.Port)"
            $iar = $c.BeginConnect($proxyUri.Host, $proxyUri.Port, $null, $null)
            if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs)) { throw "timed out connecting to proxy $($res.Proxy)" }
            $c.EndConnect($iar)

            $ns  = $c.GetStream()
            $req = "CONNECT $TargetHost`:$TargetPort HTTP/1.1`r`nHost: $TargetHost`:$TargetPort`r`nProxy-Connection: keep-alive`r`n`r`n"
            $rb  = [System.Text.Encoding]::ASCII.GetBytes($req)
            $ns.Write($rb, 0, $rb.Length); $ns.Flush()

            $sb = New-Object System.Text.StringBuilder
            $one = New-Object byte[] 1
            $deadline = (Get-Date).AddMilliseconds($TimeoutMs)
            while ((Get-Date) -lt $deadline) {
                $n = $ns.Read($one, 0, 1)
                if ($n -le 0) { break }
                [void]$sb.Append([char]$one[0])
                if ($sb.Length -ge 4 -and $sb.ToString($sb.Length-4, 4) -eq "`r`n`r`n") { break }
            }
            $reply = $sb.ToString()
            $line1 = ($reply -split "`r`n")[0]
            if ($line1 -match '\s407(\s|$)') { throw "PROXY_AUTH proxy $($res.Proxy) requires authentication: $line1" }
            if ($line1 -notmatch '\s2\d\d(\s|$)') { throw "proxy $($res.Proxy) refused the CONNECT: $line1" }
        }
        else {
            $iar = $c.BeginConnect($TargetHost, $TargetPort, $null, $null)
            if (-not $iar.AsyncWaitHandle.WaitOne($TimeoutMs)) { throw "timed out connecting to $TargetHost`:$TargetPort" }
            $c.EndConnect($iar)
        }
        $res.Client = $c
    } catch {
        $res.Error = $_.Exception.Message
        if ($c) { try { $c.Close() } catch {} }
    }
    return $res
}

function Invoke-TlsProbe {
    param([string] $TargetHost, [int] $TargetPort = 443)

    # Possible statuses:
    #   Ok           TLS 1.2 handshake read, CertificateRequest present - reliable conclusion
    #   NoRequest    TLS 1.2 negotiated, no CertificateRequest - reliable conclusion
    #   Unreadable   server refused TLS 1.2 - the CA list is ENCRYPTED, no conclusion possible
    #   Failed       could not connect
    $s = [ordered]@{
        Status             = 'Failed'
        Path               = $null
        Proxy              = $null
        Error              = $null
        NegotiatedVersion  = $null
        Alert              = $null
        ServerCertSubject  = $null
        ServerCertIssuer   = $null
        ServerCertExpiry   = $null
        ServerCertSan      = @()
        RequestsClientCert = $false
        CaList             = @()
        CaListEmpty        = $false
        CaRaw              = @()
    }

    $co = Connect-ViaProxy -TargetHost $TargetHost -TargetPort $TargetPort
    $s.Path  = $co.Path
    $s.Proxy = $co.Proxy
    if (-not $co.Client) { $s.Error = $co.Error; return $s }

    $client = $co.Client
    $hsBuf  = New-Object System.IO.MemoryStream   # outside the try: read again after finally
    try {
        $ns = $client.GetStream()
        $hello = New-ClientHello -Sni $TargetHost
        $ns.Write($hello, 0, $hello.Length); $ns.Flush()

        while ($true) {
            $h = Read-Exact $ns 5
            if ($null -eq $h) { break }
            $ct  = [int]$h[0]
            $len = Get-U16 $h 3
            if ($len -le 0 -or $len -gt 20000) { break }
            $pl = Read-Exact $ns $len
            if ($null -eq $pl) { break }

            if ($ct -eq 22) { $hsBuf.Write($pl, 0, $pl.Length) }
            elseif ($ct -eq 21) {
                $d = [int]$pl[1]
                $name = $script:AlertDesc[$d]
                if (-not $name) { $name = "desc=$d" }
                $s.Alert = $name
                break
            }
            else { break }

            $hb = $hsBuf.ToArray(); $p = 0; $done = $false
            while ($p + 4 -le $hb.Length) {
                $l = Get-U24 $hb ($p+1)
                if ($p + 4 + $l -gt $hb.Length) { break }
                if ([int]$hb[$p] -eq 14) { $done = $true }
                $p += 4 + $l
            }
            if ($done) { break }
        }
    } catch {
        $s.Error = $_.Exception.Message
    } finally {
        try { $client.Close() } catch {}
    }

    $hb = $hsBuf.ToArray()
    if ($hb.Length -eq 0) {
        $s.Status = 'Unreadable'
        if (-not $s.Error -and $s.Alert) { $s.Error = "TLS alert: $($s.Alert)" }
        return $s
    }

    $p = 0; $msgCert = $null; $msgReq = $null; $sawServerHello = $false
    while ($p + 4 -le $hb.Length) {
        $t = [int]$hb[$p]
        $l = Get-U24 $hb ($p+1)
        if ($p + 4 + $l -gt $hb.Length) { break }
        $b = New-Object byte[] $l
        [Array]::Copy($hb, $p+4, $b, 0, $l)
        switch ($t) {
            2  { $sawServerHello = $true
                 $s.NegotiatedVersion = '0x{0:X2}{1:X2}' -f $b[0], $b[1] }
            11 { $msgCert = $b }
            13 { $msgReq  = $b }
        }
        $p += 4 + $l
    }

    if (-not $sawServerHello) {
        $s.Status = 'Unreadable'
        return $s
    }

    # Did the server actually settle on TLS 1.2? Otherwise the rest is encrypted.
    if ($s.NegotiatedVersion -ne '0x0303') {
        $s.Status = 'Unreadable'
        return $s
    }

    if ($msgCert -and $msgCert.Length -ge 6) {
        try {
            $cl  = Get-U24 $msgCert 3
            $der = New-Object byte[] $cl
            [Array]::Copy($msgCert, 6, $der, 0, $cl)
            $c = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2(,$der)
            $s.ServerCertSubject = $c.Subject
            $s.ServerCertIssuer  = $c.Issuer
            $s.ServerCertExpiry  = $c.NotAfter.ToString('yyyy-MM-dd')
            $s.ServerCertSan     = Get-CertificateSan -Certificate $c
        } catch {}
    }

    if (-not $msgReq) {
        $s.Status = 'NoRequest'
        return $s
    }

    $s.RequestsClientCert = $true
    $s.Status = 'Ok'
    try {
        $i = 0
        $numTypes = [int]$msgReq[$i]; $i++
        $i += $numTypes
        $lenSig = Get-U16 $msgReq $i; $i += 2; $i += $lenSig
        $lenCA  = Get-U16 $msgReq $i; $i += 2
        $end = $i + $lenCA
        if ($lenCA -eq 0) { $s.CaListEmpty = $true; return $s }
        while ($i + 2 -le $end) {
            $dl = Get-U16 $msgReq $i; $i += 2
            if ($dl -le 0 -or $i + $dl -gt $end) { break }
            $dnb = New-Object byte[] $dl
            [Array]::Copy($msgReq, $i, $dnb, 0, $dl); $i += $dl
            $s.CaRaw += ,$dnb
            try {
                $dn = New-Object System.Security.Cryptography.X509Certificates.X500DistinguishedName(,$dnb)
                $s.CaList += $dn.Name
            } catch {
                $s.CaList += "<undecodable DN, $dl bytes>"
            }
        }
        if ($s.CaList.Count -eq 0) { $s.CaListEmpty = $true }
    } catch {
        $s.Error = "CertificateRequest parsing: $($_.Exception.Message)"
    }
    return $s
}

# A "normal" connection: gives the version Windows actually negotiates and the server
# certificate as the browser sees it, which is how TLS inspection is detected.
function Invoke-SchannelProbe {
    param([string] $TargetHost, [int] $TargetPort = 443)

    $r = [ordered]@{
        Status = 'Failed'; Path = $null; Proxy = $null; Error = $null
        Protocol = $null; Subject = $null; Issuer = $null; Expiry = $null; San = @()
        ChainValid = $null; ChainDetail = @()
    }
    $co = Connect-ViaProxy -TargetHost $TargetHost -TargetPort $TargetPort
    $r.Path = $co.Path; $r.Proxy = $co.Proxy
    if (-not $co.Client) { $r.Error = $co.Error; return $r }

    # Left at $null until the validation callback runs: a chain that was never
    # measured must not be reported as invalid.
    $script:SchannelErrors = $null
    $script:SchannelChain  = $null

    try {
        $cb = [System.Net.Security.RemoteCertificateValidationCallback] {
            param($sender, $cert, $chain, $errs)
            $script:SchannelErrors = $errs.ToString()
            if ($chain) {
                $script:SchannelChain = @($chain.ChainStatus | ForEach-Object { $_.Status.ToString() })
            }
            return $true
        }
        $ssl = New-Object System.Net.Security.SslStream($co.Client.GetStream(), $false, $cb)
        $ssl.AuthenticateAsClient($TargetHost)
        $r.Status   = 'Ok'
        $r.Protocol = $ssl.SslProtocol.ToString()
        $rc = $ssl.RemoteCertificate
        if ($rc) {
            $c2 = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($rc)
            $r.San     = Get-CertificateSan -Certificate $c2
            $r.Subject = $c2.Subject
            $r.Issuer  = $c2.Issuer
            $r.Expiry  = $c2.NotAfter.ToString('yyyy-MM-dd')
        }
        if ($null -eq $script:SchannelErrors) { $r.ChainValid = 'not measured' }
        else { $r.ChainValid = ($script:SchannelErrors -eq 'None') }
        $r.ChainDetail = $script:SchannelChain
        $ssl.Close()
    } catch {
        $r.Error = $_.Exception.Message
    } finally {
        try { $co.Client.Close() } catch {}
    }
    return $r
}

#endregion

#region ---------------------------------------------------------- live client auth

# This is the only part of the tool that uses a private key. It is opt-in via
# -LiveAuthTest because using a card key means a PIN, and a wrong PIN consumes one of the
# card's attempts.
#
# The PIN is deliberately NOT handled here. Windows prompts for it through the credential
# provider, in its own dialog, and tracks the remaining attempts. An earlier version
# collected the PIN up front and pushed it into the key handle with NCryptSetProperty;
# that was removed because it bought nothing - a PIN set on a handle inside this process
# cannot suppress a prompt raised by a child process such as certutil.exe - while adding
# secret handling and a way for the tool itself to burn an attempt.

function Get-CertificateByThumbprint {
    param([string] $Thumbprint, [string] $StoreLabel)
    $parts = $StoreLabel -split '\\'
    if ($parts.Count -ne 2) { return $null }
    $found = $null
    $st = New-Object System.Security.Cryptography.X509Certificates.X509Store($parts[1], $parts[0])
    try {
        $st.Open('ReadOnly')
        foreach ($c in $st.Certificates) { if ($c.Thumbprint -eq $Thumbprint) { $found = $c; break } }
    } catch {} finally { try { $st.Close() } catch {} }
    return $found
}

function Invoke-ClientAuthTest {
    param([string] $TargetHost, [int] $TargetPort, $Certificate)

    $r = [ordered]@{
        Status         = 'not run'
        Outcome        = 'unknown'
        ClientCertSent = $null
        Certificate    = $Certificate.Subject
        Thumbprint     = $Certificate.Thumbprint
        Store         = $null
        KeyKind       = $null
        MatchedCaList = $null
        IsCns         = $null
        Path          = $null
        Proxy         = $null
        Protocol      = $null
        HttpStatus    = $null
        Location      = $null
        Error         = $null
    }

    $co = Connect-ViaProxy -TargetHost $TargetHost -TargetPort $TargetPort
    $r.Path = $co.Path; $r.Proxy = $co.Proxy
    if (-not $co.Client) { $r.Status = 'could not connect'; $r.Outcome = 'no connection'; $r.Error = $co.Error; return $r }

    try {
        $cb = [System.Net.Security.RemoteCertificateValidationCallback] { param($a, $b, $c, $d) return $true }
        $ssl = New-Object System.Net.Security.SslStream($co.Client.GetStream(), $false, $cb)
        $col = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2Collection
        [void]$col.Add($Certificate)

        # EXACTLY ONE attempt per certificate, and no retry loop anywhere in this
        # function: a retry on a card key would consume another PIN attempt.
        $ssl.AuthenticateAsClient($TargetHost, $col, [System.Security.Authentication.SslProtocols]::Tls12, $false)
        $r.Protocol = $ssl.SslProtocol.ToString()
        $r.Status   = 'handshake succeeded'

        # A completed handshake does NOT prove a client certificate was sent. When Schannel
        # declines to use the key, it sends an empty certificate list and most servers still
        # complete the handshake, then bounce the caller to a login page. Without this check
        # that outcome is indistinguishable from a genuinely accepted certificate.
        $r.ClientCertSent = $false
        try {
            if ($ssl.LocalCertificate) {
                $r.ClientCertSent = $true
                $sent = New-Object System.Security.Cryptography.X509Certificates.X509Certificate2($ssl.LocalCertificate)
                if ($sent.Thumbprint -ne $Certificate.Thumbprint) {
                    $r.Error = "Schannel sent a different certificate (thumbprint $($sent.Thumbprint))"
                }
            }
        } catch {}

        # Application-layer proof. A handshake can complete and the server still refuse
        # the identity, which shows up as a status code rather than as a TLS error.
        $req = "GET / HTTP/1.1`r`nHost: $TargetHost`r`nConnection: close`r`nUser-Agent: Diag-SmartCardTLS`r`n`r`n"
        $rb  = [System.Text.Encoding]::ASCII.GetBytes($req)
        $ssl.Write($rb, 0, $rb.Length); $ssl.Flush()

        $sb = New-Object System.Text.StringBuilder
        $buf = New-Object byte[] 2048
        $deadline = (Get-Date).AddSeconds(10)
        while ((Get-Date) -lt $deadline) {
            $n = $ssl.Read($buf, 0, $buf.Length)
            if ($n -le 0) { break }
            [void]$sb.Append([System.Text.Encoding]::ASCII.GetString($buf, 0, $n))
            if ($sb.ToString() -match "`r`n`r`n") { break }
        }
        $head = $sb.ToString()
        if ($head) {
            $r.HttpStatus = ($head -split "`r`n")[0]
            $loc = [regex]::Match($head, '(?im)^Location:\s*(.+)$')
            if ($loc.Success) { $r.Location = $loc.Groups[1].Value.Trim() }
        }
        $ssl.Close()

        # A 3xx is genuinely ambiguous: it can be the application letting an authenticated
        # user through, or bouncing an unauthenticated one to a login page. Say so rather
        # than guessing - the Location header usually settles it for the reader.
        if ($r.ClientCertSent -eq $false) {
            # Nothing that follows can be read as evidence about this certificate.
            $r.Outcome = 'no client certificate was sent'
        } else {
            $r.Outcome = switch -Regex ([string]$r.HttpStatus) {
                '\s2\d\d\s'      { 'authenticated' ; break }
                '\s40[13]\s'     { 'refused by the application' ; break }
                '\s3\d\d\s'      { 'handshake ok, redirected' ; break }
                '\s\d{3}\s'      { 'handshake ok, see status' ; break }
                default          { 'handshake ok, no HTTP reply' }
            }
        }
    } catch {
        $r.Status  = 'handshake failed'
        $r.Outcome = 'handshake failed'
        $r.Error   = $_.Exception.Message
        if ($_.Exception.InnerException) { $r.Error += ' | ' + $_.Exception.InnerException.Message }
    } finally {
        try { $co.Client.Close() } catch {}
    }
    return $r
}

#endregion

#region ---------------------------------------------------------- collection

function Get-SystemInfo {
    Write-Section 'System'
    $os = $null
    try { $os = Get-CimInstance Win32_OperatingSystem -ErrorAction Stop } catch {}
    $admin = $false
    try {
        $id = [Security.Principal.WindowsIdentity]::GetCurrent()
        $pr = New-Object Security.Principal.WindowsPrincipal($id)
        $admin = $pr.IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    } catch {}

    $script:R.System = [ordered]@{
        Time          = (Get-Date).ToString('yyyy-MM-dd HH:mm:ss zzz')
        Machine       = $env:COMPUTERNAME
        User          = "$env:USERDOMAIN\$env:USERNAME"
        Windows       = if ($os) { $os.Caption } else { 'unknown' }
        Version       = [System.Environment]::OSVersion.Version.ToString()
        Build         = if ($os) { $os.BuildNumber } else { '' }
        PowerShell    = $PSVersionTable.PSVersion.ToString()
        Administrator = $admin
        DomainJoined  = (Get-CimInstance Win32_ComputerSystem -ErrorAction SilentlyContinue).PartOfDomain
    }
    Write-Info "$($script:R.System.Windows) build $($script:R.System.Build)"
    Write-Info "User: $($script:R.System.User)"
    if ($admin) { Write-Info 'Administrator session' } else { Write-Info 'Standard session (not administrator)' }
}

function Get-SmartCardServices {
    Write-Section 'Smart card services'

    # Only two services stand between the card and a browser: SCardSvr, the smart card
    # resource manager, and CertPropSvc, which publishes the card's certificates into the
    # user's personal store.
    #
    # ScDeviceEnum backs the WinRT Windows.Devices.SmartCards API. Neither CryptoAPI, nor
    # CNG, nor Schannel, nor any browser calls it for TLS client authentication. It sits
    # Stopped on perfectly healthy machines - including ones whose card authenticates
    # normally - so it is recorded as context and never warned about. Flagging it put a
    # red herring at the top of every report.
    $relevant = @('SCardSvr','CertPropSvc')

    foreach ($n in @('SCardSvr','CertPropSvc','ScDeviceEnum')) {
        $isRelevant = ($relevant -contains $n)
        $svc = Get-Service -Name $n -ErrorAction SilentlyContinue
        if ($svc) {
            $state = $svc.Status.ToString()
            $start = 'unknown'
            try { $start = (Get-CimInstance Win32_Service -Filter "Name='$n'" -ErrorAction Stop).StartMode } catch {}
            $script:R.Services += [pscustomobject]@{ Name = $n; State = $state; StartMode = $start; Relevant = $isRelevant }
            if     ($state -eq 'Running') { Write-Ok   "$n : $state ($start)" }
            elseif (-not $isRelevant)     { Write-Info "$n : $state ($start) - not used for TLS client authentication" }
            elseif ($start -eq 'Manual')  { Write-Info "$n : $state ($start) - trigger-started, starts on demand" }
            else                          { Write-Warn "$n : $state ($start)" }
        } else {
            $script:R.Services += [pscustomobject]@{ Name = $n; State = 'missing'; StartMode = ''; Relevant = $isRelevant }
            if ($isRelevant) { Write-Warn "$n : service missing" }
            else             { Write-Info "$n : service missing - not used for TLS client authentication" }
        }
    }

    # A trigger-started service sitting Stopped is its normal resting state with no card in
    # the reader, so it raises nothing on its own: what matters downstream is whether the
    # card's certificate actually reached the store, and the certificate inventory reports
    # that directly. Only a service set to start automatically and found stopped is a fault.
    $stopped = @($script:R.Services | Where-Object { $_.Relevant -and $_.State -ne 'Running' -and $_.StartMode -ne 'Manual' })
    # The gate also admits a service reported "missing", and one whose start mode could not
    # be read (StartMode 'unknown' - the tool runs non-admin). Firing is right in both
    # cases, so the wording states only what was observed and leaves the specifics to the
    # evidence line, rather than asserting a start mode that may not have been established.
    if ($stopped.Count -gt 0) {
        Add-Finding -Level 'warning' -Title 'A smart card service that should be running is not available' `
            -Detail ("SCardSvr is the smart card resource manager; CertPropSvc publishes the card's certificates into " +
                     "the user's personal store. One of them is not running and is not merely waiting to be " +
                     "trigger-started, so the certificate may never reach the store - and no browser can offer what " +
                     "is not there. The state and start mode observed are given below.") `
            -Evidence @($stopped | ForEach-Object { "$($_.Name) = $($_.State) (start mode $($_.StartMode))" }) `
            -Action 'Check that a reader is connected and a card inserted, then restart the service (requires administrator rights).'
    }
}

function Get-CardReaders {
    Write-Section 'Readers and cards'
    $found = $false
    foreach ($cls in @('SmartCardReader','SmartCard')) {
        try {
            $d = @(Get-PnpDevice -Class $cls -ErrorAction Stop)
            foreach ($x in $d) {
                $found = $true
                $script:R.Readers += [pscustomobject]@{ Class = $cls; Name = $x.FriendlyName; State = $x.Status }
                Write-Info "$cls : $($x.FriendlyName) [$($x.Status)]"
            }
        } catch {
            # Get-PnpDevice throws when no device matches, rather than returning empty.
            Write-Info "$cls : no device"
        }
    }
    if (-not $found) {
        Add-Finding -Level 'warning' -Title 'No smart card reader detected by Windows' `
            -Detail 'Windows sees no device of class SmartCardReader or SmartCard.' `
            -Evidence @('Get-PnpDevice -Class SmartCardReader : no result') `
            -Action 'Check that the reader is plugged in and the card is inserted.'
    }
}

function Get-MiddlewareInfo {
    Write-Section 'Middleware and minidrivers'
    $vendors = 'Gemalto|Thales|IDEMIA|Oberthur|ActivIdentity|ActivClient|SafeNet|Yubico|YubiKey|Charismathics|Bit4id|Watchdata|AWP|Morpho|Entrust|HID Global|Nexus|OpenSC'
    $keys = @(
        'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall\*',
        'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Uninstall\*'
    )
    foreach ($k in $keys) {
        try {
            Get-ItemProperty $k -ErrorAction SilentlyContinue |
                Where-Object { $_.DisplayName -and $_.DisplayName -match $vendors } |
                ForEach-Object {
                    $script:R.Middleware += [pscustomobject]@{
                        Type = 'software'; Name = $_.DisplayName; Version = $_.DisplayVersion; Publisher = $_.Publisher
                    }
                    Write-Info "$($_.DisplayName) $($_.DisplayVersion)"
                }
        } catch {}
    }
    try {
        $cards = Get-ChildItem 'HKLM:\SOFTWARE\Microsoft\Cryptography\Calais\SmartCards' -ErrorAction SilentlyContinue
        foreach ($c in $cards) {
            $p = Get-ItemProperty $c.PSPath -ErrorAction SilentlyContinue
            $script:R.Middleware += [pscustomobject]@{
                Type = 'minidriver'; Name = $c.PSChildName; Version = $p.'80000001'; Publisher = $p.'Crypto Provider'
            }
        }
        Write-Info "$(@($cards).Count) card profile(s) registered under Calais"
    } catch {}
    if ($script:R.Middleware.Count -eq 0) { Write-Warn 'No known middleware identified' }
}

function Get-Certificates {
    Write-Section 'Certificate stores'
    Initialize-KeyProviderApi
    if (-not $script:KeyProvApi) { Write-Warn 'Key provider API unavailable: key location will be reported as unknown' }
    Initialize-PemExport
    if ($NoCertExport) { Write-Info 'PEM export disabled (-NoCertExport)' }

    # Every store a user certificate can realistically end up in. Only the two My stores
    # can actually be offered to a server; the rest are collected so that a certificate
    # imported into the wrong place shows up instead of being silently absent.
    $storeDefs = @(
        @{ Hive='CurrentUser';  Name='My';            Personal=$true  },
        @{ Hive='LocalMachine'; Name='My';            Personal=$true  },
        @{ Hive='CurrentUser';  Name='CA';            Personal=$false },
        @{ Hive='CurrentUser';  Name='Root';          Personal=$false },
        @{ Hive='CurrentUser';  Name='TrustedPeople'; Personal=$false },
        @{ Hive='CurrentUser';  Name='AddressBook';   Personal=$false },
        @{ Hive='CurrentUser';  Name='Trust';         Personal=$false },
        @{ Hive='CurrentUser';  Name='Disallowed';    Personal=$false },
        @{ Hive='LocalMachine'; Name='CA';            Personal=$false },
        @{ Hive='LocalMachine'; Name='Root';          Personal=$false },
        @{ Hive='LocalMachine'; Name='TrustedPeople'; Personal=$false },
        @{ Hive='LocalMachine'; Name='Disallowed';    Personal=$false }
    )

    foreach ($sd in $storeDefs) {
        $label = "$($sd.Hive)\$($sd.Name)"
        $store = New-Object System.Security.Cryptography.X509Certificates.X509Store($sd.Name, $sd.Hive)
        try { $store.Open('ReadOnly') } catch {
            Write-Warn "$label : cannot be opened ($($_.Exception.Message))"
            $script:R.CertStores += [pscustomobject]@{ Store = $label; Total = 0; WithPrivateKey = 0; Detailed = 0; Note = "cannot be opened: $($_.Exception.Message)" }
            continue
        }
        $all     = @($store.Certificates)
        $withKey = @($all | Where-Object { $_.HasPrivateKey })
        $deepCount = 0

        foreach ($c in $all) {
            # Deep analysis only where it is diagnostically useful: the personal stores,
            # and any certificate holding a private key. Chain building is deliberately
            # NOT run across the root and intermediate bulk, because the revocation pass
            # makes a network call per certificate and would stall on a slow link.
            $deep = $sd.Personal -or $c.HasPrivateKey
            $days = [int]([math]::Floor(($c.NotAfter - (Get-Date)).TotalDays))
            $pem  = Export-CertificatePem -Certificate $c -StoreLabel $label -Personal ([bool]$sd.Personal)

            if (-not $deep) {
                $script:R.Certificates += [pscustomobject]@{
                    Store = $label; Personal = $false; Detailed = $false; PemFile = $pem
                    Subject = $c.Subject; Issuer = $c.Issuer
                    SerialNumber = $c.SerialNumber; Thumbprint = $c.Thumbprint
                    ValidFrom = $c.NotBefore.ToString('yyyy-MM-dd'); ValidTo = $c.NotAfter.ToString('yyyy-MM-dd')
                    DaysLeft = $days; Expired = ($c.NotAfter -lt (Get-Date)); NotYetValid = ($c.NotBefore -gt (Get-Date))
                    HasPrivateKey = $false; KeyProvider = $null; KeyKind = 'no private key'
                    EKU = @(); NoEKU = $null; ClientAuth = $null; Offerable = $false
                    PolicyOids = @(); IsCns = $false; PolicyNotice = $null
                    ChainOk = $null; ChainStatus = @(); ChainElements = @()
                    RevocationOk = $null; RevocationStatus = @()
                    IssuerRaw = $null; ChainSubjectsRaw = @()
                }
                continue
            }
            $deepCount++

            $ekus = @()
            $noEku = $true
            foreach ($e in $c.Extensions) {
                if ($e.Oid.Value -eq '2.5.29.37') {
                    $noEku = $false
                    try {
                        $x = [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]$e
                        foreach ($o in $x.EnhancedKeyUsages) {
                            $eLabel = $o.FriendlyName
                            if (-not $eLabel) { $eLabel = $o.Value }
                            $ekus += "$eLabel ($($o.Value))"
                        }
                    } catch {}
                }
            }
            $clientAuth = $noEku -or ($ekus -join ' ') -match [regex]::Escape($script:OID_CLIENTAUTH)

            $key = Get-KeyProviderInfo -Certificate $c
            $pol = Get-CertificatePolicies -Certificate $c

            # Chain build WITHOUT revocation checking: isolates a pure chain problem.
            $chain = New-Object System.Security.Cryptography.X509Certificates.X509Chain
            $chain.ChainPolicy.RevocationMode = 'NoCheck'
            $chain.ChainPolicy.VerificationFlags = 'NoFlag'
            $chainOk = $false
            try { $chainOk = $chain.Build($c) } catch {}
            $chainStatus = @()
            foreach ($st in $chain.ChainStatus) { $chainStatus += $st.Status.ToString() }
            $elements = @()
            foreach ($el in $chain.ChainElements) { $elements += $el.Certificate.Subject }

            # Second pass WITH revocation: separates "broken chain" from "CRL unreachable".
            $chainRev = New-Object System.Security.Cryptography.X509Certificates.X509Chain
            $chainRev.ChainPolicy.RevocationMode = 'Online'
            $chainRev.ChainPolicy.RevocationFlag = 'ExcludeRoot'
            $chainRev.ChainPolicy.UrlRetrievalTimeout = [TimeSpan]::FromSeconds(8)
            $revOk = $false
            try { $revOk = $chainRev.Build($c) } catch {}
            $revStatus = @()
            foreach ($st in $chainRev.ChainStatus) { $revStatus += $st.Status.ToString() }

            # Offerable = a browser could actually present it. Anything outside a personal
            # store is collected for diagnosis but must never count as a match.
            $offerable = [bool]($sd.Personal -and $clientAuth -and $c.HasPrivateKey -and ($c.NotAfter -ge (Get-Date)))

            $obj = [pscustomobject]@{
                Store         = $label
                Personal      = [bool]$sd.Personal
                Detailed      = $true
                PemFile       = $pem
                Subject       = $c.Subject
                Issuer        = $c.Issuer
                SerialNumber  = $c.SerialNumber
                Thumbprint    = $c.Thumbprint
                ValidFrom     = $c.NotBefore.ToString('yyyy-MM-dd')
                ValidTo       = $c.NotAfter.ToString('yyyy-MM-dd')
                DaysLeft      = $days
                Expired       = ($c.NotAfter -lt (Get-Date))
                NotYetValid   = ($c.NotBefore -gt (Get-Date))
                HasPrivateKey = $c.HasPrivateKey
                KeyProvider   = $key.Provider
                KeyKind       = $key.Kind
                EKU           = $ekus
                NoEKU         = $noEku
                ClientAuth    = [bool]$clientAuth
                Offerable     = $offerable
                # Descriptive only. Deliberately NOT folded into Offerable: the verdict
                # engine filters on that field alone, so a policy test inside it would
                # silently change the meaning of every finding.
                PolicyOids    = $pol.Oids
                IsCns         = [bool]$pol.IsCns
                PolicyNotice  = $pol.Notice
                ChainOk       = $chainOk
                ChainStatus   = $chainStatus
                ChainElements = $elements
                RevocationOk  = $revOk
                RevocationStatus = $revStatus
                IssuerRaw     = [Convert]::ToBase64String($c.IssuerName.RawData)
                ChainSubjectsRaw = @($chain.ChainElements | ForEach-Object { [Convert]::ToBase64String($_.Certificate.SubjectName.RawData) })
            }
            $script:R.Certificates += $obj

            $tag = if ($offerable) { 'offerable' } elseif ($clientAuth -and $c.HasPrivateKey) { 'not offerable' } else { 'ignored' }
            Write-Info "[$tag] $label - $($c.Subject)"
            Write-Info "         issued by $($c.Issuer)"
            $provText = if ($key.Provider) { "$($key.Kind) ($($key.Provider))" } else { $key.Kind }
            Write-Info "         valid until $($obj.ValidTo) ($days d) - key: $provText - chain: $chainOk"
            if ($pol.IsCns) { Write-Info "         policy: CNS / national service card [$($pol.Oids -join ', ')]" }
        }
        $store.Close()

        $script:R.CertStores += [pscustomobject]@{
            Store = $label; Total = $all.Count; WithPrivateKey = $withKey.Count; Detailed = $deepCount; Note = ''
        }
        Write-Info "$label : $($all.Count) certificate(s), $($withKey.Count) with a private key"
    }

    Complete-PemExport

    # The only set a browser can present. Everything else is diagnostic context.
    $candidates = @($script:R.Certificates | Where-Object { $_.Offerable })

    Write-Info ''
    Write-Info "$($script:R.Certificates.Count) certificate(s) across $($script:R.CertStores.Count) store(s); $($candidates.Count) offerable for client authentication"

    # A client-auth certificate with a private key sitting outside a personal store is
    # never offered by any browser - which reproduces the exact three-browser symptom.
    $misplaced = @($script:R.Certificates | Where-Object { $_.Detailed -and -not $_.Personal -and $_.ClientAuth -and $_.HasPrivateKey -and -not $_.Expired })
    if ($misplaced.Count -gt 0) {
        Add-Finding -Level 'critical' -Title 'A usable client certificate is installed in the wrong store' `
            -Detail ("This certificate has a private key and Client Authentication usage, but it is not in a personal (My) store. " +
                     "No browser looks there when a server asks for a client certificate, so it is never offered - " +
                     "which looks exactly like the certificate being missing, in Edge, Chrome and Firefox alike.") `
            -Evidence @($misplaced | ForEach-Object { "$($_.Store) : $($_.Subject) [issuer $($_.Issuer)]" }) `
            -Action 'Re-import the certificate into Certificates - Current User > Personal (certmgr.msc), then re-run this tool.'
    }

    $machineCerts = @($script:R.Certificates | Where-Object { $_.Offerable -and $_.Store -eq 'LocalMachine\My' })
    if ($machineCerts.Count -gt 0) {
        Add-Finding -Level 'info' -Title 'Client certificate(s) present in the machine store' `
            -Detail ("These are in LocalMachine\My rather than the user store. Whether a browser running as this user " +
                     "can actually use them depends on the private key ACLs, which this tool does not read - treat it as " +
                     "something to check, not as a conclusion.") `
            -Evidence @($machineCerts | ForEach-Object { "$($_.Subject) [key: $($_.KeyKind)]" })
    }

    $distrusted = @($script:R.Certificates | Where-Object { $_.Store -like '*\Disallowed' })
    if ($distrusted.Count -gt 0) {
        # A managed machine routinely carries Microsoft's distrusted-CA list in the
        # machine-wide Disallowed store, so only raise this when one of the user's own
        # certificates is the one being distrusted.
        $ownDistrusted = @($distrusted | Where-Object { $_.HasPrivateKey -or $_.ClientAuth })
        if ($ownDistrusted.Count -gt 0) {
            Add-Finding -Level 'warning' -Title 'A user certificate sits in the Untrusted Certificates store' `
                -Detail ("Windows marks certificates in the Disallowed store as explicitly distrusted, and CryptoAPI reports " +
                         "them with an explicit-distrust status rather than merely an untrusted chain. Anything relying on the " +
                         "Windows certificate store is expected to honour that, so this certificate is unlikely to be usable.") `
                -Evidence @($ownDistrusted | ForEach-Object { "$($_.Store) : $($_.Subject)" }) `
                -Action 'Confirm with the PKI team whether the distrust is intentional before removing the entry.'
        }
        else {
            Add-Finding -Level 'info' -Title "$($distrusted.Count) certificate(s) in the Untrusted Certificates store" `
                -Detail 'Expected on a managed machine: this store carries the distrusted-CA list. None of these belongs to this user.' `
                -Evidence @($distrusted | Select-Object -First 10 | ForEach-Object { "$($_.Store) : $($_.Subject)" })
        }
    }

    if ($candidates.Count -eq 0) {
        Add-Finding -Level 'critical' -Title 'No certificate offerable for client authentication' `
            -Detail "No browser can offer a certificate, because there is nothing to offer from a personal store. The problem sits upstream of the site." `
            -Evidence (@("Personal stores hold no valid certificate with a private key and Client Authentication usage.") +
                       @($script:R.CertStores | ForEach-Object { "$($_.Store): $($_.Total) certificate(s), $($_.WithPrivateKey) with a private key" })) `
            -Action 'Check that the card is inserted and that the certificate propagation service is running. See also the certutil -scinfo attachment.'
    }

    foreach ($cc in $candidates) {
        if ($cc.Expired) {
            Add-Finding -Level 'critical' -Title 'A candidate certificate has expired' `
                -Detail "$($cc.Subject)" `
                -Evidence @("Valid to: $($cc.ValidTo)") `
                -Action 'Have the card renewed, then have the new certificate re-registered on the site side.'
        }
        elseif ($cc.DaysLeft -lt 30) {
            Add-Finding -Level 'warning' -Title "A candidate certificate expires in $($cc.DaysLeft) days" `
                -Detail "$($cc.Subject)" -Evidence @("Valid to: $($cc.ValidTo)")
        }
        # Local chain status is advisory, never disqualifying. Validating the client
        # certificate is the SERVER's job: a browser does not need a locally trusted
        # chain to present one. What a local chain failure can actually cause is
        # narrower than that, and depends on which failure it is.
        if (-not $cc.ChainOk) {
            $chainSt = ($cc.ChainStatus -join ' ')
            $chainEv = @("Chain status: " + ($cc.ChainStatus -join ', '),
                         "Chain built: " + ($cc.ChainElements -join ' <- '))
            # All three are folded away at the end of the report. A local chain result never
            # decides whether a browser offers the certificate - the server decides that -
            # so it is background, not something to be read before the real findings.
            if ($chainSt -match 'PartialChain') {
                Add-Finding -Level 'info' -Collapsed -Title 'An intermediate CA is missing from the local chain' `
                    -Detail ("The chain stops before reaching a root: at least one intermediate authority is absent from this " +
                             "machine. This does not by itself stop a browser from offering the certificate, but it has two real " +
                             "consequences. When the server restricts which authorities it accepts, the client matches its " +
                             "certificate's chain against that list, and a chain that stops short can fail to match. And the client " +
                             "may not send the missing intermediate to the server, which then has to supply it or reject the " +
                             "handshake. Certificate: $($cc.Subject)") `
                    -Evidence $chainEv `
                    -Action 'Install the missing intermediate CA, then re-run. Compare the chain above against the authorities listed in the Server probe section.'
            }
            elseif ($chainSt -match 'UntrustedRoot|RevocationStatusUnknown|OfflineRevocation') {
                Add-Finding -Level 'info' -Collapsed -Title 'The chain builds but does not end at a locally trusted root' `
                    -Detail ("This is normal for an enterprise or private CA whose root is not in this user's trust store, and for " +
                             "device certificates. It does not prevent a browser from offering the certificate: whether the client " +
                             "certificate is trusted is decided by the server, not by this machine. Certificate: $($cc.Subject)") `
                    -Evidence $chainEv
            }
            else {
                Add-Finding -Level 'info' -Collapsed -Title 'The certificate chain did not validate locally' `
                    -Detail ("Recorded for completeness. Local chain validity is not what decides whether a browser offers a client " +
                             "certificate - the server is what has to accept it. Certificate: $($cc.Subject)") `
                    -Evidence $chainEv
            }
        }
        elseif (-not $cc.RevocationOk -and ($cc.RevocationStatus -join ' ') -match 'Revocation') {
            Add-Finding -Level 'warning' -Title 'Revocation check impossible or negative' `
                -Detail "The chain builds, but the CRL/OCSP check fails. Certificate: $($cc.Subject)" `
                -Evidence @("Status: " + ($cc.RevocationStatus -join ', ')) `
                -Action 'Check that CRL/OCSP URLs are not blocked by the proxy.'
        }
    }
}

# Chromium's AutoSelectCertificateForUrls is a numbered list of JSON strings under one
# registry key, each binding a URL pattern to a certificate filter:
#   {"pattern":"https://[*.]example.com","filter":{"ISSUER":{"CN":"Some CA"}}}
# When a rule matches the site, Chrome and Edge pick a certificate with no dialog at all.
# When its filter matches NOTHING in the store, they show no dialog AND send no
# certificate - indistinguishable, from the user's seat, from "the site stopped asking
# me for my card". Resolving each rule against the actual store is what tells the two
# apart, so every rule is reported with the certificates it really selects.

function Get-DnParts {
    # X500DistinguishedName.Format($true) yields one RDN per line, multi-valued RDNs joined
    # by " + ". Parsing that beats splitting the flat DN on commas, which breaks on quoted
    # values that contain commas - and TS-CNS subjects do contain them.
    param($Dn)
    $parts = @{}
    if (-not $Dn) { return $parts }
    $txt = ''
    try { $txt = $Dn.Format($true) } catch { return $parts }
    foreach ($line in ($txt -split "`r?`n")) {
        foreach ($rdn in ($line -split '\s\+\s')) {
            $t = $rdn.Trim()
            if (-not $t) { continue }
            $i = $t.IndexOf('=')
            if ($i -lt 1) { continue }
            $k = $t.Substring(0, $i).Trim().ToUpperInvariant()
            $v = $t.Substring($i + 1).Trim()
            if ($v.Length -ge 2 -and $v.StartsWith('"') -and $v.EndsWith('"')) { $v = $v.Substring(1, $v.Length - 2) }
            if (-not $parts.ContainsKey($k)) { $parts[$k] = @() }
            $parts[$k] += $v
        }
    }
    return $parts
}

function Test-CertMatchesFilter {
    # Chromium semantics: every field named in the filter must match. O and OU can occur
    # more than once in a DN and match if ANY occurrence is equal. An EMPTY filter selects
    # any certificate - that is a deliberate configuration, not a parse failure, and it is
    # reported as such rather than as "no match".
    param($Filter, $SubjectParts, $IssuerParts)
    if (-not $Filter) { return $true }
    foreach ($side in @('ISSUER','SUBJECT')) {
        $spec = $Filter.$side
        if (-not $spec) { continue }
        $parts = if ($side -eq 'ISSUER') { $IssuerParts } else { $SubjectParts }
        foreach ($f in $spec.PSObject.Properties) {
            $want = [string]$f.Value
            if (-not $want) { continue }
            $have = @($parts[$f.Name.ToUpperInvariant()])
            if ($have.Count -eq 0)      { return $false }
            if (-not ($have -contains $want)) { return $false }
        }
    }
    return $true
}

function Test-PatternMatchesHost {
    # Approximation of Chromium's ContentSettingsPattern, deliberately restricted to the
    # host. Scheme, port and path are reported verbatim but never used to reject a rule:
    # wrongly ruling one out would hide a rule that is in fact active, which is the failure
    # mode this whole section exists to catch.
    param([string] $Pattern, [string] $TargetHost)
    if (-not $Pattern -or -not $TargetHost) { return $false }
    $p = $Pattern.Trim()
    if ($p -eq '*') { return $true }
    $p = $p -replace '^[a-zA-Z][a-zA-Z0-9+.-]*://', ''
    $p = $p -replace '/.*$', ''
    $p = $p -replace ':\d+$', ''
    if (-not $p -or $p -eq '*') { return [bool]$p }
    if ($p.StartsWith('[*.]')) {
        $base = $p.Substring(4)
        if (-not $base) { return $false }
        return ($TargetHost -eq $base -or $TargetHost.EndsWith('.' + $base))
    }
    return ($TargetHost -eq $p)
}

function ConvertTo-FilterText {
    param($Filter)
    if (-not $Filter) { return 'any certificate (no filter)' }
    $bits = @()
    foreach ($side in @('ISSUER','SUBJECT')) {
        $spec = $Filter.$side
        if (-not $spec) { continue }
        foreach ($f in $spec.PSObject.Properties) {
            if ([string]$f.Value) { $bits += "$side $($f.Name)=$($f.Value)" }
        }
    }
    if ($bits.Count -eq 0) { return 'any certificate (empty filter)' }
    return ($bits -join ' AND ')
}

function Get-CloudPolicyCaches {
    # Policy delivered by cloud management - Chrome Browser Cloud Management, or Google
    # Admin user policy - never reaches the registry. Chrome caches it on disk instead, as
    # a protobuf blob under the User Data tree. Protobuf stores field NUMBERS, not names,
    # so a policy cannot be found here by its name; but string VALUES are held verbatim as
    # UTF-8, and an AutoSelectCertificateForUrls entry is itself a JSON string of the shape
    # {"pattern":...,"filter":...}. That shape is distinctive enough to find directly.
    #
    # This is a heuristic on an undocumented cache, so it is reported as such: it can
    # confirm a rule, it can never prove the absence of one. chrome://policy stays
    # authoritative and the report keeps saying so.
    #
    # PRIVACY: these caches also carry the signed-in account address, device identifiers
    # and every other cloud policy value. Only the matched JSON objects are ever extracted
    # - never a general strings dump - because this output travels to a ticket.
    $out = @()
    $roots = @(
        @{ Nav = 'Chrome'; Dir = (Join-Path $env:LOCALAPPDATA 'Google\Chrome\User Data') },
        @{ Nav = 'Edge';   Dir = (Join-Path $env:LOCALAPPDATA 'Microsoft\Edge\User Data') }
    )
    foreach ($r in $roots) {
        if (-not (Test-Path -LiteralPath $r.Dir)) { continue }
        $files = @()
        # Machine-level cloud policy sits directly under User Data\Policy; user-level
        # cloud policy sits under each profile.
        foreach ($cand in @((Join-Path $r.Dir 'Policy'))) {
            if (Test-Path -LiteralPath $cand) {
                $files += @(Get-ChildItem -LiteralPath $cand -File -Recurse -ErrorAction SilentlyContinue)
            }
        }
        foreach ($prof in @(Get-ChildItem -LiteralPath $r.Dir -Directory -ErrorAction SilentlyContinue)) {
            $pd = Join-Path $prof.FullName 'Policy'
            if (Test-Path -LiteralPath $pd) {
                $files += @(Get-ChildItem -LiteralPath $pd -File -Recurse -ErrorAction SilentlyContinue)
            }
        }
        foreach ($f in $files) {
            # The signing key holds no policy values; skip it rather than scan a key blob.
            if ($f.Name -eq 'Signing Key') { continue }
            # The file sits in <profile>\Policy\<file>, so the profile is two levels up.
            # Machine-level cloud policy sits in <User Data>\Policy and is labelled as such.
            $owner = Split-Path (Split-Path (Split-Path $f.FullName -Parent) -Parent) -Leaf
            if ($owner -eq 'User Data') { $owner = 'machine level' }
            $rec = [pscustomobject]@{
                Browser = $r.Nav
                Profile = $owner
                File    = $f.FullName
                Size    = $f.Length
                Updated = $f.LastWriteTime.ToString('yyyy-MM-dd HH:mm')
                Values  = @()
                Error   = $null
            }
            try {
                $bytes = [IO.File]::ReadAllBytes($f.FullName)
                $sb = New-Object System.Text.StringBuilder
                foreach ($b in $bytes) {
                    if ($b -ge 32 -and $b -lt 127) { [void]$sb.Append([char]$b) } else { [void]$sb.Append("`n") }
                }
                $blob = $sb.ToString()
                # Brace matching rather than a regex: the value contains a nested object,
                # which a regex cannot balance.
                $from = 0
                while ($true) {
                    $i = $blob.IndexOf('{"pattern"', $from)
                    if ($i -lt 0) { break }
                    $depth = 0; $end = -1
                    for ($k = $i; $k -lt $blob.Length; $k++) {
                        if ($blob[$k] -eq '{') { $depth++ }
                        elseif ($blob[$k] -eq '}') { $depth--; if ($depth -eq 0) { $end = $k; break } }
                        elseif ($blob[$k] -eq "`n") { break }
                    }
                    if ($end -lt 0) { $from = $i + 1; continue }
                    $cand = $blob.Substring($i, $end - $i + 1)
                    try {
                        $j = $cand | ConvertFrom-Json -ErrorAction Stop
                        if ($j.PSObject.Properties.Name -contains 'pattern') { $rec.Values += $cand }
                    } catch {}
                    $from = $end + 1
                }
            } catch { $rec.Error = $_.Exception.Message }
            $out += $rec
        }
    }
    return $out
}

function Get-AutoSelectRules {
    # RegistryBases exists so the enumeration can be exercised against a scratch key
    # instead of a live policy path. It defaults to the real locations and nothing in the
    # tool passes it.
    param([string] $TargetHost, $RegistryBases, $CloudCaches = @())

    $bases = @()
    if ($RegistryBases) { $bases = @($RegistryBases) }
    else {
        foreach ($nav in @(
            @{ Nav='Chrome';   Vendor='Google\Chrome' },
            @{ Nav='Edge';     Vendor='Microsoft\Edge' },
            @{ Nav='Chromium'; Vendor='Chromium' })) {
            foreach ($hive in @(@{ H='HKLM'; S='Machine' }, @{ H='HKCU'; S='User' })) {
                $bases += @{
                    Nav = $nav.Nav; Scope = $hive.S
                    Key = "$($hive.H):\SOFTWARE\Policies\$($nav.Vendor)\AutoSelectCertificateForUrls"
                }
            }
        }
    }

    # Only certificates a browser could actually present are candidates: the same
    # Offerable set the rest of the tool reasons about.
    $offerable = @($script:R.Certificates | Where-Object { $_.Offerable })
    $resolved = @()
    foreach ($oc in $offerable) {
        $c = Get-CertificateByThumbprint -Thumbprint $oc.Thumbprint -StoreLabel $oc.Store
        if (-not $c) { continue }
        $resolved += [pscustomobject]@{
            Record  = $oc
            Subject = $c.Subject
            SParts  = Get-DnParts -Dn $c.SubjectName
            IParts  = Get-DnParts -Dn $c.IssuerName
        }
    }

    # Registry and cloud cache are flattened into one list of raw values, so both go
    # through exactly the same parsing, filter matching and verdict path. A rule found in
    # a cloud cache must not be analysed by a second, less-tested code path.
    $sources = @()
    foreach ($b in $bases) {
        if (-not (Test-Path $b.Key)) { continue }
        $p = Get-ItemProperty $b.Key -ErrorAction SilentlyContinue
        if (-not $p) { continue }
        foreach ($name in $p.PSObject.Properties.Name) {
            if ($name -like 'PS*') { continue }
            $val = [string]$p.$name
            if (-not $val) { continue }
            $sources += [pscustomobject]@{ Nav = $b.Nav; Scope = $b.Scope; Key = $b.Key; Index = $name; Value = $val }
        }
    }

    $script:R.Browsers.CloudPolicyCaches = @($CloudCaches)
    foreach ($cc in @($CloudCaches)) {
        $n = 0
        foreach ($v in @($cc.Values)) {
            $n++
            $sources += [pscustomobject]@{
                Nav = $cc.Browser; Scope = "cloud policy cache [$($cc.Profile)]"
                Key = $cc.File; Index = "match $n"; Value = $v
            }
        }
    }

    $rules = @()
    foreach ($src in $sources) {
        $b    = @{ Nav = $src.Nav; Scope = $src.Scope; Key = $src.Key }
        $name = $src.Index
        $val  = $src.Value
        if ($true) {
            $pattern = $null; $filters = @(); $parseError = $null
            try {
                $j = $val | ConvertFrom-Json -ErrorAction Stop
                $pattern = [string]$j.pattern
                # The schema carries a single "filter". Some builds accept a "filters"
                # array; both are handled so an unparsed rule is never reported as absent.
                if ($j.PSObject.Properties.Name -contains 'filters' -and $j.filters) { $filters = @($j.filters) }
                elseif ($j.PSObject.Properties.Name -contains 'filter')              { $filters = @($j.filter) }
                else { $filters = @($null) }
            } catch { $parseError = $_.Exception.Message }

            $selects = @()
            if (-not $parseError) {
                foreach ($rc in $resolved) {
                    foreach ($flt in $filters) {
                        if (Test-CertMatchesFilter -Filter $flt -SubjectParts $rc.SParts -IssuerParts $rc.IParts) {
                            if ($selects -notcontains $rc) { $selects += $rc }
                            break
                        }
                    }
                }
            }

            $rules += [pscustomobject]@{
                Browser         = $b.Nav
                Scope           = $b.Scope
                Key             = $b.Key
                Index           = $name
                Pattern         = $pattern
                FilterText      = (($filters | ForEach-Object { ConvertTo-FilterText $_ }) -join '  OR  ')
                Raw             = $val
                ParseError      = $parseError
                TargetsThisSite = [bool](Test-PatternMatchesHost -Pattern $pattern -TargetHost $TargetHost)
                Selects         = @($selects | ForEach-Object { $_.Subject })
                SelectsKind     = @($selects | ForEach-Object { [string]$_.Record.KeyKind })
                SelectsCount    = $selects.Count
            }
        }
    }

    $script:R.Browsers.AutoSelect = $rules
    return $rules
}

# Firefox DOES remember a client certificate per site, even though it has no policy
# equivalent to AutoSelectCertificateForUrls. Ticking "Remember this decision" in the
# certificate dialog writes an entry to ClientAuthRememberList.bin in the profile, and
# from then on Firefox sends that certificate to that host without ever asking again.
# That is the same silent outcome as a Chromium auto-select rule, reached by a different
# route - and it is invisible in prefs.js, so a check that reads only prefs will miss it.

function ConvertFrom-FirefoxDbKey {
    # nsIX509Cert.dbKey, base64: 8 reserved zero bytes, then two big-endian 32-bit lengths
    # (serial, issuer DER), then the serial bytes followed by the issuer DER. Serial plus
    # issuer identifies exactly one certificate.
    param([string] $DbKey)
    $r = [ordered]@{ Serial = $null; IssuerDn = $null; IssuerDer = $null; Error = $null }
    if ([string]::IsNullOrWhiteSpace($DbKey)) { $r.Error = 'empty'; return $r }
    $d = $null
    try { $d = [Convert]::FromBase64String($DbKey.Trim()) } catch { $r.Error = 'not base64'; return $r }
    if ($d.Length -lt 16) { $r.Error = 'too short'; return $r }
    $serLen = ((([int]$d[8]  -shl 24) -bor ([int]$d[9]  -shl 16)) -bor (([int]$d[10] -shl 8) -bor [int]$d[11]))
    $issLen = ((([int]$d[12] -shl 24) -bor ([int]$d[13] -shl 16)) -bor (([int]$d[14] -shl 8) -bor [int]$d[15]))
    if ($serLen -lt 0 -or $issLen -lt 0 -or (16 + $serLen + $issLen) -ne $d.Length) { $r.Error = 'unexpected layout'; return $r }
    $r.Serial = (($d[16..(16 + $serLen - 1)] | ForEach-Object { '{0:X2}' -f $_ }) -join '')
    $issuer = [byte[]]$d[(16 + $serLen)..($d.Length - 1)]
    $r.IssuerDer = [Convert]::ToBase64String($issuer)
    try { $r.IssuerDn = (New-Object System.Security.Cryptography.X509Certificates.X500DistinguishedName(,$issuer)).Name } catch {}
    return $r
}

function Get-FirefoxClientAuthRemember {
    # ClientAuthRememberList.bin is a fixed-stride binary file: 1286-byte records holding a
    # 256-byte key at +6 and a 1024-byte value at +262, both NUL-padded. That layout is
    # derived from observation, not from documentation, so it is validated before use and a
    # file that does not fit is reported as UNPARSED - never as "no remembered certificate".
    # Confusing those two would invent an all-clear on the very setting being investigated.
    param([string] $ProfilePath)

    $out = [ordered]@{ File = $null; Entries = @(); Parsed = $false; Note = $null }
    $f = Join-Path $ProfilePath 'ClientAuthRememberList.bin'
    if (-not (Test-Path -LiteralPath $f)) {
        $out.Parsed = $true
        $out.Note = 'no ClientAuthRememberList.bin - no per-site certificate has been remembered in this profile'
        return $out
    }
    $out.File = $f
    $b = $null
    try { $b = [IO.File]::ReadAllBytes($f) } catch { $out.Note = "unreadable: $($_.Exception.Message)"; return $out }

    $stride = 1286; $keyOff = 6; $keyLen = 256; $valOff = 262; $valLen = 1024
    if ($b.Length -eq 0 -or ($b.Length % $stride) -ne 0) {
        $out.Note = ("file is $($b.Length) bytes, which does not fit the expected $stride-byte record layout - " +
                     "NOT parsed. Inspect it by hand, or check Settings > Privacy & Security > Certificates in Firefox.")
        return $out
    }

    $take = {
        param($arr, [int]$off, [int]$len)
        $end = $off + $len - 1
        if ($end -ge $arr.Length) { return '' }
        $s = ''
        for ($i = $off; $i -le $end; $i++) {
            if ($arr[$i] -eq 0) { break }
            if ($arr[$i] -lt 32 -or $arr[$i] -ge 127) { return $null }
            $s += [char]$arr[$i]
        }
        return $s
    }

    for ($rec = 0; $rec -lt ($b.Length / $stride); $rec++) {
        $base = $rec * $stride
        $key = & $take $b ($base + $keyOff) $keyLen
        $val = & $take $b ($base + $valOff) $valLen
        if ($null -eq $key -or -not $key) { continue }
        # Key is "<host>,<...>,<originAttributes>"; the host is the first field.
        $hostName = ($key -split ',')[0]
        if (-not $hostName) { continue }
        $dec = ConvertFrom-FirefoxDbKey -DbKey $val
        $out.Entries += [pscustomobject]@{
            Host = $hostName; Key = $key
            Serial = $dec.Serial; IssuerDn = $dec.IssuerDn; IssuerDer = $dec.IssuerDer
            DecodeError = $dec.Error
        }
    }
    $out.Parsed = $true
    if ($out.Entries.Count -eq 0) { $out.Note = 'file present but holds no readable entry' }
    return $out
}

function Resolve-RememberedCertificate {
    # Serial plus issuer, compared against the store. The issuer is compared as DER rather
    # than as text, for the same reason the CA-list matching does: string forms of a DN vary.
    param($Entry)
    foreach ($rec in $script:R.Certificates) {
        if (-not $rec.IssuerRaw) { continue }
        if ($rec.IssuerRaw -ne $Entry.IssuerDer) { continue }
        $a = ([string]$rec.SerialNumber).TrimStart('0')
        $b = ([string]$Entry.Serial).TrimStart('0')
        if ($a -and $b -and $a -eq $b) { return $rec }
    }
    return $null
}

function Get-BrowserConfig {
    param([string] $TargetHost)
    Write-Section 'Browser configuration'

    # --- Chrome / Edge / Chromium: which certificate is auto-selected, for which sites
    $caches = Get-CloudPolicyCaches
    $rules  = Get-AutoSelectRules -TargetHost $TargetHost -CloudCaches $caches

    if ($caches.Count -gt 0) {
        Write-Info "Cloud-managed browser policy detected: $($caches.Count) cache file(s) scanned"
        foreach ($cc in $caches) {
            $what = if ($cc.Error) { "unreadable - $($cc.Error)" }
                    elseif (@($cc.Values).Count -gt 0) { "$(@($cc.Values).Count) certificate auto-selection rule(s) found" }
                    else { 'no certificate auto-selection rule found' }
            Write-Info "   $($cc.Browser) [$($cc.Profile)] updated $($cc.Updated) - $what"
        }
    } else {
        Write-Info 'No cloud policy cache found for Chrome or Edge on this profile'
    }

    if ($rules.Count -eq 0) {
        Write-Info 'Chrome / Edge : no AutoSelectCertificateForUrls rule in the registry or in a cloud policy cache'
    }
    foreach ($r in $rules) {
        $where = "$($r.Browser) [$($r.Scope), rule $($r.Index)]"
        if ($r.ParseError) {
            Write-Warn "$where : rule cannot be parsed - $($r.ParseError)"
            Write-Info  "         raw: $($r.Raw)"
            continue
        }
        $mark = if ($r.TargetsThisSite) { ' <- matches this site' } else { '' }
        if ($r.TargetsThisSite) { Write-Warn "$where pattern: $($r.Pattern)$mark" }
        else                    { Write-Info "$where pattern: $($r.Pattern)" }
        Write-Info "         filter: $($r.FilterText)"
        if ($r.SelectsCount -eq 0) {
            Write-Warn "         selects: NOTHING - no certificate in the store matches this filter"
        } else {
            for ($i = 0; $i -lt $r.Selects.Count; $i++) {
                Write-Info "         selects: $($r.Selects[$i])  [$($r.SelectsKind[$i])]"
            }
        }
    }

    $targeting = @($rules | Where-Object { $_.TargetsThisSite -and -not $_.ParseError })
    $dead      = @($targeting | Where-Object { $_.SelectsCount -eq 0 })
    $live      = @($targeting | Where-Object { $_.SelectsCount -gt 0 })

    if ($dead.Count -gt 0) {
        Add-Finding -Level 'critical' -Title 'An auto-selection rule targets this site and matches no certificate' `
            -Detail ("Chrome and Edge apply this rule before showing any dialog. Its filter matches nothing in the store, " +
                     "so the browser selects nothing, offers no choice, and sends no certificate. From the user's seat " +
                     "this is exactly the reported symptom: the certificate prompt simply stopped appearing. A filter " +
                     "naming an issuer that has since been renewed or replaced produces this precisely.") `
            -Evidence @($dead | ForEach-Object { "$($_.Browser) [$($_.Scope)] pattern $($_.Pattern) | filter: $($_.FilterText)" }) `
            -Action 'Compare the filter with the real issuer of the certificates listed above, then correct or remove the rule via GPO. Confirm at chrome://policy or edge://policy.'
    }
    if ($live.Count -gt 0) {
        # Not a fault by itself - this is what the policy is for. It matters because it
        # removes the dialog, so the certificate it picks is worth stating outright.
        $lvl = if (@($live | Where-Object { $_.SelectsCount -gt 1 }).Count -gt 0) { 'warning' } else { 'info' }
        Add-Finding -Level $lvl -Title 'This site has an automatic certificate selection rule' `
            -Detail ("No certificate dialog will be shown for this site: the browser applies the rule below. " +
                     "Where a rule resolves to more than one certificate the browser picks one on its own, and a " +
                     "silently wrong pick looks identical to a silently correct one.") `
            -Evidence @($live | ForEach-Object {
                        @("$($_.Browser) [$($_.Scope)] pattern $($_.Pattern) | filter: $($_.FilterText)") +
                        @($_.Selects | ForEach-Object { "   selects: $_" }) }) `
            -Action 'Check that the certificate named here is the one the site expects. To restore the dialog for a test, remove the rule via GPO.'
    }

    # --- Firefox: prefs.js, policies.json, and remembered per-site certificates
    #
    # Firefox has no ADMINISTRATIVE per-site rule - nothing equivalent to
    # AutoSelectCertificateForUrls exists in prefs or policies.json, and
    # security.default_personal_cert is a single global switch. But the USER can bind a
    # certificate to a site by ticking "Remember this decision", and that binding is
    # per-site, persistent, and produces exactly the same silent outcome. It lives in
    # ClientAuthRememberList.bin, not in prefs.js.
    Write-Info 'Firefox : no per-site POLICY exists, but per-site user choices are remembered - reading them below'

    $ff = [ordered]@{ Profiles = @(); Policies = $null
        PerSiteRules = 'no administrative per-site rule exists (security.default_personal_cert is global); per-site choices remembered by the user are read from ClientAuthRememberList.bin'
        Note =
        'prefs.js holds only CHANGED values and is written only when Firefox closes. A value absent here means "not set in this file" and must be confirmed in about:config with Firefox running.' }

    $root = Join-Path $env:APPDATA 'Mozilla\Firefox\Profiles'
    if (Test-Path $root) {
        foreach ($d in Get-ChildItem $root -Directory -ErrorAction SilentlyContinue) {
            $pf = Join-Path $d.FullName 'prefs.js'
            $entry = [ordered]@{
                Profile       = $d.Name
                PersonalCert  = 'not set in prefs.js - confirm in about:config'
                OsClientCerts = 'not set in prefs.js - confirm in about:config'
            }
            if (Test-Path $pf) {
                $txt = Get-Content $pf -Raw -ErrorAction SilentlyContinue
                if ($txt -match 'user_pref\("security\.default_personal_cert",\s*"([^"]*)"\)') { $entry.PersonalCert = $Matches[1] }
                if ($txt -match 'user_pref\("security\.osclientcerts\.autoload",\s*(true|false)\)') { $entry.OsClientCerts = $Matches[1] }
            }
            $ff.Profiles += [pscustomobject]$entry
            Write-Info "Firefox [$($d.Name)] default_personal_cert = $($entry.PersonalCert)"
            Write-Info "Firefox [$($d.Name)] osclientcerts.autoload = $($entry.OsClientCerts)"

            if ($entry.PersonalCert -match 'Select Automatically') {
                Add-Finding -Level 'warning' -Title 'Firefox is set to select the certificate automatically' `
                    -Detail "Firefox then picks the first matching certificate without showing any dialog. The symptom is identical to no choice being offered." `
                    -Evidence @("Profile $($d.Name): security.default_personal_cert = $($entry.PersonalCert)") `
                    -Action 'Switch it back to "Ask me every time" for the duration of the diagnosis.'
            }
            if ($entry.OsClientCerts -eq 'false') {
                Add-Finding -Level 'warning' -Title 'Firefox is not allowed to read the Windows certificate store' `
                    -Detail "security.osclientcerts.autoload is explicitly false: card certificates published into Windows are invisible to Firefox." `
                    -Evidence @("Profile $($d.Name): security.osclientcerts.autoload = false") `
                    -Action 'Set the preference to true in about:config, then restart Firefox. Otherwise load the middleware PKCS#11 module.'
            }

            # --- remembered per-site certificate choices
            $rem = Get-FirefoxClientAuthRemember -ProfilePath $d.FullName
            $entry.RememberFile   = $rem.File
            $entry.RememberParsed = $rem.Parsed
            $entry.RememberNote   = $rem.Note
            $entry.Remembered     = @()

            if (-not $rem.Parsed) {
                Write-Warn "Firefox [$($d.Name)] remembered certificates: $($rem.Note)"
                Add-Finding -Level 'inconclusive' -Title 'Firefox remembered-certificate list could not be read' `
                    -Detail ("ClientAuthRememberList.bin holds the per-site certificate choices the user asked Firefox to " +
                             "remember. It could not be parsed here, so this check proves nothing either way - it must not " +
                             "be read as 'no certificate is remembered'.") `
                    -Evidence @("Profile $($d.Name): $($rem.Note)") `
                    -Action 'Check Firefox: Settings > Privacy & Security > Certificates, or close Firefox and inspect the file by hand.'
            }
            elseif ($rem.Entries.Count -eq 0) {
                Write-Info "Firefox [$($d.Name)] remembered certificates: none"
            }
            else {
                foreach ($e in $rem.Entries) {
                    $match   = if ($e.Serial) { Resolve-RememberedCertificate -Entry $e } else { $null }
                    $isTarget = [bool]($TargetHost -and $e.Host -eq $TargetHost)
                    $desc = if (-not $e.Serial) { 'NO certificate (empty entry)' }
                            elseif ($match)     { "$($match.Subject)" }
                            else                { "serial $($e.Serial), issuer $($e.IssuerDn) - NOT in the store" }
                    $entry.Remembered += [pscustomobject]@{
                        Host = $e.Host; Serial = $e.Serial; IssuerDn = $e.IssuerDn
                        Certificate = $desc; InStore = [bool]$match
                        KeyKind = $(if ($match) { [string]$match.KeyKind } else { '' })
                        TargetsThisSite = $isTarget
                    }
                    if ($isTarget) { Write-Warn "Firefox [$($d.Name)] remembers a certificate for THIS site: $($e.Host)" }
                    else           { Write-Info "Firefox [$($d.Name)] remembers for $($e.Host):" }
                    Write-Info "         -> $desc"
                }

                $mine = @($entry.Remembered | Where-Object { $_.TargetsThisSite })
                $gone = @($mine | Where-Object { $_.Serial -and -not $_.InStore })
                $none = @($mine | Where-Object { -not $_.Serial })

                if ($none.Count -gt 0) {
                    Add-Finding -Level 'critical' -Title 'Firefox has remembered "no certificate" for this site' `
                        -Detail ("The remembered entry for this host names no certificate. Firefox applies it without asking, " +
                                 "so no dialog appears and nothing is sent - which is the reported symptom exactly.") `
                        -Evidence @("Profile $($d.Name): $($mine[0].Host) -> no certificate") `
                        -Action 'To clear it: close Firefox, then rename ClientAuthRememberList.bin in the profile folder (path in the report) - Firefox recreates it empty and asks again. Clearing site settings/data for the host through the Firefox UI has the same effect.'
                }
                elseif ($gone.Count -gt 0) {
                    Add-Finding -Level 'critical' -Title 'Firefox remembers a certificate for this site that is no longer present' `
                        -Detail ("The remembered choice points at a certificate that is not in the store any more - a renewed " +
                                 "or replaced card produces this. Firefox applies the remembered decision for this host rather " +
                                 "than asking again, so the user sees no dialog.") `
                        -Evidence @($gone | ForEach-Object { "Profile $($d.Name): $($_.Host) -> $($_.Certificate)" }) `
                        -Action 'To clear it: close Firefox, then rename ClientAuthRememberList.bin in the profile folder (path in the report) - Firefox recreates it empty and asks again. Clearing site settings/data for the host through the Firefox UI has the same effect.'
                }
                elseif ($mine.Count -gt 0) {
                    Add-Finding -Level 'warning' -Title 'Firefox always uses one remembered certificate for this site' `
                        -Detail ("The user asked Firefox to remember a certificate for this host, so Firefox sends it without " +
                                 "showing any dialog. This is a per-site, per-profile binding and it is not visible in prefs.js. " +
                                 "If this is the wrong certificate, the site refuses an identity the user was never asked about.") `
                        -Evidence @($mine | ForEach-Object { "Profile $($d.Name): $($_.Host) -> $($_.Certificate)" }) `
                        -Action 'To restore the dialog: close Firefox, then rename ClientAuthRememberList.bin in the profile folder (path in the report) - Firefox recreates it empty and asks again. Clearing site settings/data for the host through the Firefox UI has the same effect.'
                }
            }
            $ff.Profiles[-1] = [pscustomobject]$entry
        }
    } else { Write-Info 'No Firefox profile found' }

    foreach ($pj in @(
        (Join-Path ${env:ProgramFiles} 'Mozilla Firefox\distribution\policies.json'),
        (Join-Path ${env:ProgramFiles(x86)} 'Mozilla Firefox\distribution\policies.json'))) {
        if ($pj -and (Test-Path $pj)) {
            $ff.Policies = Get-Content $pj -Raw -ErrorAction SilentlyContinue
            Write-Info "policies.json present: $pj"
        }
    }
    $script:R.Browsers.Firefox = $ff

    # -CheckUrls, run last so it can consult BOTH mechanisms: the Chromium policy rules and
    # the certificates Firefox has been told to remember. Answering for only one browser
    # would be worse than not answering, because the two fail in the same visible way.
    $script:R.Browsers.UrlChecks = @()
    if ($CheckUrls -and $CheckUrls.Count -gt 0) {
        Write-Info ''
        Write-Info 'Certificate automatically used for each requested URL:'
        foreach ($u in $CheckUrls) {
            $h = $u
            try { $h = ([uri]$(if ($u -match '^[a-zA-Z][a-zA-Z0-9+.-]*://') { $u } else { "https://$u" })).Host } catch {}

            $hit = @($rules | Where-Object { -not $_.ParseError -and (Test-PatternMatchesHost -Pattern $_.Pattern -TargetHost $h) })
            $ffHit = @()
            foreach ($prof in $ff.Profiles) {
                foreach ($rm in @($prof.Remembered)) {
                    if ($rm.Host -eq $h) { $ffHit += [pscustomobject]@{ Profile = $prof.Profile; Entry = $rm } }
                }
            }

            $entry = [pscustomobject]@{
                Url = $u; Host = $h
                ChromiumRules   = @($hit | ForEach-Object { "$($_.Browser) [$($_.Scope)] $($_.Pattern) | $($_.FilterText)" })
                ChromiumSelects = @($hit | ForEach-Object { $_.Selects } | Select-Object -Unique)
                ChromiumOutcome = ''
                FirefoxOutcome  = ''
                FirefoxSelects  = @($ffHit | ForEach-Object { $_.Entry.Certificate })
            }

            Write-Info "   $h"
            if ($hit.Count -eq 0) {
                $entry.ChromiumOutcome = 'no rule - the browser asks the user to choose'
                Write-Info "      Chrome/Edge : no rule -> the certificate dialog is shown"
            } elseif (@($hit | Where-Object { $_.SelectsCount -gt 0 }).Count -eq 0) {
                $entry.ChromiumOutcome = 'rule matches, but no certificate satisfies its filter - no dialog and no certificate'
                Write-Warn "      Chrome/Edge : rule matches but selects NOTHING -> no dialog, no certificate sent"
            } else {
                $entry.ChromiumOutcome = 'auto-selected without a dialog'
                Write-Info "      Chrome/Edge : auto-selected without a dialog"
                foreach ($s in $entry.ChromiumSelects) { Write-Info "         -> $s" }
                # Chromium resolves overlapping patterns by its own specificity rules, not
                # by registry order, so naming a single winner here would be a guess.
                if ($hit.Count -gt 1) { Write-Warn "         ($($hit.Count) rules match this host - Chromium applies the most specific one; resolve by hand)" }
            }

            # A profile whose list could not be parsed is reported as unknown, never as "no".
            $unparsed = @($ff.Profiles | Where-Object { $_.RememberFile -and -not $_.RememberParsed })
            if ($ffHit.Count -gt 0) {
                $entry.FirefoxOutcome = 'remembered - used without a dialog'
                Write-Warn "      Firefox     : a certificate is remembered for this host -> no dialog"
                foreach ($x in $ffHit) { Write-Info "         [$($x.Profile)] -> $($x.Entry.Certificate)" }
            } elseif ($unparsed.Count -gt 0) {
                $entry.FirefoxOutcome = 'unknown - a remembered-certificate list could not be read'
                Write-Warn "      Firefox     : unknown - a remembered-certificate list could not be read"
            } else {
                $entry.FirefoxOutcome = 'nothing remembered - the dialog is shown'
                Write-Info "      Firefox     : nothing remembered -> the certificate dialog is shown"
            }

            $script:R.Browsers.UrlChecks += $entry
        }
    }
}

function Get-NetworkConfig {
    param([string] $TargetHost, [int] $TargetPort)
    Write-Section 'Network and proxy'

    $n = [ordered]@{}
    $n.WinHttp = (Invoke-External -Program 'netsh.exe' -Arguments @('winhttp','show','proxy') -TimeoutMs 10000).Trim()
    Write-Info ($n.WinHttp -replace "`r?`n", ' | ')

    try {
        $ie = Get-ItemProperty 'HKCU:\Software\Microsoft\Windows\CurrentVersion\Internet Settings' -ErrorAction Stop
        $n.ProxyEnabled = [bool]$ie.ProxyEnable
        $n.ProxyServer  = [string]$ie.ProxyServer
        $n.PacUrl       = [string]$ie.AutoConfigURL
        Write-Info "WinINET: enabled=$($n.ProxyEnabled) server='$($n.ProxyServer)' pac='$($n.PacUrl)'"
    } catch {}

    if ($TargetHost) {
        try {
            $uri = [Uri]"https://$TargetHost`:$TargetPort"
            $sys = [System.Net.WebRequest]::GetSystemWebProxy()
            $eff = $sys.GetProxy($uri)
            if ($eff -and $eff.Authority -ne $uri.Authority) {
                $n.EffectiveProxy = $eff.AbsoluteUri
                Write-Warn "Effective proxy for this site: $($eff.Authority)"
            } else {
                $n.EffectiveProxy = 'none (direct connection)'
                Write-Info 'Effective proxy for this site: none (direct connection)'
            }
        } catch { $n.EffectiveProxy = "undetermined: $($_.Exception.Message)" }

        try {
            $dns = [System.Net.Dns]::GetHostAddresses($TargetHost)
            $n.DNS = @($dns | ForEach-Object { $_.IPAddressToString })
            Write-Info "DNS: $($n.DNS -join ', ')"
        } catch {
            $n.DNS = @()
            Add-Finding -Level 'critical' -Title 'The site name does not resolve to an IP address' `
                -Detail $_.Exception.Message -Evidence @("Host: $TargetHost") `
                -Action 'Check the URL, DNS and VPN.'
        }
    }
    $script:R.Network = $n
}

#endregion

#region ---------------------------------------------------------- finding engine

function Compare-CertificatesToCaList {
    param($Probe)

    # Offerable only. A private-key certificate sitting in a non-personal store (Other
    # People, Trusted People, an intermediate store) can never be presented to a server,
    # so counting it here would flip a correct "no match" verdict into a wrong one.
    $candidates = @($script:R.Certificates | Where-Object { $_.Offerable })

    if ($Probe.Status -eq 'Failed') {
        if ($Probe.Error -match 'PROXY_AUTH') {
            Add-Finding -Level 'inconclusive' -Title 'The proxy requires authentication, so the probe cannot get through' `
                -Detail ("The proxy answered 407 to the CONNECT. This probe does not authenticate to the proxy, " +
                         "so it never reaches the server. That says NOTHING about what the site requires: " +
                         "it is not a connectivity problem on this machine, and the browser authenticates normally.") `
                -Evidence @("Path: $($Probe.Path)", "Proxy: $($Probe.Proxy)", "Reply: $($Probe.Error)") `
                -Action 'Use chrome://net-export on the machine to obtain the CA list, or re-run with -NoProxy if network policy allows it.'
            return
        }
        Add-Finding -Level 'inconclusive' -Title 'Could not reach the site, so nothing can be concluded about the certificate request' `
            -Detail "The probe could not establish a TCP/TLS connection. This does NOT mean the server does not request a certificate." `
            -Evidence @("Path: $($Probe.Path)", "Proxy: $($Probe.Proxy)", "Error: $($Probe.Error)") `
            -Action 'Check connectivity, proxy and VPN, then re-run.'
        return
    }

    if ($Probe.Status -eq 'Unreadable') {
        $reason = 'the server refused to negotiate TLS 1.2'
        if ($Probe.Alert) { $reason = "the server replied with a TLS alert ($($Probe.Alert))" }
        elseif ($Probe.NegotiatedVersion -and $Probe.NegotiatedVersion -ne '0x0303') { $reason = "the server negotiated $($Probe.NegotiatedVersion) rather than TLS 1.2" }
        Add-Finding -Level 'inconclusive' -Title 'Accepted CA list UNREADABLE - the server requires TLS 1.3' `
            -Detail ("Under TLS 1.3 the CertificateRequest message is encrypted, so this probe cannot read it. " +
                     "This result does NOT support concluding that the server does not request a client certificate: " +
                     "the two situations are indistinguishable here. Do not escalate on this basis.") `
            -Evidence @("Reason: $reason", "Path: $($Probe.Path)", "Proxy: $($Probe.Proxy)") `
            -Action 'Use chrome://net-export on the machine, or openssl s_client -tls1_2, or ask the site owner for the configuration.'
        return
    }

    if ($Probe.Status -eq 'NoRequest') {
        Add-Finding -Level 'critical' -Title 'The server requests NO client certificate at this URL' `
            -Detail ("The TLS 1.2 handshake completed in full and contains no CertificateRequest message. " +
                     "No browser can therefore offer a certificate: the problem is neither the card nor the machine.") `
            -Evidence @("Negotiated version: $($Probe.NegotiatedVersion)", "Path: $($Probe.Path)", "Proxy: $($Probe.Proxy)",
                        "Server certificate issued by: $($Probe.ServerCertIssuer)") `
            -Action 'Escalate to the site owner or the network team: wrong URL, wrong entry point, or client authentication disabled.'
        return
    }

    if ($Probe.CaListEmpty) {
        Add-Finding -Level 'info' -Title 'The server requests a certificate without restricting the accepted authorities' `
            -Detail "The accepted CA list is empty, so any client certificate is admissible. The filtering does not come from here." `
            -Evidence @("Negotiated version: $($Probe.NegotiatedVersion)", 'certificate_authorities: empty list') `
            -Action 'Look elsewhere: local certificate chain, automatic selection policy, or application-level refusal on the site.'
        return
    }

    # Strict comparison: DER of the issuer DN, and DER of each chain link subject.
    $caB64 = @($Probe.CaRaw | ForEach-Object { [Convert]::ToBase64String($_) })
    $matched = @()
    foreach ($c in $candidates) {
        $hit = $false
        $via = $null
        if ($caB64 -contains $c.IssuerRaw) { $hit = $true; $via = 'direct issuer' }
        else {
            foreach ($s in $c.ChainSubjectsRaw) {
                if ($caB64 -contains $s) { $hit = $true; $via = 'chain authority'; break }
            }
        }
        if ($hit) { $matched += [pscustomobject]@{ Subject = $c.Subject; Issuer = $c.Issuer; Via = $via; Thumbprint = $c.Thumbprint; Store = $c.Store } }
    }

    $script:R.Probe.Matches = $matched

    if ($candidates.Count -eq 0) {
        Add-Finding -Level 'critical' -Title 'The server requests a certificate, but the store holds none that is usable' `
            -Detail "The server requires a client certificate; no valid certificate with a private key and Client Authentication usage is present." `
            -Evidence @("CAs accepted by the server: " + ($Probe.CaList -join ' | ')) `
            -Action 'See the Certificates section and the certutil -scinfo attachment.'
        return
    }

    if ($matched.Count -eq 0) {
        Add-Finding -Level 'critical' -Title 'NO certificate on this machine matches the authorities the server accepts' `
            -Detail ("This is the most likely explanation of the symptom: since no certificate can possibly match, " +
                     "the browser shows no selection dialog at all - identically on Edge, Chrome and Firefox.") `
            -Evidence (@("CAs accepted by the server (" + $Probe.CaList.Count + "):") +
                       @($Probe.CaList | ForEach-Object { "   - $_" }) +
                       @("Issuers of the certificates on this machine (" + $candidates.Count + "):") +
                       @($candidates | ForEach-Object { "   - $($_.Issuer)" })) `
            -Action 'Escalate to the PKI team and the site owner: a CA was renewed on one side without updating the other. Attach this report.'
    }
    else {
        Add-Finding -Level 'ok' -Title "$($matched.Count) certificate(s) match the authorities the server accepts" `
            -Detail ("The server requests a certificate and at least one certificate on this machine can answer it, " +
                     "so the selection dialog SHOULD appear. If it does not, the cause is downstream.") `
            -Evidence @($matched | ForEach-Object { "$($_.Subject) [matched by $($_.Via)]" }) `
            -Action 'Then check: AutoSelectCertificateForUrls policy, the Firefox automatic-selection setting, and the client authentication cache (Clear SSL state).'
    }
}

function Test-TlsInspection {
    param($RawProbe, $SchannelProbe)

    $issuer = $null
    if ($SchannelProbe -and $SchannelProbe.Issuer) { $issuer = $SchannelProbe.Issuer }
    elseif ($RawProbe -and $RawProbe.ServerCertIssuer) { $issuer = $RawProbe.ServerCertIssuer }
    if (-not $issuer) { return }

    $vendors = 'Zscaler|Netskope|Palo Alto|PAN-OS|Fortinet|FortiGate|Blue Coat|Broadcom ProxySG|McAfee|Skyhigh|Sophos|Forcepoint|Websense|Trend Micro|Check Point|Cisco Umbrella|iboss|Barracuda|Sangfor|Kaspersky|ESET|Bitdefender|Avast|AVG'
    if ($issuer -match $vendors) {
        Add-Finding -Level 'critical' -Title 'TLS inspection detected on this domain' `
            -Detail ("The certificate presented by the server is issued by an inspection appliance, not by the public authority of the site. " +
                     "TLS inspection breaks client-certificate authentication silently, across all browsers at once.") `
            -Evidence @("Server certificate issuer: $issuer", "Path: $($SchannelProbe.Path)", "Proxy: $($SchannelProbe.Proxy)") `
            -Action 'Ask the network team to add this domain to the TLS inspection bypass list.'
    }
    else {
        Add-Finding -Level 'info' -Title 'Server certificate issuer recorded' `
            -Detail "Compare this with what a machine outside the corporate network sees (4G hotspot). A different issuer between the two confirms TLS inspection." `
            -Evidence @("Issuer: $issuer", "Path: $($SchannelProbe.Path)", "Proxy: $($SchannelProbe.Proxy)")
    }
}

#endregion

#region ---------------------------------------------------------- guided questions

function Invoke-GuidedQuestions {
    Initialize-GuidedAnswers
    # Non-interactive still runs when presets exist - that is the point of the file.
    if ($NonInteractive -and $script:PresetAnswers.Count -eq 0) { return }

    Write-Section 'Guided questions'
    if ($NonInteractive) {
        Write-Host '    Non-interactive: preset answers only, nothing is asked.' -ForegroundColor DarkGray
    } else {
        Write-Host '    Answers are timestamped and attached to the report. Press Enter to skip.' -ForegroundColor DarkGray
    }

    Ask-Guided -Id 'error-message' `
               -Question 'What is the error message, word for word?' `
               -Hint "Or: does the page load and the site itself denies access?" | Out-Null
    Ask-Guided -Id 'pin-prompted' `
               -Question 'Is the card PIN prompted for? (yes / no)' `
               -Hint 'If it is, the card is being read and the private key used: the problem is downstream.' | Out-Null
    Ask-Guided -Id 'other-site' `
               -Question 'Does the card work today on ANOTHER site that requires it? (yes / no / no other site)' `
               -Hint "If not, this is not specific to this site." | Out-Null
    Ask-Guided -Id 'last-worked' `
               -Question 'When did it last work, and what changed that day?' `
               -Hint 'Card renewal, site migration, Windows update, proxy or VPN change, new machine.' | Out-Null
    Ask-Guided -Id 'hotspot-4g' `
               -Question 'Does the site work over a 4G hotspot, off the corporate network and off VPN? (yes / no / not tested)' `
               -Hint 'The decisive test for the TLS inspection hypothesis.' | Out-Null
    Ask-Guided -Id 'other-machine' `
               -Question 'Does the site work from another machine with the same card? (yes / no / not tested)' | Out-Null
    Ask-Guided -Id 'notes' `
               -Question 'Free-form notes' | Out-Null

    Complete-GuidedAnswers
}

#endregion

#region ---------------------------------------------------------- HTML report

function ConvertTo-HtmlSafe([string] $s) {
    if ($null -eq $s) { return '' }
    return ($s -replace '&','&amp;' -replace '<','&lt;' -replace '>','&gt;' -replace '"','&quot;')
}

function New-HtmlReport {
    param([string] $Path)

    $order = @{ 'critical'=0; 'inconclusive'=1; 'warning'=2; 'ok'=3; 'info'=4 }
    $fs = @($script:R.Findings | Sort-Object { $order[$_.Level] })

    $sb = New-Object System.Text.StringBuilder
    $add = { param($t) [void]$sb.AppendLine($t) }

    & $add @'
<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Diagnostic report - smart card / client certificate</title>
<style>
:root{--bg:#F1F4F3;--surface:#FFF;--surface2:#E9EEEC;--ink:#131C1B;--ink2:#4C5A57;--ink3:#74827F;
--rule:#D3DBD9;--accent:#0F6E72;--warn:#8A5A05;--warnsf:#F7EFDC;--crit:#A03027;--critsf:#F8E7E4;
--ok:#2E6B3F;--oksf:#E2EFE5;--code:#EAEFEE;
--sans:ui-sans-serif,system-ui,"Segoe UI",Roboto,sans-serif;
--serif:ui-serif,Cambria,Georgia,serif;
--mono:ui-monospace,"Cascadia Mono",Consolas,monospace}
@media(prefers-color-scheme:dark){:root{--bg:#0F1413;--surface:#161F1E;--surface2:#1D2726;--ink:#E3EAE8;
--ink2:#A0AEAB;--ink3:#7C8A87;--rule:#2A3634;--accent:#55C2C4;--warn:#DCA950;--warnsf:#2B2314;
--crit:#E8796D;--critsf:#331C19;--ok:#79C391;--oksf:#172C1D;--code:#1B2524}}
*{box-sizing:border-box;margin:0;padding:0}
body{background:var(--bg);color:var(--ink);font-family:var(--sans);line-height:1.6;font-size:15px}
.wrap{max-width:64rem;margin:0 auto;padding:2.5rem 1.25rem 5rem;display:flex;flex-direction:column;gap:2.25rem}
header{border-bottom:2px solid var(--ink);padding-bottom:1.25rem}
.eyebrow{font-family:var(--mono);font-size:.7rem;letter-spacing:.14em;text-transform:uppercase;color:var(--accent)}
h1{font-family:var(--serif);font-size:1.9rem;font-weight:600;line-height:1.15;margin:.5rem 0}
.meta{font-family:var(--mono);font-size:.72rem;color:var(--ink3);text-transform:uppercase;letter-spacing:.05em;
display:flex;flex-wrap:wrap;gap:.4rem 1.25rem;margin-top:.5rem}
h2{font-family:var(--serif);font-size:1.3rem;font-weight:600;border-bottom:1px solid var(--rule);
padding-bottom:.5rem;margin-bottom:1rem}
.f{background:var(--surface);border:1px solid var(--rule);border-left:4px solid var(--ink3);
border-radius:3px;padding:1rem 1.15rem;margin-bottom:.85rem}
.f.critical{border-left-color:var(--crit)}.f.warning{border-left-color:var(--warn)}
.f.inconclusive{border-left-color:var(--warn)}.f.ok{border-left-color:var(--ok)}
.f.info{border-left-color:var(--accent)}
.f .lvl{font-family:var(--mono);font-size:.64rem;letter-spacing:.1em;text-transform:uppercase;font-weight:700}
.f.critical .lvl{color:var(--crit)}.f.warning .lvl,.f.inconclusive .lvl{color:var(--warn)}
.f.ok .lvl{color:var(--ok)}.f.info .lvl{color:var(--accent)}
.f h3{font-size:1rem;font-weight:650;margin:.3rem 0 .45rem}
.f p{color:var(--ink2);font-size:.93rem;margin-bottom:.5rem}
.f .evidence{background:var(--code);border-radius:2px;padding:.6rem .8rem;font-family:var(--mono);
font-size:.78rem;color:var(--ink);white-space:pre-wrap;overflow-x:auto;margin:.5rem 0}
.f .action{font-size:.9rem;border-top:1px solid var(--rule);padding-top:.5rem;margin-top:.5rem}
.f .action b{color:var(--accent)}
table{border-collapse:collapse;width:100%;font-size:.85rem;background:var(--surface)}
.ts{overflow-x:auto;border:1px solid var(--rule);border-radius:3px}
th,td{text-align:left;padding:.55rem .75rem;border-bottom:1px solid var(--rule);vertical-align:top}
th{font-family:var(--mono);font-size:.66rem;letter-spacing:.08em;text-transform:uppercase;
color:var(--ink3);background:var(--surface2)}
td.mono,code{font-family:var(--mono);font-size:.8rem}
tr:last-child td{border-bottom:none}
.badge{font-family:var(--mono);font-size:.62rem;padding:.1rem .4rem;border-radius:2px;
text-transform:uppercase;letter-spacing:.06em;white-space:nowrap}
.badge.ok{background:var(--oksf);color:var(--ok)}.badge.no{background:var(--critsf);color:var(--crit)}
.badge.wa{background:var(--warnsf);color:var(--warn)}
.badge.nt{background:var(--code);color:var(--ink2)}
pre{background:var(--code);border:1px solid var(--rule);border-radius:3px;padding:.8rem;
font-family:var(--mono);font-size:.76rem;overflow-x:auto;white-space:pre-wrap}
.note{background:var(--warnsf);border:1px solid var(--warn);border-radius:3px;padding:.9rem 1.1rem;
font-size:.9rem;color:var(--ink)}
dl{display:grid;grid-template-columns:auto 1fr;gap:.3rem 1.25rem;font-size:.9rem}
dt{font-family:var(--mono);font-size:.72rem;text-transform:uppercase;letter-spacing:.06em;color:var(--ink3);padding-top:.15rem}
footer{border-top:1px solid var(--rule);padding-top:1rem;font-family:var(--mono);font-size:.7rem;
color:var(--ink3);text-transform:uppercase;letter-spacing:.05em}
details.folded{border:1px solid var(--rule);border-radius:3px;background:var(--surface);margin-top:.5rem}
details.folded>summary{cursor:pointer;list-style:none;padding:.75rem 1rem;font-size:.88rem;color:var(--ink2)}
details.folded>summary::-webkit-details-marker{display:none}
details.folded>summary::before{content:"+";font-family:var(--mono);font-weight:700;font-size:1rem;
color:var(--accent);margin-right:.6rem}
details.folded[open]>summary::before{content:"\2212"}
details.folded[open]>summary{border-bottom:1px solid var(--rule)}
.folded-body{padding:1rem}
.folded-body .f:first-child{margin-top:0}
.howto{background:var(--surface2);border:1px solid var(--rule);border-radius:3px;padding:.85rem 1rem;
margin-top:.6rem;font-size:.85rem}
.howto ol{margin:.4rem 0 0 1.1rem;padding:0}
.howto li{margin:.25rem 0}
</style></head><body><div class="wrap">
'@

    $sys = $script:R.System
    & $add ('<header><div class="eyebrow">Automated diagnostic report</div>' +
            '<h1>Smart card client-certificate authentication</h1><div class="meta">' +
            '<span>' + (ConvertTo-HtmlSafe $script:R.Meta.Target) + '</span>' +
            '<span>' + (ConvertTo-HtmlSafe $sys.Machine) + '</span>' +
            '<span>' + (ConvertTo-HtmlSafe $sys.User) + '</span>' +
            '<span>' + (ConvertTo-HtmlSafe $sys.Time) + '</span>' +
            '<span>tool v' + $script:VERSION + '</span></div></header>')

    & $add ('<div class="note"><b>Before sharing this report:</b> it contains the machine name, ' +
            'the session identifier, the site URL and the distinguished names of the certificates. ' +
            'The output folder also holds a <code>certificates\</code> directory with every certificate ' +
            'exported as PEM - public certificates only, no private keys, but they still carry the ' +
            'full identity of their holder. Read it through and remove anything that must not leave ' +
            'before attaching it to a ticket.</div>')

    # --- findings
    # Collapsed ones are pulled out and folded at the very end, whatever their level, so the
    # top of the report holds only what calls for a decision. Nothing is dropped: the folded
    # block carries the same detail, evidence and action, and data.json is untouched.
    $fsMain   = @($fs | Where-Object { -not $_.Collapsed })
    $fsFolded = @($fs | Where-Object { $_.Collapsed })

    $writeFinding = {
        param($v)
        $lvl = switch ($v.Level) {
            'critical'     { 'Action needed' }
            'warning'      { 'Warning' }
            'inconclusive' { 'Inconclusive' }
            'ok'           { 'Healthy' }
            default        { 'Information' }
        }
        & $add ('<div class="f ' + $v.Level + '"><span class="lvl">' + $lvl + '</span>' +
                '<h3>' + (ConvertTo-HtmlSafe $v.Title) + '</h3>')
        if ($v.Detail) { & $add ('<p>' + (ConvertTo-HtmlSafe $v.Detail) + '</p>') }
        if ($v.Evidence -and $v.Evidence.Count -gt 0) {
            & $add ('<div class="evidence">' + (ConvertTo-HtmlSafe ($v.Evidence -join "`n")) + '</div>')
        }
        if ($v.Action) { & $add ('<div class="action"><b>Action:</b> ' + (ConvertTo-HtmlSafe $v.Action) + '</div>') }
        & $add '</div>'
    }

    & $add '<section><h2>Conclusions</h2>'
    if ($fsMain.Count -eq 0 -and $fsFolded.Count -eq 0) { & $add '<p>No findings.</p>' }
    elseif ($fsMain.Count -eq 0) { & $add '<p>Nothing that calls for a decision. Background detail is folded at the end of the report.</p>' }
    foreach ($v in $fsMain) { & $writeFinding $v }
    & $add '</section>'

    # --- probe
    $s = $script:R.Probe
    & $add '<section><h2>Server probe</h2><dl>'
    & $add ('<dt>Status</dt><dd>' + (ConvertTo-HtmlSafe ([string]$s.Status)) + '</dd>')
    & $add ('<dt>Path</dt><dd>' + (ConvertTo-HtmlSafe ([string]$s.Path + $(if ($s.Proxy) { " via $($s.Proxy)" } else { '' }))) + '</dd>')
    & $add ('<dt>TLS version</dt><dd>' + (ConvertTo-HtmlSafe ([string]$s.NegotiatedVersion)) + '</dd>')
    & $add ('<dt>Schannel protocol</dt><dd>' + (ConvertTo-HtmlSafe ([string]$s.SchannelProtocol)) + '</dd>')
    & $add ('<dt>Server certificate</dt><dd>' + (ConvertTo-HtmlSafe ([string]$s.ServerCertSubject)) + '</dd>')
    & $add ('<dt>Issued by</dt><dd>' + (ConvertTo-HtmlSafe ([string]$s.ServerCertIssuer)) + '</dd>')
    $sanTxt = if (@($s.ServerCertSan).Count -gt 0) { (@($s.ServerCertSan) | ForEach-Object { ConvertTo-HtmlSafe ([string]$_) }) -join '<br>' }
              else { '<span style="color:var(--ink3)">none read</span>' }
    & $add ('<dt>Subject alternative names</dt><dd class="mono">' + $sanTxt + '</dd>')
    & $add ('<dt>Requests a client certificate</dt><dd>' + $(if ($s.RequestsClientCert) { 'yes' } else { 'no / unreadable' }) + '</dd>')
    & $add '</dl>'
    if ($s.CaList -and $s.CaList.Count -gt 0) {
        & $add '<p style="margin-top:1rem"><b>Certificate authorities accepted by the server:</b></p>'
        & $add ('<pre>' + (ConvertTo-HtmlSafe (($s.CaList | ForEach-Object { "- $_" }) -join "`n")) + '</pre>')
    }
    & $add '</section>'

    # --- live authentication test
    if ($script:R.LiveAuth) {
        $las = @($script:R.LiveAuth)
        & $add '<section><h2>Live client authentication</h2>'
        & $add '<div class="ts"><table><thead><tr><th>Certificate</th><th>Store</th><th>Key</th><th>In CA list</th><th>Cert sent</th><th>Outcome</th><th>Response</th></tr></thead><tbody>'
        foreach ($la in $las) {
            $bsent = switch ([string]$la.ClientCertSent) {
                'True'  { '<span class="badge ok">yes</span>' }
                'False' { '<span class="badge no">no</span>' }
                default { '<span class="badge wa">unknown</span>' }
            }
            $bo = switch -Regex ([string]$la.Outcome) {
                '^authenticated'  { '<span class="badge ok">authenticated</span>' ; break }
                '^handshake ok'   { '<span class="badge wa">' + (ConvertTo-HtmlSafe ([string]$la.Outcome)) + '</span>' ; break }
                default           { '<span class="badge no">' + (ConvertTo-HtmlSafe ([string]$la.Outcome)) + '</span>' }
            }
            $bm = if ($la.MatchedCaList) { '<span class="badge ok">yes</span>' } else { '<span class="badge no">no</span>' }
            $resp = [string]$la.HttpStatus
            if ($la.Location) { $resp += '<br><span style="color:var(--ink3);font-size:.72rem">-> ' + (ConvertTo-HtmlSafe ([string]$la.Location)) + '</span>' }
            if ($la.Error)    { $resp += '<br><span style="color:var(--ink3);font-size:.72rem">' + (ConvertTo-HtmlSafe ([string]$la.Error)) + '</span>' }
            & $add ('<tr><td class="mono">' + (ConvertTo-HtmlSafe ([string]$la.Certificate)) + '</td><td class="mono">' +
                    (ConvertTo-HtmlSafe ([string]$la.Store)) + '</td><td class="mono">' + (ConvertTo-HtmlSafe ([string]$la.KeyKind)) +
                    $(if ($la.IsCns) { '<br><span class="badge nt">CNS</span>' }) +
                    '</td><td>' + $bm + '</td><td>' + $bsent + '</td><td>' + $bo + '</td><td class="mono">' + $resp + '</td></tr>')
        }
        & $add '</tbody></table></div>'
        # The scope sentence must match what actually ran. Under -SmartCardOnly this is a
        # subset, and a report claiming "every offerable certificate" would be false in the
        # one direction that matters: it would hide that a certificate went untested.
        $scopeTxt = if ([int]$script:R.LiveAuthExcluded -gt 0) {
            'Only certificates whose key is held on a smart card were presented (-SmartCardOnly): ' +
            [int]$script:R.LiveAuthExcluded + ' other offerable certificate(s) were excluded and NOT tested. ' +
            'Each certificate tested was presented '
        } else {
            'Every offerable certificate was presented '
        }
        & $add ('<p style="font-size:.85rem;color:var(--ink2);margin-top:.5rem">' + $scopeTxt +
                'exactly once and the tool never retries, so at most one card PIN attempt was consumed per certificate. ' +
                'The PIN is entered in Windows'' own dialog and never passes through this tool.</p>')
        & $add '</section>'
    }

    # --- certificate stores
    & $add '<section><h2>Certificate stores</h2>'
    & $add '<div class="ts"><table><thead><tr><th>Store</th><th>Certificates</th><th>With private key</th><th>Analysed in depth</th><th>Note</th></tr></thead><tbody>'
    foreach ($s2 in $script:R.CertStores) {
        $bp = if ($s2.Store -like '*\My') { '<span class="badge ok">personal</span>' } else { '' }
        & $add ('<tr><td class="mono">' + (ConvertTo-HtmlSafe $s2.Store) + ' ' + $bp + '</td><td class="mono">' + $s2.Total +
                '</td><td class="mono">' + $s2.WithPrivateKey + '</td><td class="mono">' + $s2.Detailed +
                '</td><td>' + (ConvertTo-HtmlSafe $s2.Note) + '</td></tr>')
    }
    & $add '</tbody></table></div>'
    & $add ('<p style="font-size:.85rem;color:var(--ink2);margin-top:.5rem">Only a certificate in a personal ' +
            '(My) store can be presented to a server. The other stores are collected so that a certificate ' +
            'imported into the wrong place is visible rather than silently absent.</p>')

    # --- certificates analysed in depth
    $deepCerts    = @($script:R.Certificates | Where-Object { $_.Detailed })
    $shallowCerts = @($script:R.Certificates | Where-Object { -not $_.Detailed })

    & $add '<p style="margin-top:1.25rem"><b>Certificates analysed in depth</b> (personal stores, plus every certificate holding a private key)</p>'
    & $add '<div class="ts"><table><thead><tr>'
    & $add '<th>Store</th><th>Subject</th><th>Issuer</th><th>Valid to</th><th>Key</th><th>Policy</th><th>Client auth</th><th>Chain</th><th>Offerable</th></tr></thead><tbody>'
    foreach ($c in $deepCerts) {
        $bv = if ($c.Expired) { '<span class="badge no">expired</span>' } elseif ($c.DaysLeft -lt 30) { '<span class="badge wa">' + $c.DaysLeft + ' d</span>' } else { '<span class="badge ok">ok</span>' }
        $ba = if ($c.ClientAuth) { '<span class="badge ok">yes</span>' } else { '<span class="badge no">no</span>' }
        # Amber, not red: none of these states stop a browser offering the certificate.
        $chainSt2 = ($c.ChainStatus -join ' ')
        $bc = if ($c.ChainOk) { '<span class="badge ok">ok</span>' }
              elseif ($chainSt2 -match 'PartialChain')  { '<span class="badge wa">partial</span>' }
              elseif ($chainSt2 -match 'UntrustedRoot') { '<span class="badge wa">untrusted root</span>' }
              else { '<span class="badge wa">not validated</span>' }
        $bo = if ($c.Offerable) { '<span class="badge ok">yes</span>' } else { '<span class="badge no">no</span>' }
        $keyText = if ($c.KeyProvider) { "$($c.KeyKind) - $($c.KeyProvider)" } else { [string]$c.KeyKind }
        $bkey = switch -Regex ([string]$c.KeyKind) {
            'smart card' { '<span class="badge ok">smart card</span>' }
            'TPM'        { '<span class="badge ok">TPM</span>' }
            'software'   { '<span class="badge wa">software</span>' }
            'unrecog'    { '<span class="badge wa">unrecognised</span>' }
            default      { '<span class="badge no">' + (ConvertTo-HtmlSafe ([string]$c.KeyKind)) + '</span>' }
        }
        # Descriptive label, never a verdict: an absent or unrecognised policy says
        # nothing against a certificate, so there is no "no" badge here.
        $polOids = @($c.PolicyOids) -join ', '
        $bpol = if ($c.IsCns) { '<span class="badge ok">CNS</span>' } elseif ($polOids) { '<span class="badge nt">policy</span>' } else { '<span style="color:var(--ink3)">-</span>' }
        if ($polOids) { $bpol += '<br><span style="color:var(--ink3);font-size:.72rem">' + (ConvertTo-HtmlSafe $polOids) + '</span>' }
        & $add ('<tr><td class="mono">' + (ConvertTo-HtmlSafe $c.Store) + '</td><td class="mono">' +
                (ConvertTo-HtmlSafe $c.Subject) + '</td><td class="mono">' + (ConvertTo-HtmlSafe $c.Issuer) +
                '</td><td class="mono">' + $c.ValidTo + ' ' + $bv +
                '</td><td class="mono">' + $bkey + '<br><span style="color:var(--ink3);font-size:.72rem">' + (ConvertTo-HtmlSafe $keyText) + '</span>' +
                '</td><td class="mono">' + $bpol + '</td><td>' + $ba + '</td><td>' + $bc + '</td><td>' + $bo + '</td></tr>')
    }
    & $add '</tbody></table></div>'

    if ($shallowCerts.Count -gt 0) {
        & $add ('<details style="margin-top:1.25rem"><summary style="cursor:pointer;font-size:.9rem"><b>All other certificates (' +
                $shallowCerts.Count + ')</b> - trust anchors and intermediates, listed without chain analysis</summary>')
        & $add '<div class="ts" style="margin-top:.6rem"><table><thead><tr><th>Store</th><th>Subject</th><th>Issuer</th><th>Valid to</th></tr></thead><tbody>'
        foreach ($c in $shallowCerts) {
            $bv = if ($c.Expired) { '<span class="badge no">expired</span>' } else { '' }
            & $add ('<tr><td class="mono">' + (ConvertTo-HtmlSafe $c.Store) + '</td><td class="mono">' +
                    (ConvertTo-HtmlSafe $c.Subject) + '</td><td class="mono">' + (ConvertTo-HtmlSafe $c.Issuer) +
                    '</td><td class="mono">' + $c.ValidTo + ' ' + $bv + '</td></tr>')
        }
        & $add '</tbody></table></div></details>'
    }
    & $add '</section>'

    # --- machine / browsers
    & $add '<section><h2>Machine</h2><div class="ts"><table><thead><tr><th>Service</th><th>State</th><th>Start mode</th><th>Bearing on this diagnosis</th></tr></thead><tbody>'
    foreach ($x in $script:R.Services) {
        # A stopped service is only red when it is both load-bearing here and configured to
        # start automatically. Painting every non-running service red made ScDeviceEnum -
        # which no browser uses and which is stopped on healthy machines - look like a cause.
        if ($x.State -eq 'Running') {
            $b = '<span class="badge ok">' + $x.State + '</span>'
        } elseif (-not $x.Relevant) {
            $b = '<span class="badge nt">' + $x.State + '</span>'
        } elseif ($x.StartMode -eq 'Manual') {
            $b = '<span class="badge wa">' + $x.State + '</span>'
        } else {
            $b = '<span class="badge no">' + $x.State + '</span>'
        }
        $note = if (-not $x.Relevant) { 'none - WinRT smart card API, not used for TLS client authentication' }
                elseif ($x.Name -eq 'SCardSvr')    { 'smart card resource manager' }
                elseif ($x.Name -eq 'CertPropSvc') { "publishes the card's certificates into the personal store" }
                else { '' }
        if ($x.Relevant -and $x.State -ne 'Running' -and $x.StartMode -eq 'Manual') { $note += ' - trigger-started, starts on demand' }
        & $add ('<tr><td class="mono">' + $x.Name + '</td><td>' + $b + '</td><td class="mono">' + (ConvertTo-HtmlSafe $x.StartMode) +
                '</td><td style="font-size:.8rem;color:var(--ink2)">' + (ConvertTo-HtmlSafe $note) + '</td></tr>')
    }
    & $add '</tbody></table></div>'

    if ($script:R.Browsers.Firefox -and $script:R.Browsers.Firefox.Profiles.Count -gt 0) {
        & $add '<p style="margin-top:1.25rem"><b>Firefox</b></p><div class="ts"><table><thead><tr><th>Profile</th><th>default_personal_cert</th><th>osclientcerts.autoload</th></tr></thead><tbody>'
        foreach ($p in $script:R.Browsers.Firefox.Profiles) {
            & $add ('<tr><td class="mono">' + (ConvertTo-HtmlSafe $p.Profile) + '</td><td class="mono">' +
                    (ConvertTo-HtmlSafe $p.PersonalCert) + '</td><td class="mono">' + (ConvertTo-HtmlSafe $p.OsClientCerts) + '</td></tr>')
        }
        & $add '</tbody></table></div>'
        & $add ('<p style="font-size:.85rem;color:var(--ink2);margin-top:.5rem">' + (ConvertTo-HtmlSafe $script:R.Browsers.Firefox.Note) + '</p>')
    }

    & $add '<p style="margin-top:1.25rem"><b>Automatic certificate selection per site</b> (Chrome / Edge / Chromium)</p>'
    if ($script:R.Browsers.AutoSelect -and $script:R.Browsers.AutoSelect.Count -gt 0) {
        & $add ('<div class="ts"><table><thead><tr><th>Browser</th><th>Scope</th><th>URL pattern</th><th>Filter</th>' +
                '<th>Certificate selected</th><th>This site</th></tr></thead><tbody>')
        foreach ($p in $script:R.Browsers.AutoSelect) {
            $b = if ($p.TargetsThisSite) { '<span class="badge wa">yes</span>' } else { '<span class="badge nt">no</span>' }
            if ($p.ParseError) {
                $sel = '<span class="badge no">unreadable</span><br><span style="color:var(--ink3);font-size:.72rem">' +
                       (ConvertTo-HtmlSafe ([string]$p.Raw)) + '</span>'
            } elseif ($p.SelectsCount -eq 0) {
                # The silent-failure case: a rule fires, matches nothing, and the browser
                # then shows no dialog and sends no certificate.
                $sel = '<span class="badge no">nothing matches this filter</span>'
            } else {
                $sel = (@(0..($p.Selects.Count - 1) | ForEach-Object {
                            (ConvertTo-HtmlSafe ([string]$p.Selects[$_])) +
                            ' <span style="color:var(--ink3);font-size:.72rem">[' + (ConvertTo-HtmlSafe ([string]$p.SelectsKind[$_])) + ']</span>'
                        }) -join '<br>')
            }
            & $add ('<tr><td class="mono">' + (ConvertTo-HtmlSafe ([string]$p.Browser)) + '</td><td class="mono">' +
                    (ConvertTo-HtmlSafe ([string]$p.Scope)) + '</td><td class="mono">' + (ConvertTo-HtmlSafe ([string]$p.Pattern)) +
                    '</td><td class="mono">' + (ConvertTo-HtmlSafe ([string]$p.FilterText)) +
                    '</td><td class="mono">' + $sel + '</td><td>' + $b + '</td></tr>')
        }
        & $add '</tbody></table></div>'
        & $add ('<p style="font-size:.85rem;color:var(--ink2);margin-top:.5rem">Where a rule applies, the browser sends ' +
                'that certificate with no dialog. Where it resolves to nothing, the browser shows no dialog and sends no ' +
                'certificate at all - which the user experiences as the prompt having disappeared.</p>')
    } else {
        & $add ('<p style="font-size:.85rem;color:var(--ink2)">No <code>AutoSelectCertificateForUrls</code> rule in the ' +
                'registry or in a cloud policy cache, so Chrome and Edge ask the user to choose.</p>')
    }

    # What was actually looked at, rather than a blanket caveat. Cloud-delivered policy
    # never lands in the registry, so saying "nothing in the registry" alone leaves the
    # reader unable to tell a clean machine from an unchecked one.
    # Filtered, not just wrapped: @($null) is a one-element array and would render a row
    # of empty cells if the browser section never ran.
    $ccs = @($script:R.Browsers.CloudPolicyCaches | Where-Object { $_ })
    & $add '<p style="margin-top:1.25rem"><b>Policy delivered by cloud management</b></p>'
    if ($ccs.Count -eq 0) {
        & $add ('<p style="font-size:.85rem;color:var(--ink2)">No Chrome or Edge cloud policy cache exists for this ' +
                'Windows profile, so no cloud-managed rule was found to scan. Enrolment can still be confirmed at ' +
                '<code>chrome://policy</code> or <code>edge://policy</code>, which remain authoritative.</p>')
    } else {
        & $add '<div class="ts"><table><thead><tr><th>Browser</th><th>Profile</th><th>Cache updated</th><th>Auto-selection rules found</th></tr></thead><tbody>'
        foreach ($cc in $ccs) {
            $bv = if ($cc.Error) { '<span class="badge wa">unreadable</span>' }
                  elseif (@($cc.Values).Count -gt 0) { '<span class="badge no">' + @($cc.Values).Count + '</span>' }
                  else { '<span class="badge ok">none</span>' }
            & $add ('<tr><td class="mono">' + (ConvertTo-HtmlSafe ([string]$cc.Browser)) + '</td><td class="mono">' +
                    (ConvertTo-HtmlSafe ([string]$cc.Profile)) + '</td><td class="mono">' +
                    (ConvertTo-HtmlSafe ([string]$cc.Updated)) + '</td><td>' + $bv + '</td></tr>')
        }
        & $add '</tbody></table></div>'
        & $add ('<p style="font-size:.85rem;color:var(--ink2);margin-top:.5rem">This machine receives browser policy ' +
                'from cloud management, which never reaches the registry. Chrome caches it on disk, and those caches were ' +
                'read: any certificate auto-selection rule found is listed in the table above alongside the registry ones. ' +
                '<b>This confirms a rule; it cannot prove there is none.</b> The cache is an undocumented protobuf whose ' +
                'field names are numeric, so the scan matches the JSON shape of the rule itself rather than its policy name, ' +
                'and a rule stored differently would be missed. <code>chrome://policy</code> and <code>edge://policy</code> ' +
                'remain authoritative. Only matching rules are extracted - the caches also hold the signed-in account ' +
                'address and device identifiers, and none of that is copied into this report.</p>')
    }

    # Stated rather than left blank: a reader comparing browsers must not read the absence
    # of a Firefox row as "not checked" when the mechanism itself does not exist.
    if ($script:R.Browsers.Firefox -and $script:R.Browsers.Firefox.PerSiteRules) {
        & $add ('<p style="font-size:.85rem;color:var(--ink2);margin-top:.5rem"><b>Firefox:</b> ' +
                (ConvertTo-HtmlSafe ([string]$script:R.Browsers.Firefox.PerSiteRules)) + '.</p>')
    }

    # Firefox remembered per-site choices: the same silent outcome as a Chromium rule,
    # reached through the user's own "Remember this decision" tick rather than a policy.
    $ffRem = @()
    if ($script:R.Browsers.Firefox -and $script:R.Browsers.Firefox.Profiles) {
        foreach ($p in $script:R.Browsers.Firefox.Profiles) {
            foreach ($rm in @($p.Remembered)) { $ffRem += [pscustomobject]@{ Profile = $p.Profile; E = $rm } }
        }
    }
    if ($ffRem.Count -gt 0) {
        & $add '<p style="margin-top:1.25rem"><b>Firefox: certificates remembered per site</b></p>'
        & $add ('<div class="ts"><table><thead><tr><th>Profile</th><th>Site</th><th>Certificate used</th>' +
                '<th>In store</th><th>This site</th></tr></thead><tbody>')
        foreach ($x in $ffRem) {
            $bs = if (-not $x.E.Serial)  { '<span class="badge no">no certificate</span>' }
                  elseif ($x.E.InStore)  { '<span class="badge ok">yes</span>' }
                  else                   { '<span class="badge no">missing</span>' }
            $bt = if ($x.E.TargetsThisSite) { '<span class="badge wa">yes</span>' } else { '<span class="badge nt">no</span>' }
            & $add ('<tr><td class="mono">' + (ConvertTo-HtmlSafe ([string]$x.Profile)) + '</td><td class="mono">' +
                    (ConvertTo-HtmlSafe ([string]$x.E.Host)) + '</td><td class="mono">' +
                    (ConvertTo-HtmlSafe ([string]$x.E.Certificate)) +
                    $(if ($x.E.KeyKind) { ' <span style="color:var(--ink3);font-size:.72rem">[' + (ConvertTo-HtmlSafe ([string]$x.E.KeyKind)) + ']</span>' }) +
                    '</td><td>' + $bs + '</td><td>' + $bt + '</td></tr>')
        }
        & $add '</tbody></table></div>'
        & $add ('<p style="font-size:.85rem;color:var(--ink2);margin-top:.5rem">These come from ' +
                '<code>ClientAuthRememberList.bin</code> in the profile, written when the user ticks ' +
                '"Remember this decision" in the certificate dialog. They are per-site and persistent, they are ' +
                '<b>not</b> visible in <code>prefs.js</code> or <code>about:config</code>, and while one is in place ' +
                'Firefox never asks again for that site.</p>')

        # Instructions rather than a launcher. A page cannot open about:preferences anyway -
        # Firefox refuses about: URLs from web content, and this report may be read in Chrome
        # - and a .cmd shipped in the zip risks the whole attachment being stripped by a mail
        # gateway or ticket system, which is exactly what this archive exists to survive.
        $ffFile = ''
        foreach ($p in $script:R.Browsers.Firefox.Profiles) { if ($p.RememberFile) { $ffFile = [string]$p.RememberFile; break } }
        & $add '<div class="howto">'
        & $add '<b>How to restore the certificate prompt for this site</b>'
        & $add '<p style="margin:.4rem 0 .2rem"><b>Through the Firefox interface</b></p>'
        & $add '<ol>'
        # #connectionSecurity is the sub-pane that actually holds the certificate settings.
        # It exists in the redesigned settings (verified in Firefox 153); #privacy is kept
        # as the fallback for older builds, where that anchor does not resolve.
        & $add ('<li>In Firefox, type <code>about:preferences#connectionSecurity</code> in the address bar and ' +
                'press Enter - that is the section holding the certificate settings. It has to be typed or pasted ' +
                'there: Firefox refuses <code>about:</code> links coming from a page. On an older Firefox, where ' +
                'that anchor does not exist, use <code>about:preferences#privacy</code>.</li>')
        & $add ('<li>Clear the stored site data for the host: under <b>Cookies and Site Data</b> use ' +
                '<b>Manage Data</b>, select the site and remove it. Pressing <code>Ctrl+Shift+Del</code> and ' +
                'ticking <b>Site settings</b> does the same thing and is the same in every version.</li>')
        & $add '<li>Reload the site. The certificate dialog should appear again.</li>'
        & $add '</ol>'
        if ($ffFile) {
            & $add '<p style="margin:.6rem 0 .2rem"><b>Or by hand, which always works</b></p>'
            & $add '<ol>'
            & $add '<li>Close Firefox completely (check no <code>firefox.exe</code> is left in Task Manager).</li>'
            & $add ('<li>Rename this file - do not delete it, so the change can be undone:<br>' +
                    '<code style="word-break:break-all">' + (ConvertTo-HtmlSafe $ffFile) + '</code><br>' +
                    'for example to <code>ClientAuthRememberList.bin.bak</code>.</li>')
            & $add ('<li>Reopen Firefox. It recreates the file empty and asks for a certificate again. ' +
                    'This clears the remembered choice for <b>every</b> site in that profile, not only this one.</li>')
            & $add '</ol>'
        }
        & $add '</div>'
    }

    if ($script:R.Browsers.UrlChecks -and $script:R.Browsers.UrlChecks.Count -gt 0) {
        & $add '<p style="margin-top:1.25rem"><b>Requested URLs</b> (-CheckUrls)</p>'
        & $add ('<div class="ts"><table><thead><tr><th>URL</th><th>Chrome / Edge</th><th>Certificate</th>' +
                '<th>Firefox</th><th>Certificate</th></tr></thead><tbody>')
        $badge = {
            param([string] $text)
            $cls = if ($text -match 'no certificate|could not be read') { 'no' }
                   elseif ($text -match 'no rule|nothing remembered')   { 'ok' }
                   else                                                { 'wa' }
            '<span class="badge ' + $cls + '">' + (ConvertTo-HtmlSafe $text) + '</span>'
        }
        foreach ($u in $script:R.Browsers.UrlChecks) {
            & $add ('<tr><td class="mono">' + (ConvertTo-HtmlSafe ([string]$u.Url)) + '</td><td>' +
                    (& $badge ([string]$u.ChromiumOutcome)) + '</td><td class="mono">' +
                    (ConvertTo-HtmlSafe (@($u.ChromiumSelects) -join ' / ')) + '</td><td>' +
                    (& $badge ([string]$u.FirefoxOutcome)) + '</td><td class="mono">' +
                    (ConvertTo-HtmlSafe (@($u.FirefoxSelects) -join ' / ')) + '</td></tr>')
        }
        & $add '</tbody></table></div>'
    }
    & $add '</section>'

    # --- guided answers
    if ($script:R.Guided.Count -gt 0) {
        & $add '<section><h2>User answers</h2><div class="ts"><table><thead><tr><th>Time</th><th>Question</th><th>Answer</th><th>Source</th></tr></thead><tbody>'
        foreach ($g in $script:R.Guided) {
            $bs = if ($g.Source -eq 'file') { '<span class="badge wa">preset</span>' } else { '<span class="badge ok">asked</span>' }
            & $add ('<tr><td class="mono">' + $g.Time + '</td><td>' + (ConvertTo-HtmlSafe $g.Question) +
                    '</td><td>' + (ConvertTo-HtmlSafe $g.Answer) + '</td><td>' + $bs + '</td></tr>')
        }
        & $add '</tbody></table></div></section>'
    }

    # --- background detail, folded. Last thing before the footer, closed by default.
    # <details> is native HTML: it needs no script, which keeps the report a static
    # document. The +/- marker is pure CSS.
    if ($fsFolded.Count -gt 0) {
        & $add '<section>'
        & $add ('<details class="folded"><summary>Background detail (' + $fsFolded.Count +
                ') - local certificate chains. Nothing here decides whether a browser offers a certificate.</summary>')
        & $add '<div class="folded-body">'
        foreach ($v in $fsFolded) { & $writeFinding $v }
        & $add '</div></details></section>'
    }

    & $add ('<footer>Diag-SmartCardTLS v' + $script:VERSION + ' &middot; no registry, service, certificate or browser change &middot; attachments: ' +
            (ConvertTo-HtmlSafe (($script:R.Attachments) -join ', ')) + '</footer>')
    # No script in the report on purpose: it is a static document meant to travel through
    # mail gateways and ticket systems, and inline JavaScript is one more reason for a
    # scanner to hold it back.
    & $add '</div></body></html>'

    Set-Content -LiteralPath $Path -Value $sb.ToString() -Encoding UTF8
}

#endregion

#region ---------------------------------------------------------- main

Clear-Host
Write-Host ''
Write-Host '  =============================================================' -ForegroundColor DarkCyan
Write-Host '   Smart card / TLS client certificate diagnostic   v' -NoNewline -ForegroundColor White
Write-Host $script:VERSION -ForegroundColor White
Write-Host '  =============================================================' -ForegroundColor DarkCyan
Write-Host ''
Write-Host '   READ-ONLY on the system: it changes no registry key, service, certificate' -ForegroundColor Gray
Write-Host '   or browser setting. It writes only its output folder and the answers file.' -ForegroundColor Gray
Write-Host ''

# Before anything derives from -Url. What it applied is reported once the transcript is
# running, a few lines below, so session.log carries it.
Import-PresetOptions -Bound $PSBoundParameters

if (-not $Url) {
    if ($NonInteractive) { Write-Host '  -Url is required in non-interactive mode, and options.url is not set in the answers file.' -ForegroundColor Red; exit 1 }
    $Url = Read-Host '   Full URL of the affected site (e.g. https://site.example.com/app)'
}
if ($Url -notmatch '^https?://') { $Url = "https://$Url" }

$target = $null
try { $target = [Uri]$Url } catch {}
if (-not $target -or -not $target.Host) { Write-Host "  Invalid URL: $Url" -ForegroundColor Red; exit 1 }
$targetHost = $target.Host
$targetPort = if ($target.Port -gt 0) { $target.Port } else { 443 }

if (-not $OutputDir) {
    $desktop = [Environment]::GetFolderPath('Desktop')
    if (-not $desktop) { $desktop = $env:USERPROFILE }
    $OutputDir = Join-Path $desktop ("Diag-SmartCardTLS_" + $targetHost + "_" + (Get-Date -Format 'yyyyMMdd-HHmmss'))
}
$script:OutDir = $OutputDir
New-Item -ItemType Directory -Path $script:OutDir -Force | Out-Null

$logFile = Join-Path $script:OutDir 'session.log'
try { Start-Transcript -LiteralPath $logFile -Force | Out-Null } catch {}

$script:ProxyOverride = $Proxy
$script:ProxyIgnore   = [bool]$NoProxy

$script:R.Meta = [ordered]@{
    Tool = 'Diag-SmartCardTLS'; Version = $script:VERSION
    Target = $Url; TargetHost = $targetHost; TargetPort = $targetPort
    ForcedProxy = $Proxy
    ProxyIgnored = [bool]$NoProxy
    PresetOptions = @($script:PresetOptionNotes)
    Start = (Get-Date).ToString('s')
}

# Emitted here rather than where they were produced: the transcript starts only once the
# output folder exists, and a run whose target came from a file must say so in its own log.
foreach ($note in $script:PresetOptionNotes) {
    if ($note -match '^Cannot read|is not a boolean') { Write-Host "   $note" -ForegroundColor Yellow }
    else { Write-Host "   $note" -ForegroundColor DarkGray }
}

Write-Host ''
Write-Host "   Target site : $Url" -ForegroundColor White
Write-Host "   Output      : $script:OutDir" -ForegroundColor White
if ($Proxy)   { Write-Host "   Forced proxy  : $Proxy" -ForegroundColor Yellow }
if ($NoProxy) { Write-Host "   Proxy ignored : direct connection forced" -ForegroundColor Yellow }
if ($SmartCardOnly -and -not $LiveAuthTest) {
    Write-Host "   -SmartCardOnly has no effect without -LiveAuthTest: it narrows that test only." -ForegroundColor Yellow
}

if ($LiveAuthTest) {
    Write-Host ''
    Write-Host '   LIVE CLIENT AUTHENTICATION TEST enabled' -ForegroundColor Yellow
    Write-Host '   This is the only step that uses a private key. When a card key is used,' -ForegroundColor Gray
    Write-Host '   Windows asks for the PIN in its own dialog and tracks the attempts.' -ForegroundColor Gray
    Write-Host '   Each certificate is tried exactly once; this tool never retries a PIN.' -ForegroundColor Gray
}

Get-SystemInfo
Get-SmartCardServices
Get-CardReaders
Get-MiddlewareInfo
Get-Certificates
Get-BrowserConfig -TargetHost $targetHost
Get-NetworkConfig -TargetHost $targetHost -TargetPort $targetPort

if (-not $SkipProbe) {
    Write-Section "Server probe $targetHost`:$targetPort"
    Write-Info 'TLS 1.2 handshake to read the list of accepted authorities...'
    $probe = Invoke-TlsProbe -TargetHost $targetHost -TargetPort $targetPort
    Write-Info "Path: $($probe.Path)$(if ($probe.Proxy) { " via $($probe.Proxy)" })"
    Write-Info "Status: $($probe.Status)   negotiated version: $($probe.NegotiatedVersion)"
    if ($probe.CaList.Count -gt 0) {
        Write-Info "Authorities accepted by the server ($($probe.CaList.Count)):"
        foreach ($a in $probe.CaList) { Write-Info "   - $a" }
    }

    Write-Info ''
    Write-Info 'Standard Schannel connection (actually negotiated version, server certificate)...'
    $sch = Invoke-SchannelProbe -TargetHost $targetHost -TargetPort $targetPort
    Write-Info "Protocol: $($sch.Protocol)   server issuer: $($sch.Issuer)"

    foreach ($k in $probe.Keys) { $script:R.Probe[$k] = $probe[$k] }
    $script:R.Probe.SchannelProtocol   = $sch.Protocol
    $script:R.Probe.SchannelChainValid = $sch.ChainValid
    if (-not $script:R.Probe.ServerCertIssuer -and $sch.Issuer) {
        $script:R.Probe.ServerCertSubject = $sch.Subject
        $script:R.Probe.ServerCertIssuer  = $sch.Issuer
    }
    # Under TLS 1.3 the raw probe cannot read the certificate, so the Schannel connection is
    # the only source of the SAN. Filled in whenever the raw probe came back without one.
    if (@($script:R.Probe.ServerCertSan).Count -eq 0 -and @($sch.San).Count -gt 0) {
        $script:R.Probe.ServerCertSan = $sch.San
    }
    if (@($script:R.Probe.ServerCertSan).Count -gt 0) {
        Write-Info "Server certificate SAN ($(@($script:R.Probe.ServerCertSan).Count)):"
        foreach ($n in $script:R.Probe.ServerCertSan) { Write-Info "   - $n" }
    } else {
        Write-Info 'Server certificate SAN: none read'
    }

    Write-Section 'Analysis'
    Compare-CertificatesToCaList -Probe $probe
    Test-TlsInspection -RawProbe $probe -SchannelProbe $sch

    if ($LiveAuthTest -and $probe.Status -eq 'NoRequest') {
        # Without a CertificateRequest the server never looks at a client certificate, so
        # a "successful" reply would say nothing about authentication - it is just the page
        # being served. Claiming success here would be exactly the kind of false green the
        # rest of this tool is built to avoid.
        Write-Section 'Live client authentication test'
        Write-Warn 'Skipped: this URL requests no client certificate, so the test could prove nothing'
        Add-Finding -Level 'info' -Title 'Live authentication test skipped - nothing to authenticate against' `
            -Detail ("The server sends no CertificateRequest at this URL, so it never inspects a client certificate. " +
                     "Any response the test obtained would reflect the page being served, not an authenticated identity.") `
            -Evidence @("Probe status: $($probe.Status)", "Negotiated version: $($probe.NegotiatedVersion)") `
            -Action 'Point -Url at the endpoint that actually performs client authentication, then re-run.'
    }
    elseif ($LiveAuthTest) {
        Write-Section 'Live client authentication test'

        # Every offerable certificate is tested by default, not just one: which certificate
        # the server actually accepts is precisely the question, and a certificate that
        # looks irrelevant is the control group. Two unrelated certificates drawing the
        # same reply is what reveals that none of them was sent at all.
        $matchedTp = @()
        if ($script:R.Probe.Matches) { $matchedTp = @(@($script:R.Probe.Matches) | ForEach-Object { $_.Thumbprint }) }
        $offer = @($script:R.Certificates | Where-Object { $_.Offerable })

        # -SmartCardOnly narrows to card-held keys. Never falls back to the full set:
        # silently testing everything after being asked not to would be worse than
        # testing nothing, so an empty result stops here and says so.
        $excluded = 0
        if ($SmartCardOnly) {
            $kept = @($offer | Where-Object { $_.KeyKind -eq 'smart card' })
            $excluded = $offer.Count - $kept.Count
            $offer = $kept
            $script:R.LiveAuthExcluded = $excluded
        }

        # Ordering, most significant key first: certificates in the server's accepted CA
        # list, then card-held keys, then the CNS policy marker. Lower rank runs earlier;
        # the source index keeps certificates of equal rank in store order.
        $idxSeed = 0
        $ranked = foreach ($rc in $offer) {
            $rank = 0
            if ($matchedTp -notcontains $rc.Thumbprint) { $rank += 4 }
            if ($rc.KeyKind -ne 'smart card')           { $rank += 2 }
            if (-not $rc.IsCns)                         { $rank += 1 }
            [pscustomobject]@{ Rank = $rank; Index = $idxSeed; Cert = $rc }
            $idxSeed++
        }
        $ordered = @(@($ranked) | Sort-Object Rank, Index | ForEach-Object { $_.Cert })

        if ($ordered.Count -eq 0) {
            if ($SmartCardOnly -and $excluded -gt 0) {
                Write-Warn "No smart card certificate to test with: -SmartCardOnly excluded all $excluded offerable certificate(s)"
                Add-Finding -Level 'inconclusive' -Title 'Live authentication test could not run - no smart card certificate' `
                    -Detail ("-SmartCardOnly was requested and no offerable certificate is held on a card, so nothing was tested. " +
                             "This says nothing about the site. If the card is present, its certificate may not be in the personal " +
                             "store, or its key provider may not be recognised as card middleware.") `
                    -Evidence @("Offerable certificates excluded by -SmartCardOnly: $excluded") `
                    -Action 'Re-run without -SmartCardOnly to test every offerable certificate, and check the reported key provider names.'
            } else {
                Write-Warn 'No offerable certificate to test with'
                Add-Finding -Level 'inconclusive' -Title 'Live authentication test could not run' `
                    -Detail 'No offerable certificate was available to present.' -Evidence @('-LiveAuthTest requested')
            }
        } else {
            if ($excluded -gt 0) { Write-Info "-SmartCardOnly: $excluded offerable certificate(s) excluded (key not on a card)" }
            Write-Info "$($ordered.Count) offerable certificate(s) to test, one attempt each."
            Write-Info 'Windows will ask for the PIN when a card key is used.'
            $results = @()
            $idx = 0
            foreach ($rec in $ordered) {
                $idx++
                $cert = Get-CertificateByThumbprint -Thumbprint $rec.Thumbprint -StoreLabel $rec.Store
                if (-not $cert) { Write-Warn "[$idx/$($ordered.Count)] could not reload $($rec.Thumbprint)"; continue }
                $isMatch = ($matchedTp -contains $rec.Thumbprint)
                Write-Info ''
                Write-Info "[$idx/$($ordered.Count)] $($cert.Subject)"
                Write-Info "         store: $($rec.Store) - key: $($rec.KeyKind)$(if ($rec.IsCns) { ' - CNS' }) - $(if ($isMatch) { 'matches the server CA list' } else { 'not in the server CA list' })"
                $res = Invoke-ClientAuthTest -TargetHost $targetHost -TargetPort $targetPort -Certificate $cert
                $res.Store         = $rec.Store
                $res.KeyKind       = $rec.KeyKind
                $res.MatchedCaList = $isMatch
                $res.IsCns         = [bool]$rec.IsCns
                $results += $res
                $sentTxt = switch ([string]$res.ClientCertSent) { 'True' { 'certificate WAS sent' } 'False' { 'certificate was NOT sent' } default { 'send status unknown' } }
                Write-Info "         -> $sentTxt"
                Write-Info "         -> $($res.Outcome)   $($res.HttpStatus)"
                if ($res.Location) { Write-Info "         -> Location: $($res.Location)" }
                if ($res.Error)    { Write-Info "         -> $($res.Error)" }
            }
            $script:R.LiveAuth = $results

            $ev = @()
            foreach ($x in $results) {
                $ev += "$($x.Certificate)"
                $ev += "   store $($x.Store) | key $($x.KeyKind)$(if ($x.IsCns) { ' | CNS policy' }) | $(if ($x.MatchedCaList) { 'in the server CA list' } else { 'not in the server CA list' })"
                $ev += "   certificate actually sent: $(switch ([string]$x.ClientCertSent) { 'True' { 'yes' } 'False' { 'NO' } default { 'unknown' } })"
                $ev += "   result: $($x.Outcome) | $($x.HttpStatus)$(if ($x.Location) { " -> $($x.Location)" })$(if ($x.Error) { " | $($x.Error)" })"
            }
            $good    = @($results | Where-Object { $_.Outcome -eq 'authenticated' })
            $soft    = @($results | Where-Object { $_.Outcome -like 'handshake ok*' })
            $notSent = @($results | Where-Object { $_.ClientCertSent -eq $false })

            if ($good.Count -eq 0 -and $results.Count -gt 0 -and $notSent.Count -eq $results.Count) {
                Add-Finding -Level 'critical' -Title 'No client certificate was actually sent to the server' `
                    -Detail ("Every handshake completed, but Schannel sent an empty certificate list each time, so the server " +
                             "never saw a certificate. Whatever it answered describes an anonymous request, not this card. " +
                             "Identical replies for unrelated certificates are the usual symptom.") `
                    -Evidence $ev `
                    -Action 'Two things to check: that this URL is really the endpoint performing client authentication rather than a front page that redirects, and that the private key is usable (PIN entered, card present, key permissions).'
            }
            elseif ($good.Count -gt 0) {
                Add-Finding -Level 'ok' -Title "$($good.Count) of $($results.Count) certificate(s) authenticated successfully" `
                    -Detail ("The server asked for a client certificate, the certificate below was presented, the handshake " +
                             "completed and the server answered with a success status. Authentication works end to end from " +
                             "this machine against this URL.") `
                    -Evidence $ev
            }
            elseif ($soft.Count -gt 0) {
                Add-Finding -Level 'warning' -Title 'Handshake succeeded, but no certificate produced an authenticated response' `
                    -Detail ("The TLS layer accepted a certificate, so the card and the chain are not the obstacle. What the " +
                             "server did next is ambiguous - a redirect can mean either an authenticated session or a bounce " +
                             "to a login page. The Location value below usually settles it.") `
                    -Evidence $ev `
                    -Action 'Open the Location URL in a browser, or ask the site owner what that redirect means for an authenticated client.'
            }
            else {
                Add-Finding -Level 'critical' -Title 'No certificate authenticated successfully' `
                    -Detail ("Every offerable certificate was presented once and none was accepted. Where a card key was " +
                             "used, one PIN attempt may have been consumed per certificate; the tool never retried.") `
                    -Evidence $ev `
                    -Action 'Read the per-certificate errors above: a PIN problem, a rejected certificate and a TLS-level refusal are distinguishable there.'
            }
        }
    }
} else {
    Write-Section 'Network probe disabled (-SkipProbe)'
    Add-Finding -Level 'inconclusive' -Title 'Network probe not run' `
        -Detail 'Nothing can be concluded about what the server requires.' -Evidence @('-SkipProbe')
}

Write-Section 'Attachments'
Write-Info 'certutil -scinfo (may take a few seconds)...'
Save-Attachment 'certutil-scinfo.txt'   (Invoke-External -Program 'certutil.exe' -Arguments @('-silent','-scinfo') -TimeoutMs 45000)
Write-Info 'certutil -store My...'
# -silent matters here: without it certutil opens the card and prompts for the PIN while
# merely listing the store. A PIN handed to our own process cannot suppress that - certutil
# is a separate process with its own key handles.
Save-Attachment 'certutil-store-my.txt' (Invoke-External -Program 'certutil.exe' -Arguments @('-silent','-user','-store','My') -TimeoutMs 30000)
Save-Attachment 'netsh-winhttp.txt'     ([string]$script:R.Network.WinHttp)
Write-Ok "Attachments written: $($script:R.Attachments -join ', ')"

Invoke-GuidedQuestions

$script:R.Meta.End = (Get-Date).ToString('s')

$json = Join-Path $script:OutDir 'data.json'
try {
    $script:R | ConvertTo-Json -Depth 8 | Set-Content -LiteralPath $json -Encoding UTF8
} catch {
    Write-Warn "JSON write: $($_.Exception.Message)"
}

$html = Join-Path $script:OutDir 'report.html'
try { New-HtmlReport -Path $html } catch { Write-Warn "HTML report: $($_.Exception.Message)" }

try { Stop-Transcript | Out-Null } catch {}

# The transcript header records the hosting process's full command line under
# "Host Application". Anything an operator put there - a PIN, a token, a password - would
# travel to the ticket inside session.log. Those arguments carry no diagnostic value, so
# they are stripped before the folder is zipped. The header is written by Start-Transcript
# before this script can intervene, which is why this is a cleanup rather than a guard.
try {
    if (Test-Path -LiteralPath $logFile) {
        $lines = @(Get-Content -LiteralPath $logFile)
        $redacted = $false
        for ($i = 0; $i -lt $lines.Count; $i++) {
            if ($lines[$i] -notlike 'Host Application:*') { continue }
            $m = [regex]::Match($lines[$i], '^(Host Application:\s*)(.*?\.exe)(\s+\S.*)$', 'IgnoreCase')
            if ($m.Success) {
                $lines[$i] = $m.Groups[1].Value + $m.Groups[2].Value + ' [arguments redacted by Diag-SmartCardTLS]'
                $redacted = $true
            }
            elseif ($lines[$i] -match '^(Host Application:\s*)\S.*\s\S') {
                # Unparseable but clearly carrying arguments: redact the whole value.
                $lines[$i] = 'Host Application: [redacted by Diag-SmartCardTLS]'
                $redacted = $true
            }
        }
        if ($redacted) { Set-Content -LiteralPath $logFile -Value $lines -Encoding UTF8 }
    }
} catch {}

# Archive ready to attach to a ticket.
#
# Built entry by entry rather than with CreateFromDirectory: on .NET Framework that helper
# stores Windows backslashes in the entry names, which the ZIP specification does not allow.
# Windows tolerates it, but on macOS, Linux and in most ticketing systems the certificates
# subfolder then extracts as flat files with literal backslashes in their names.
$zip = Join-Path (Split-Path $script:OutDir -Parent) ((Split-Path $script:OutDir -Leaf) + '.zip')
try {
    Add-Type -AssemblyName System.IO.Compression.FileSystem -ErrorAction Stop
    if (Test-Path $zip) { Remove-Item $zip -Force }
    $archive = [System.IO.Compression.ZipFile]::Open($zip, 'Create')
    try {
        $rootLen = $script:OutDir.TrimEnd('\').Length + 1
        foreach ($item in (Get-ChildItem -LiteralPath $script:OutDir -Recurse -File)) {
            $rel = $item.FullName.Substring($rootLen).Replace('\', '/')
            [void][System.IO.Compression.ZipFileExtensions]::CreateEntryFromFile($archive, $item.FullName, $rel)
        }
    } finally { $archive.Dispose() }
} catch { $zip = $null }

Write-Host ''
Write-Host '  =============================================================' -ForegroundColor DarkCyan
Write-Host '   Done.' -ForegroundColor Green
Write-Host ''
$crit = @($script:R.Findings | Where-Object { $_.Level -eq 'critical' })
$inc  = @($script:R.Findings | Where-Object { $_.Level -eq 'inconclusive' })
if ($crit.Count -gt 0) {
    Write-Host '   Action needed:' -ForegroundColor Red
    foreach ($v in $crit) { Write-Host "     - $($v.Title)" -ForegroundColor Red }
}
if ($inc.Count -gt 0) {
    Write-Host '   Inconclusive:' -ForegroundColor Yellow
    foreach ($v in $inc) { Write-Host "     - $($v.Title)" -ForegroundColor Yellow }
}
Write-Host ''
Write-Host "   Report  : $html" -ForegroundColor White
if ($zip) { Write-Host "   Archive : $zip" -ForegroundColor White }
Write-Host ''
Write-Host '   Read the report before sharing it: it contains the machine name, the' -ForegroundColor DarkGray
Write-Host '   session, the URL and the certificate DNs. The certificates\ folder holds' -ForegroundColor DarkGray
Write-Host '   every certificate as PEM - public certificates only, no private keys,' -ForegroundColor DarkGray
Write-Host '   but they still carry the full identity of their holder.' -ForegroundColor DarkGray
Write-Host '  =============================================================' -ForegroundColor DarkCyan
Write-Host ''

if (-not $NonInteractive) {
    try { Start-Process $html } catch {}
}

#endregion
