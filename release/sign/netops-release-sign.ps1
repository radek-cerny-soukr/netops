param(
    [Parameter(Mandatory = $true)][string]$CandidateDir,
    [Parameter(Mandatory = $true)][string]$SourceDir,
    [Parameter(Mandatory = $true)][string]$Cosign,
    [Parameter(Mandatory = $true)][ValidateSet('minor','major', IgnoreCase = $false)][string]$ReleaseType,
    [string]$Repository = "radek-cerny-soukr/netops",
    [string]$Registry = "https://ghcr.io",
    [switch]$CheckOnly
)

Set-StrictMode -Version 2
$ErrorActionPreference = "Stop"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12

$Arches = @("amd64", "arm64")
$ArchiveVersion = "1.0.22"
$MaxAttemptDigits = 4300
$TransferRow = "transfer-amd64"
$TransferSteps = @("source", "export", "import", "start1", "enroll", "roles", "restore", "start2", "artifacts", "cleanup")
$TransferProtocols = @("source-instance", "target-instance", "start1", "start2", "steps", "results")
$EngineRoles = @("core", "helper", "auditor", "admin")
$EngineBlockingCounts = @("failed", "error", "skipped", "deselected", "xfailed")
$AdminShards = 6
$AdminShardKeys = @("architecture", "candidate_commit", "candidate_image", "counts", "module_count", "modules_sha256", "shard", "status")
$BlindInstallChecks = @("cosign-verify-blob", "sha256sum-check", "container-healthy", "health-ready", "version-is-candidate", "unauthenticated-401", "mcp-tools-list", "audit-without-token")
$OptionalInstalls = @("blind-install-fedora-amd64", "blind-install-debian-arm64")
$ReceiptSteps = @("freeze-tests", "text-review", "blind-install-rehearsal", "task-review", "collection-rehearsal", "live-scenario")
$ProbeChecks = @("openssl-library", "site-packages-scan", "openssl-padlock-engine")
$ClientRows = @("codex-cli-e2e", "claude-code-e2e")
$KnownSeverities = @("Critical", "High", "Medium", "Low", "Negligible", "Unknown")
$BlockingSeverities = @("High", "Critical")
$ReportStatuses = @("PASS", "FAIL", "NOT RUN")
$BuildTimeFormats = [string[]]@("yyyy-MM-dd'T'HH:mm:ss'Z'", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFF'Z'", "yyyy-MM-dd'T'HH:mm:sszzz", "yyyy-MM-dd'T'HH:mm:ss.FFFFFFFzzz")

$script:Rows = New-Object System.Collections.ArrayList

function Add-Row([string]$Area, [string]$Status, [string]$Detail) {
    [void]$script:Rows.Add([pscustomobject]@{ Area = $Area; Status = $Status; Detail = $Detail })
}

function Get-Sha256Hex([byte[]]$Bytes) {
    $sha = [System.Security.Cryptography.SHA256]::Create()
    try { return ([BitConverter]::ToString($sha.ComputeHash($Bytes))).Replace("-", "").ToLowerInvariant() }
    finally { $sha.Dispose() }
}

function Get-FileSha256([string]$Path) {
    return (Get-FileHash -Algorithm SHA256 -LiteralPath $Path).Hash.ToLowerInvariant()
}

function Read-Json([string]$Path) {
    return (Get-Content -Raw -Encoding UTF8 -LiteralPath $Path | ConvertFrom-Json)
}

function Get-JsonString([byte[]]$Bytes, [string[]]$Names) {
    Add-Type -AssemblyName System.Text.Json
    $stream = New-Object System.IO.MemoryStream (, $Bytes)
    try {
        $document = [System.Text.Json.JsonDocument]::Parse($stream, (New-Object System.Text.Json.JsonDocumentOptions))
        try {
            $element = $document.RootElement
            foreach ($name in $Names) {
                if ($element.ValueKind -ne [System.Text.Json.JsonValueKind]::Object) { return $null }
                $matched = @($element.EnumerateObject() | Where-Object { $_.Name -ceq $name })
                if ($matched.Count -ne 1) { return $null }
                $element = $matched[0].Value
            }
            if ($element.ValueKind -ne [System.Text.Json.JsonValueKind]::String) { return $null }
            return $element.GetString()
        }
        finally { $document.Dispose() }
    }
    finally { $stream.Dispose() }
}

function Has-Property($Object, [string]$Name, [switch]$Exact) {
    if ($Object -isnot [System.Management.Automation.PSCustomObject]) { return $false }
    $property = $Object.PSObject.Properties[$Name]
    return $null -ne $property -and (-not $Exact -or $property.Name.Equals($Name, [StringComparison]::Ordinal))
}

# Value at a JSON property path or $null when any level is missing; StrictMode-safe in PS 5.1 and 7.
# Only looks the value up: every caller still checks its type and content.
function Get-ManifestValue($Object, [string[]]$Path, [switch]$Exact) {
    foreach ($key in $Path) {
        if (-not (Has-Property $Object $key)) { return $null }
        $property = $Object.PSObject.Properties[$key]
        if ($Exact -and -not $property.Name.Equals($key, [StringComparison]::Ordinal)) { return $null }
        $Object = $property.Value
    }
    return , $Object
}

# Checks of one independent area: an unexpected error is a FAIL row of that area, the other areas still run.
function Invoke-Area([string]$Area, [scriptblock]$Check) {
    try { & $Check }
    catch { Add-Row $Area "FAIL" ("check stopped: " + $_.Exception.Message) }
}

function Get-Http([string]$Url, [hashtable]$Headers) {
    $request = [System.Net.HttpWebRequest]::Create($Url)
    $request.Method = "GET"
    $request.AllowAutoRedirect = $true
    $request.Timeout = 30000
    foreach ($key in $Headers.Keys) {
        if ($key -eq "Accept") { $request.Accept = $Headers[$key] } else { $request.Headers.Add($key, $Headers[$key]) }
    }
    try { $response = $request.GetResponse() }
    catch [System.Net.WebException] {
        if ($_.Exception.Response) { return @{ Status = [int]$_.Exception.Response.StatusCode; Bytes = [byte[]]@() } }
        throw
    }
    try {
        $stream = $response.GetResponseStream()
        $memory = New-Object System.IO.MemoryStream
        $stream.CopyTo($memory)
        return @{ Status = [int]$response.StatusCode; Bytes = $memory.ToArray() }
    }
    finally { $response.Close() }
}

function Test-Link($Item) {
    return (($Item.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) -or ($null -ne $Item.LinkType)
}

function Test-WindowsHost {
    if (Test-Path variable:IsWindows) { return $IsWindows }
    return $true
}

function Test-PrivateDir([string]$Path) {
    $item = Get-Item -LiteralPath $Path -Force
    if (-not $item.PSIsContainer -or (Test-Link $item) -or @(Get-ChildItem -LiteralPath $Path -Force).Count -ne 0) { return $false }
    if (Test-WindowsHost) {
        $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $sid = [System.Security.Principal.SecurityIdentifier]
        $acl = Get-Acl -LiteralPath $Path
        $rules = @($acl.GetAccessRules($true, $true, $sid))
        if ($acl.GetOwner($sid).Value -cne $user.Value -or -not $acl.AreAccessRulesProtected -or $rules.Count -ne 1) { return $false }
        return ($rules[0].IdentityReference.Value -ceq $user.Value) -and ($rules[0].AccessControlType -eq [System.Security.AccessControl.AccessControlType]::Allow) -and ($rules[0].FileSystemRights -eq [System.Security.AccessControl.FileSystemRights]::FullControl) -and (-not $rules[0].IsInherited)
    }
    return ($item.UnixFileMode -eq [IO.UnixFileMode]"UserRead, UserWrite, UserExecute") -and ($item.UnixStat.UserId -eq (Get-Item -LiteralPath "/proc/self/status").UnixStat.UserId)
}

function New-SnapshotDir([string]$Path) {
    if (Test-Path -LiteralPath $Path) { throw ("snapshot directory already exists: " + $Path) }
    if (Test-WindowsHost) {
        $user = [System.Security.Principal.WindowsIdentity]::GetCurrent().User
        $security = New-Object System.Security.AccessControl.DirectorySecurity
        $security.SetOwner($user)
        $security.SetAccessRuleProtection($true, $false)
        $security.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($user, [System.Security.AccessControl.FileSystemRights]::FullControl, [System.Security.AccessControl.InheritanceFlags]"ContainerInherit, ObjectInherit", [System.Security.AccessControl.PropagationFlags]::None, [System.Security.AccessControl.AccessControlType]::Allow)))
        if ($PSVersionTable.PSEdition -ceq "Desktop") { [void][IO.Directory]::CreateDirectory($Path, $security) }
        else { [void][IO.FileSystemAclExtensions]::CreateDirectory($security, $Path) }
    }
    else { [void][IO.Directory]::CreateDirectory($Path, [IO.UnixFileMode]"UserRead, UserWrite, UserExecute") }
    if (-not (Test-PrivateDir $Path)) { throw ("snapshot directory is not a new private directory of the current user: " + $Path) }
}

function Write-NewFile([string]$Path, [byte[]]$Bytes) {
    $stream = New-Object System.IO.FileStream($Path, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
    try { $stream.Write($Bytes, 0, $Bytes.Length) }
    finally { $stream.Dispose() }
}

function Copy-Snapshot([string]$Dir, [string]$Snapshot) {
    $count = 0
    foreach ($entry in (Get-ChildItem -LiteralPath $Dir -Force)) {
        if (Test-Link $entry) { Add-Row "snapshot" "FAIL" ($entry.Name + " is a link or reparse point"); return $false }
        if ($entry.PSIsContainer) { Add-Row "snapshot" "FAIL" ($entry.Name + " is a directory"); return $false }
        if ($entry.Name -cnotmatch '\A[A-Za-z0-9._-]+\z') { Add-Row "snapshot" "FAIL" ("unsafe name " + $entry.Name); return $false }
        if ($entry -isnot [IO.FileInfo] -or ($entry.Attributes -band [IO.FileAttributes]::Device) -ne 0 -or $entry.Length -eq 0) { Add-Row "snapshot" "FAIL" ($entry.Name + " is empty or not a regular file"); return $false }
        $bytes = [IO.File]::ReadAllBytes($entry.FullName)
        if ($bytes.Length -ne $entry.Length) { Add-Row "snapshot" "FAIL" ($entry.Name + " changed while it was copied"); return $false }
        Write-NewFile (Join-Path $Snapshot $entry.Name) $bytes
        $count++
    }
    Add-Row "snapshot" "PASS" ([string]$count + " files copied once into a private snapshot; all checks use only the snapshot")
    return $true
}

function Test-CandidateDir([string]$Dir) {
    $root = Get-Item -LiteralPath $Dir -Force
    if (Test-Link $root) { Add-Row "candidate directory" "FAIL" "the candidate directory is a link or reparse point"; return $false }
    foreach ($entry in (Get-ChildItem -LiteralPath $Dir -Force)) {
        if (Test-Link $entry) { Add-Row "candidate directory" "FAIL" ($entry.Name + " is a link or reparse point"); return $false }
        if ($entry.PSIsContainer) { Add-Row "candidate directory" "FAIL" ($entry.Name + " is a directory"); return $false }
    }
    Add-Row "candidate directory" "PASS" "regular files only, no links, reparse points or directories"
    return $true
}

function Test-ReleaseDocs([string]$Root, [string]$Version) {
    $open = New-Object System.Collections.ArrayList
    if (-not (Test-Path -LiteralPath $Root -PathType Container)) { Add-Row "release documentation" "FAIL" ("source checkout not found: " + $Root); return }
    $base = (Resolve-Path -LiteralPath $Root).Path.TrimEnd([char[]]@('/', '\'))
    $notes = "release/notes-" + $Version + ".md"
    if (-not (Test-Path -LiteralPath (Join-Path $base $notes) -PathType Leaf)) { [void]$open.Add($notes + " is missing") }
    $changelog = Join-Path $base "CHANGELOG.md"
    $heading = '\A## ' + [regex]::Escape($Version) + ' - [0-9]{4}-[0-9]{2}-[0-9]{2}\z'
    if (-not (Test-Path -LiteralPath $changelog -PathType Leaf) -or @([IO.File]::ReadAllLines($changelog) | Where-Object { $_ -cmatch $heading }).Count -eq 0) { [void]$open.Add("CHANGELOG.md has no dated section ## " + $Version + " - YYYY-MM-DD") }
    $dirs = New-Object System.Collections.Queue
    $dirs.Enqueue($base)
    while ($dirs.Count -gt 0) {
        foreach ($entry in @(Get-ChildItem -LiteralPath $dirs.Dequeue() -Force | Sort-Object Name)) {
            $relative = $entry.FullName.Substring($base.Length + 1).Replace('\', '/')
            if ($entry.PSIsContainer) {
                if (-not (Test-Link $entry) -and @(".git", "node_modules") -cnotcontains $entry.Name -and $relative -cne "docs/archive") { $dirs.Enqueue($entry.FullName) }
            }
            elseif ($entry.Name -clike "*.md") {
                $number = 0
                foreach ($line in [IO.File]::ReadAllLines($entry.FullName)) {
                    $number++
                    foreach ($match in [regex]::Matches($line, 'TODO\(([^)\s]{0,64})\)?')) { [void]$open.Add($relative + ":" + $number + ": open placeholder TODO(" + $match.Groups[1].Value + ")") }
                }
            }
        }
    }
    if ($open.Count -eq 0) { Add-Row "release documentation" "PASS" ("notes, dated changelog section and no TODO( placeholder in the Markdown of " + $base) }
    else { Add-Row "release documentation" "FAIL" ($open -join "; ") }
}

function Read-Sums([string]$Dir, [string]$SumsPath) {
    $listed = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
    foreach ($line in (Get-Content -LiteralPath $SumsPath)) {
        if ($line -cnotmatch '^([0-9a-f]{64})  ([A-Za-z0-9][A-Za-z0-9._-]*)$') { Add-Row "checksums" "FAIL" ("malformed or unsafe line: " + $line); return $null }
        $hash = $Matches[1]; $name = $Matches[2]
        if ($name -match '\.\.') { Add-Row "checksums" "FAIL" ("unsafe name " + $name); return $null }
        if ($listed.ContainsKey($name)) { Add-Row "checksums" "FAIL" ("duplicate entry " + $name); return $null }
        $path = Join-Path $Dir $name
        if (-not (Test-Path -LiteralPath $path -PathType Leaf)) { Add-Row "checksums" "FAIL" ($name + " listed but missing"); return $null }
        $item = Get-Item -LiteralPath $path -Force
        if (Test-Link $item) { Add-Row "checksums" "FAIL" ($name + " is a link or reparse point"); return $null }
        if ((Get-FileSha256 $path) -cne $hash) { Add-Row "checksums" "FAIL" ($name + " SHA-256 differs"); return $null }
        $listed[$name] = $hash
    }
    $sumsName = Split-Path -Leaf $SumsPath
    $bundleName = $sumsName + ".sigstore.json"
    foreach ($file in (Get-ChildItem -LiteralPath $Dir -Force)) {
        if ($file.Name -ceq $sumsName -or $file.Name -ceq $bundleName) { continue }
        if (-not $listed.ContainsKey($file.Name)) { Add-Row "checksums" "FAIL" ($file.Name + " is in the candidate directory but not in the signed checksum list"); return $null }
    }
    Add-Row "checksums" "PASS" ([string]$listed.Count + " files match the checksum list; no unlisted, linked or duplicate files")
    return $listed
}

function Test-SupportedVersion($Version) {
    if ($Version -isnot [string]) { return $false }
    if ($Version -ceq $ArchiveVersion) { return $true }
    try {
        $init = Get-Content -Raw -Encoding UTF8 -LiteralPath (Join-Path $SourceDir "src/netops/__init__.py")
        return $init -cmatch '\A__version__ = "(1\.0\.(?:0|[1-9][0-9]*))"\s*\z' -and $Version -ceq $Matches[1]
    }
    catch { return $false }
}

# The verified source checkout supplies the release order and manifest hashes.
# A missing entry must never silently select an older available manifest.
function Get-TransferSource([string]$Version) {
    $fixtures = Join-Path $SourceDir "release/tests/fixtures"
    $order = @(Read-Json (Join-Path $fixtures "transfer-order.json"))
    $previous = $null
    $entry = $null
    foreach ($item in $order) {
        if ($item.version -isnot [string] -or $item.version -cnotmatch '\A1\.0\.(?:0|[1-9][0-9]*)\z' -or
            ($null -ne $previous -and [version]$item.version -le [version]$previous.version)) {
            throw "invalid transfer order"
        }
        if ($item.version -ceq $Version) {
            $entry = if ($Version -ceq $ArchiveVersion) { $item } else { $previous }
        }
        $previous = $item
    }
    if ($null -eq $entry) { throw "missing transfer source" }
    $v = $entry.version
    $path = Join-Path $fixtures "release-$v/netops-$v-manifest.json"
    if ($entry.manifest_sha256 -isnot [string] -or (Get-FileSha256 $path) -cne $entry.manifest_sha256) {
        throw "unverified transfer source"
    }
    $release = Read-Json $path
    $image = $release.image
    $amd64 = $image.platforms.amd64
    if ($release.schema -cne "netops-release-candidate/1" -or $release.product -cne "netops" -or
        $release.version -cne $v -or $release.source.repository -cne $Repository -or
        $release.source.commit -cnotmatch '\A[0-9a-f]{40}\z' -or $image.name -cne "ghcr.io/$Repository" -or
        $image.index_digest -cnotmatch '\Asha256:[0-9a-f]{64}\z' -or $amd64.platform -cne "linux/amd64" -or
        $amd64.digest -cnotmatch '\Asha256:[0-9a-f]{64}\z' -or $amd64.digest -ceq $image.index_digest) {
        throw "invalid transfer source manifest"
    }
    return $release
}

function Get-UnsupportedVersionReason($Version) {
    return "unsupported release; use the verified archive and checker of that release"
}

# $null when the platform descriptor and its sbom/scan/gate files are complete and each file is in the
# checksum list with the same SHA-256; otherwise the reason. Reads no file.
function Get-PlatformProblem($Manifest, $Listed, [string]$Arch) {
    $digest = Get-ManifestValue $Manifest @("image", "platforms", $Arch, "digest")
    if ($digest -isnot [string] -or $digest -cnotmatch '^sha256:[0-9a-f]{64}\z') { return ("platform " + $Arch + " missing or malformed") }
    foreach ($kind in @("sbom", "scan", "gate")) {
        $file = Get-ManifestValue $Manifest @("image", "platforms", $Arch, "files", $kind, "file")
        $hash = Get-ManifestValue $Manifest @("image", "platforms", $Arch, "files", $kind, "sha256")
        if ($file -isnot [string] -or $hash -isnot [string]) { return ("platform " + $Arch + " files." + $kind + " file or sha256 missing or malformed") }
        if (-not $Listed.ContainsKey($file) -or $Listed[$file] -cne $hash) { return ($file + " differs from the checksum list") }
    }
    return $null
}

function Test-Manifest($Manifest, $Listed, [string]$ManifestName) {
    $schema = Get-ManifestValue $Manifest @("schema")
    $product = Get-ManifestValue $Manifest @("product")
    $version = Get-ManifestValue $Manifest @("version")
    if ($schema -isnot [string] -or $product -isnot [string] -or $version -isnot [string] -or $schema -cne "netops-release-candidate/1" -or $product -cne "netops" -or $version -cnotmatch '^1\.0\.[0-9]+\z') {
        Add-Row "manifest" "FAIL" "unknown schema, product or version"; return $false
    }
    if (-not (Test-SupportedVersion $version)) { Add-Row "manifest" "FAIL" (Get-UnsupportedVersionReason $version); return $false }
    if ($ManifestName -cne "netops-$version-manifest.json") { Add-Row "manifest" "FAIL" "release manifest filename differs from version"; return $false }
    $sourceRepository = Get-ManifestValue $Manifest @("source", "repository")
    $commit = Get-ManifestValue $Manifest @("source", "commit")
    if ($sourceRepository -isnot [string] -or $commit -isnot [string] -or $sourceRepository -cne $Repository -or $commit -cnotmatch '^[0-9a-f]{40}\z') {
        Add-Row "manifest" "FAIL" "repository or commit invalid"; return $false
    }
    $index = Get-ManifestValue $Manifest @("image", "index_digest")
    if ($index -isnot [string] -or $index -cnotmatch '^sha256:[0-9a-f]{64}\z') { Add-Row "manifest" "FAIL" "index digest invalid"; return $false }
    foreach ($required in @($ManifestName, "compose.yaml", "env.example")) {
        if (-not $Listed.ContainsKey($required)) { Add-Row "manifest" "FAIL" ($required + " not covered by the checksum list"); return $false }
    }
    foreach ($name in @("compose.yaml", "env.example")) {
        $hash = Get-ManifestValue $Manifest @("release_files", $name)
        if ($hash -isnot [string] -or $hash -cne $Listed[$name]) { Add-Row "manifest" "FAIL" ("release_files." + $name + " differs from the checksum list"); return $false }
    }
    $problems = @($Arches | ForEach-Object { Get-PlatformProblem $Manifest $Listed $_ } | Where-Object { $null -ne $_ })
    if ($problems.Count -gt 0) { Add-Row "manifest" "FAIL" ($problems -join "; "); return $false }
    Add-Row "manifest" "PASS" ("netops " + $version + ", commit " + $commit + ", index " + $index)
    return $true
}

function Test-PinnedEnv([string]$Dir, $Manifest, $Listed) {
    $name = Get-ManifestValue $Manifest @("image", "name")
    $index = Get-ManifestValue $Manifest @("image", "index_digest")
    if ($name -isnot [string] -or $index -isnot [string] -or $index -cnotmatch '^sha256:[0-9a-f]{64}\z') { Add-Row "pinned image" "FAIL" "the release manifest has no valid image.name and image.index_digest"; return }
    if (-not $Listed.ContainsKey("env.example")) { Add-Row "pinned image" "FAIL" "env.example not covered by the checksum list"; return }
    $expected = "NETOPS_IMAGE=" + $name + "@" + $index
    $lines = @(Get-Content -LiteralPath (Join-Path $Dir "env.example") | Where-Object { $_ -like "NETOPS_IMAGE=*" })
    if ($lines.Count -eq 1 -and $lines[0] -ceq $expected) { Add-Row "pinned image" "PASS" $expected }
    else { Add-Row "pinned image" "FAIL" ("env.example does not pin " + $expected) }
}

function Test-Registry($Manifest) {
    $name = Get-ManifestValue $Manifest @("image", "name")
    if ($name -isnot [string] -or $name -cne ("ghcr.io/" + $Repository)) { Add-Row "registry" "FAIL" ("image " + $name + " is not ghcr.io/" + $Repository); return }
    $indexDigest = Get-ManifestValue $Manifest @("image", "index_digest")
    if ($indexDigest -isnot [string] -or $indexDigest -cnotmatch '^sha256:[0-9a-f]{64}\z') { Add-Row "registry" "FAIL" "index digest invalid"; return }
    $path = $Repository
    $token = Get-Http ($Registry + "/token?scope=repository:" + $path + ":pull") @{}
    if ($token.Status -ne 200) { Add-Row "registry" "FAIL" ("anonymous pull token refused: HTTP " + $token.Status); return }
    $bearer = (ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($token.Bytes))).token
    $accept = "application/vnd.oci.image.index.v1+json, application/vnd.docker.distribution.manifest.list.v2+json"
    $index = Get-Http ($Registry + "/v2/" + $path + "/manifests/" + $indexDigest) @{ Accept = $accept; Authorization = ("Bearer " + $bearer) }
    if ($index.Status -ne 200) { Add-Row "registry" "FAIL" ("index not readable anonymously: HTTP " + $index.Status + " (is the package public?)"); return }
    $digest = "sha256:" + (Get-Sha256Hex $index.Bytes)
    if ($digest -cne $indexDigest) { Add-Row "registry" "FAIL" ("index bytes hash to " + $digest); return }
    $parsed = ConvertFrom-Json ([Text.Encoding]::UTF8.GetString($index.Bytes))
    $found = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
    foreach ($entry in $parsed.manifests) {
        if ($entry.platform.os -cne "linux") { Add-Row "registry" "FAIL" "index carries a non-linux entry"; return }
        if ($found.ContainsKey($entry.platform.architecture)) { Add-Row "registry" "FAIL" "index repeats an architecture"; return }
        $found[$entry.platform.architecture] = $entry.digest
    }
    $missing = @($Arches | Where-Object { (Get-ManifestValue $Manifest @("image", "platforms", $_, "digest")) -isnot [string] })
    if ($missing.Count -gt 0) { Add-Row "registry" "FAIL" ("index platforms differ from the candidate manifest: no " + (@($missing | ForEach-Object { "image.platforms." + $_ + ".digest" }) -join ", ")); return }
    if ($found.Count -ne 2 -or $found["amd64"] -cne (Get-ManifestValue $Manifest @("image", "platforms", "amd64", "digest")) -or $found["arm64"] -cne (Get-ManifestValue $Manifest @("image", "platforms", "arm64", "digest"))) {
        Add-Row "registry" "FAIL" "index platforms differ from the candidate manifest"; return
    }
    Add-Row "registry" "PASS" ("public index " + $digest + " binds amd64 and arm64")
}

function ConvertTo-AssessmentMap($Object) {
    if ($Object -is [System.Collections.IDictionary]) { return $Object }
    if ($Object -isnot [pscustomobject]) { return $null }
    $fields = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
    foreach ($property in $Object.PSObject.Properties) { $fields.Add($property.Name, $property.Value) }
    return $fields
}

function Test-NonblankAssessmentString($Value) {
    # Python str.strip() also treats U+001C through U+001F as whitespace.
    return $Value -is [string] -and $Value -cmatch '[^\s\x1c-\x1f]'
}

function Get-AssessmentIdentityKey([string[]]$Identity) {
    # Length prefixes preserve the field boundaries of the Python identity tuple.
    return (($Identity | ForEach-Object { "{0}:{1}" -f $_.Length, $_ }) -join "")
}

function Read-VulnerabilityAssessments([string]$Path) {
    $json = [Text.UTF8Encoding]::new($false, $true).GetString([IO.File]::ReadAllBytes($Path))
    $invalid = "assessments must be a list of records with id, package, version and type"
    if ($json -cnotmatch '\A[ \t\r\n]*\[') { throw $invalid }

    # Walk JSON tokens before ConvertFrom-Json can discard repeated object members.
    # Array frames track the root boundary and object frames track decoded member names.
    $tokens = [regex]@'
(?x)\G[ \t\r\n]*(?:
    "(?<string>(?:[^"\\\x00-\x1f]|\\(?:["\\/bfnrt]|u[0-9a-fA-F]{4}))*)"(?<colon>[ \t\r\n]*:)?
    | (?<bracket>[{}\[\]]) | ,(?![ \t\r\n]*[}\]])
    | true | false | null
    | -?(?:0|[1-9][0-9]*)(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)?(?![0-9.eE+-])
)
'@
    $frames = New-Object System.Collections.Stack
    $token = $tokens.Match($json)
    while ($token.Success) {
        switch ($token.Groups['bracket'].Value) {
            '{' { $frames.Push((New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal))) }
            '[' { $frames.Push($null) }
            '}' { if ($null -eq $frames.Pop()) { throw $invalid } }
            ']' { if ($null -ne $frames.Pop()) { throw $invalid } }
        }
        if ($token.Groups['colon'].Success) {
            $members = $frames.Peek()
            if ($null -eq $members) { throw $invalid }
            $name = [regex]::Unescape($token.Groups['string'].Value)
            if (-not $members.Add($name)) { throw "duplicate JSON key in vulnerability assessments" }
        }
        if ($frames.Count -eq 0) { break }
        $token = $token.NextMatch()
    }
    if (-not $token.Success -or $json.Substring($token.Index + $token.Length) -cnotmatch '\A[ \t\r\n]*\z') { throw $invalid }

    # Wrapping the array preserves empty and single-item lists in Windows PowerShell as well.
    $options = @{}
    if ($PSVersionTable.PSVersion.Major -ge 6) { $options.AsHashtable = $true }
    $records = (ConvertFrom-Json -InputObject ('{"records":' + $json + '}') @options).records
    foreach ($record in $records) {
        $fields = ConvertTo-AssessmentMap $record
        if ($null -eq $fields) { throw $invalid }
        foreach ($name in @("id", "package", "version", "type")) {
            if (-not (Test-NonblankAssessmentString $fields[$name])) { throw $invalid }
        }
        $fields
    }
}

function Test-UnavailableFix($Assessment, $Fix) {
    if ($Assessment["fixed_version_not_released"] -isnot [bool] -or -not $Assessment["fixed_version_not_released"]) { return $false }
    $checked = [datetime]::MinValue
    if ($Assessment["fix_unavailable_checked"] -isnot [string] -or
        -not [datetime]::TryParseExact($Assessment["fix_unavailable_checked"], "yyyy-MM-dd", [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::None, [ref]$checked)) { return $false }
    $ageDays = ([datetime]::UtcNow.Date - $checked.Date).Days
    if ($ageDays -lt 0 -or $ageDays -gt 14) { return $false }
    $url = $null
    $evidence = $Assessment["fix_unavailable_evidence"]
    if ($evidence -isnot [string]) { return $false }
    # HTTPS scheme is case-insensitive, matching scan_gate's urlparse normalization.
    $authority = [regex]::Match($evidence, '^(?i:https)://([^/?#]+)')
    if (-not $authority.Success -or $authority.Groups[1].Value -match '\s' -or
        -not [uri]::TryCreate($evidence, [UriKind]::Absolute, [ref]$url) -or $url.Scheme -cne "https" -or [string]::IsNullOrWhiteSpace($url.Host)) { return $false }
    $versions = $Assessment["fix_unavailable_versions"]
    if ($versions -isnot [System.Array] -or $versions.Count -eq 0 -or -not (Has-Property $Fix "versions") -or
        $Fix.versions -isnot [System.Array] -or $versions.Count -ne $Fix.versions.Count) { return $false }
    for ($i = 0; $i -lt $versions.Count; $i++) {
        if (-not (Test-NonblankAssessmentString $versions[$i]) -or
            $Fix.versions[$i] -isnot [string] -or $versions[$i] -cne $Fix.versions[$i]) { return $false }
    }
    return $true
}

function Get-AssessmentScopeProblem($Assessment, [string]$ImagePlatform, [string]$Digest, [bool]$VerifiedImage) {
    $hasScope = $Assessment.Contains("image_digests")
    if ($hasScope) {
        $invalidScope = "image_digests must map platforms to nonempty lists of SHA-256 digests"
        $scope = ConvertTo-AssessmentMap $Assessment["image_digests"]
        if ($null -eq $scope -or $scope.Count -eq 0) { throw $invalidScope }
        foreach ($entry in $scope.GetEnumerator()) {
            if ($entry.Key -cnotmatch '^[a-z0-9]+/[a-z0-9_]+\z' -or $entry.Value -isnot [System.Array] -or $entry.Value.Count -eq 0) { throw $invalidScope }
            foreach ($allowed in $entry.Value) {
                if ($allowed -isnot [string] -or $allowed -cnotmatch '^sha256:[0-9a-f]{64}\z') { throw $invalidScope }
            }
        }
    }
    if ($Assessment.Contains("requires")) {
        $requirement = $Assessment["requires"]
        if ($requirement -isnot [string] -or $requirement -cne "nul-rejection") { return "unsupported assessment requires value" }
        # As in assessment_check.py, the scoped digest is the evidence for nul-rejection.
        if (-not $hasScope) { return "requires nul-rejection needs a verified digest in image_digests" }
    }
    if ($Assessment.Contains("image_bindings")) {
        $bindings = $Assessment["image_bindings"]
        $invalidBinding = "image_bindings must be a nonempty list of {architecture, digest sha256:<64 hex>}"
        if ($bindings -isnot [System.Array] -or $bindings.Count -eq 0) { throw $invalidBinding }
        $matched = $false
        foreach ($entry in $bindings) {
            $binding = ConvertTo-AssessmentMap $entry
            if ($null -eq $binding -or $binding["architecture"] -isnot [string] -or
                $binding["architecture"] -cnotmatch '^[a-z0-9_]+\z' -or $binding["digest"] -isnot [string] -or
                $binding["digest"] -cnotmatch '^sha256:[0-9a-f]{64}\z') { throw $invalidBinding }
            if ($ImagePlatform -ceq ("linux/" + $binding["architecture"]) -and $Digest -ceq $binding["digest"]) {
                $matched = $true
            }
        }
        if (-not $VerifiedImage) { return ("raw scan does not identify a verified " + $ImagePlatform + " image") }
        if (-not $matched) { return ("image_bindings does not include " + $ImagePlatform + " " + $Digest) }
    }
    if (-not $hasScope) { return $null }
    if (-not $VerifiedImage) { return ("raw scan does not identify a verified " + $ImagePlatform + " image") }
    if ($scope[$ImagePlatform] -cnotcontains $Digest) {
        return ("image_digests does not include " + $ImagePlatform + " " + $Digest)
    }
    return $null
}

# id, package, version and type of a finding or gate entry; a missing field is $null.
function Get-EntryIdentity($Entry) {
    $values = @()
    foreach ($name in @("id", "package", "version", "type")) {
        if (Has-Property $Entry $name) { $values += , $Entry.PSObject.Properties[$name].Value } else { $values += , $null }
    }
    return , $values
}

function Test-SameFixVersions($Recorded, $Scanned) {
    # scan_gate.same_fix_versions: nonempty lists of nonempty strings with the same members, in any order.
    foreach ($versions in @($Recorded, $Scanned)) {
        if ($versions -isnot [System.Array] -or $versions.Count -eq 0) { return $false }
        foreach ($version in $versions) { if ($version -isnot [string] -or $version.Length -eq 0) { return $false } }
    }
    return $Recorded.Count -eq $Scanned.Count -and
        (@($Recorded | Sort-Object -CaseSensitive) -join "`n") -ceq (@($Scanned | Sort-Object -CaseSensitive) -join "`n")
}

# apk_index.version_key (apk_index.py:64-73): numeric Alpine versions only; $null for anything else.
function Get-ApkVersionKey($Version) {
    if ($Version -isnot [string] -or $Version -cnotmatch '^[0-9]+(\.[0-9]+)*-r[0-9]+\z') { return $null }
    $upstream, $revision = $Version -split '-r'
    $parts = $upstream -split '\.'
    foreach ($part in $parts) { if ($part.Length -gt 1 -and $part.StartsWith("0")) { return $null } }
    $key = New-Object System.Collections.ArrayList
    foreach ($part in $parts) { [void]$key.Add([System.Numerics.BigInteger]::Parse($part)) }
    return [pscustomobject]@{ Upstream = $key.ToArray(); Revision = [System.Numerics.BigInteger]::Parse($revision) }
}

# Python tuple order: -1, 0 or 1; a shorter upstream tuple that is a prefix of the longer one is the lesser.
function Compare-ApkVersionKey($Left, $Right) {
    $shared = [Math]::Min($Left.Upstream.Count, $Right.Upstream.Count)
    for ($i = 0; $i -lt $shared; $i++) {
        $c = $Left.Upstream[$i].CompareTo($Right.Upstream[$i])
        if ($c -ne 0) { return [Math]::Sign($c) }
    }
    if ($Left.Upstream.Count -ne $Right.Upstream.Count) { return [Math]::Sign($Left.Upstream.Count - $Right.Upstream.Count) }
    return [Math]::Sign($Left.Revision.CompareTo($Right.Revision))
}

# apk_index.missing_fix (apk_index.py:83), the part that needs no index: the installed version is older than the lowest fix.
# Anything the numeric comparison does not support is not an exception.
function Test-InstalledOlderThanFix($Installed, $Fixes) {
    if ($Fixes -isnot [System.Array] -or $Fixes.Count -eq 0) { return $false }
    $installedKey = Get-ApkVersionKey $Installed
    if ($null -eq $installedKey) { return $false }
    $lowest = $null
    foreach ($fix in $Fixes) {
        $key = Get-ApkVersionKey $fix
        if ($null -eq $key) { return $false }
        if ($null -eq $lowest -or (Compare-ApkVersionKey $key $lowest) -lt 0) { $lowest = $key }
    }
    return (Compare-ApkVersionKey $installedKey $lowest) -lt 0
}

# apk_index.repository (apk_index.py:15-25): the APKINDEX repository for the image architecture on the Alpine branch that the
# Dockerfile pins and that the scan confirms. Returns the string, or a problem text in .Problem.
function Get-ExpectedApkRepository([string]$SourceDir, [string]$Arch, $Distro) {
    $architectures = @{ "amd64" = "x86_64"; "arm64" = "aarch64" }
    $dockerfile = Join-Path $SourceDir "Dockerfile"
    if (-not $architectures.ContainsKey($Arch) -or -not (Test-Path -LiteralPath $dockerfile -PathType Leaf)) {
        return [pscustomobject]@{ Repository = $null; Problem = "unrecognized Alpine base or platform" }
    }
    $first = [string](Get-Content -TotalCount 1 -Encoding UTF8 -LiteralPath $dockerfile)
    if ($first -cnotmatch '^FROM python:[0-9.]+-alpine(\d+\.\d+)@sha256:[0-9a-f]{64} AS base\z') {
        return [pscustomobject]@{ Repository = $null; Problem = "unrecognized Alpine base or platform" }
    }
    $branch = $Matches[1]
    $name = Get-ManifestValue $Distro @("name")
    $version = Get-ManifestValue $Distro @("version")
    if ($version -isnot [string] -or $name -isnot [string] -or -not [string]::Equals($name, "alpine", [StringComparison]::Ordinal) -or
        $version -cnotmatch ("^" + [regex]::Escape($branch) + '(\.[0-9]+)?\z')) {
        return [pscustomobject]@{ Repository = $null; Problem = "the raw scan does not confirm the pinned Alpine branch" }
    }
    return [pscustomobject]@{ Repository = ("v" + $branch + "/main/" + $architectures[$Arch]); Problem = $null }
}

# $null when the gate result of one architecture carries valid evidence for its APK exceptions (assessment_check.check):
# an HTTPS APKINDEX with a SHA-256 digest, only High findings, each with an approved architecture decision.
# $Approved maps the identity keys of the approved decisions (assessment_check.assessed_apks).
function Get-GateExceptionProblem($Gate, [string]$Arch, [string]$Digest, $Approved, $Expected) {
    if (-not (Has-Property $Gate "fix_unavailable_assessed")) { return $null }
    $listed = $Gate.fix_unavailable_assessed
    if ($null -eq $listed) { return $null }
    if ($listed -isnot [System.Array]) { return "fix_unavailable_assessed is not a list" }
    if ($listed.Count -eq 0) { return $null }
    $index = Get-ManifestValue $Gate @("apk_index")
    if ($index -isnot [System.Management.Automation.PSCustomObject] -or
        -not (Has-Property $index "source") -or $index.source -isnot [string] -or -not [string]::Equals($index.source, "https", [StringComparison]::Ordinal) -or
        -not (Has-Property $index "sha256") -or $index.sha256 -isnot [string] -or $index.sha256 -cnotmatch '^[0-9a-f]{64}\z') {
        return "APK exceptions require an HTTPS APKINDEX with a SHA-256 digest"
    }
    # The index must be the one of the pinned branch and of the image architecture (apk_index.read_index reads exactly that
    # repository); a missing or different repository is evidence of another index.
    if ($null -ne $Expected.Problem) { return ("APK exceptions need the pinned Alpine branch: " + $Expected.Problem) }
    if (-not (Has-Property $index "repository") -or $index.repository -isnot [string] -or -not [string]::Equals($index.repository, $Expected.Repository, [StringComparison]::Ordinal)) {
        return ("the APKINDEX of the gate result is not " + $Expected.Repository)
    }
    foreach ($entry in $listed) {
        if ($entry -isnot [System.Management.Automation.PSCustomObject] -or -not (Has-Property $entry "severity") -or
            $entry.severity -isnot [string] -or -not [string]::Equals($entry.severity, "High", [StringComparison]::Ordinal)) { return "only High findings qualify for an APK exception" }
    }
    # assessment_check.gate_image: the gate names the scanned image; another architecture or digest is not this image.
    $image = Get-ManifestValue $Gate @("image")
    $architecture = Get-ManifestValue $image @("architecture")
    $imageDigest = Get-ManifestValue $image @("digest")
    if ($architecture -isnot [string] -or -not [string]::Equals($architecture, $Arch, [StringComparison]::Ordinal) -or ($null -ne $imageDigest -and ($imageDigest -isnot [string] -or -not [string]::Equals($imageDigest, $Digest, [StringComparison]::Ordinal)))) {
        return ("the gate result does not name the scanned linux/" + $Arch + " image")
    }
    $uncovered = New-Object System.Collections.ArrayList
    foreach ($entry in $listed) {
        $identity = Get-EntryIdentity $entry
        if ($identity.Where({ $_ -isnot [string] -or -not $_ }).Count -gt 0 -or -not $Approved.ContainsKey((Get-AssessmentIdentityKey $identity))) {
            [void]$uncovered.Add(($identity | ForEach-Object { [string]$_ }) -join "|")
        }
    }
    if ($uncovered.Count -gt 0) { return ("not covered by the merged assessments: " + (@($uncovered | Sort-Object) -join ", ")) }
    return $null
}

function Test-Vulnerabilities([string]$Dir, $Manifest, $Listed) {
    $imageName = Get-ManifestValue $Manifest @("image", "name")
    $assessmentName = "netops-" + (Get-ManifestValue $Manifest @("version")) + "-vulnerability-assessments.json"
    $assessments = @()
    if ($Listed.ContainsKey($assessmentName)) { $assessments = @(Read-VulnerabilityAssessments (Join-Path $Dir $assessmentName)) }
    foreach ($arch in $Arches) {
        $problem = Get-PlatformProblem $Manifest $Listed $arch
        if ($null -ne $problem) { Add-Row ("vulnerabilities " + $arch) "FAIL" $problem; continue }
        if ($imageName -isnot [string]) { Add-Row ("vulnerabilities " + $arch) "FAIL" "the release manifest has no valid image.name"; continue }
        try {
            $platform = Get-ManifestValue $Manifest @("image", "platforms", $arch)
            $gate = Read-Json (Join-Path $Dir $platform.files.gate.file)
            if (@("pass", "needs-assessment") -cnotcontains $gate.status) { Add-Row ("vulnerabilities " + $arch) "FAIL" ("gate status " + $gate.status); continue }
            $scan = Read-Json (Join-Path $Dir $platform.files.scan.file)
            if (-not (Has-Property $scan "matches") -or -not ($scan.PSObject.Properties["matches"].Value -is [System.Array])) {
                Add-Row ("vulnerabilities " + $arch) "FAIL" "raw scan matches is not a JSON array"; continue
            }
            $built = $null
            $builtNames = $null
            if ((Has-Property $scan "descriptor") -and (Has-Property $scan.descriptor "db")) {
                $holders = New-Object System.Collections.ArrayList
                if (Has-Property $scan.descriptor.db "status") { [void]$holders.Add([pscustomobject]@{ Holder = $scan.descriptor.db.status; Names = [string[]]@("descriptor", "db", "status", "built") }) }
                [void]$holders.Add([pscustomobject]@{ Holder = $scan.descriptor.db; Names = [string[]]@("descriptor", "db", "built") })
                foreach ($entry in $holders) {
                    $holder = $entry.Holder
                    if ($null -cne $holder -and (Has-Property $holder "built") -and $holder.built) { $built = $holder.built; $builtNames = $entry.Names; break }
                }
            }
            $gateBuilt = $null
            if (Has-Property $gate "database_built") { $gateBuilt = $gate.database_built }
            if ($PSVersionTable.PSVersion.Major -ge 6) {
                $scanBytes = [IO.File]::ReadAllBytes((Join-Path $Dir $platform.files.scan.file))
                $gateBytes = [IO.File]::ReadAllBytes((Join-Path $Dir $platform.files.gate.file))
                if ((Get-Sha256Hex $scanBytes) -cne $Listed[$platform.files.scan.file] -or (Get-Sha256Hex $gateBytes) -cne $Listed[$platform.files.gate.file]) { Add-Row ("vulnerabilities " + $arch) "FAIL" "raw scan or gate result differs from the checksum list"; continue }
                if ($null -ne $builtNames) { $built = Get-JsonString $scanBytes $builtNames }
                if ($null -ne $gateBuilt) { $gateBuilt = Get-JsonString $gateBytes ([string[]]@("database_built")) }
            }
            $builtTime = [DateTimeOffset]::MinValue
            if ($built -isnot [string] -or -not [DateTimeOffset]::TryParseExact($built, $BuildTimeFormats, [Globalization.CultureInfo]::InvariantCulture, [Globalization.DateTimeStyles]::AssumeUniversal, [ref]$builtTime)) { Add-Row ("vulnerabilities " + $arch) "FAIL" "raw scan does not name a parseable database build time"; continue }
            if (-not (Has-Property $gate "database_built") -or $gateBuilt -isnot [string] -or $built -cne $gateBuilt -or -not (Has-Property $gate "database_age_hours") -or [double]$gate.database_age_hours -gt 48 -or [double]$gate.database_age_hours -lt -1) {
                Add-Row ("vulnerabilities " + $arch) "FAIL" ("database build " + $built + " does not match a fresh gate result (age at scan must be 0..48 h)"); continue
            }
            if ($builtTime -gt [DateTimeOffset]::UtcNow.AddHours(1)) { Add-Row ("vulnerabilities " + $arch) "FAIL" "database build time lies in the future"; continue }
            $target = $scan.source.target
            $expectedRef = $imageName + "@" + $platform.digest
            if ($target.userInput -isnot [string] -or $target.userInput -cne $expectedRef -or @($target.repoDigests | Where-Object { $_ -isnot [string] }).Count -ne 0 -or @($target.repoDigests) -cnotcontains $expectedRef) {
                Add-Row ("vulnerabilities " + $arch) "FAIL" ("raw scan is not of " + $expectedRef); continue
            }
            $imagePlatform = "linux/" + $arch
            $sourceType = Get-ManifestValue $scan @("source", "type")
            $scanOs = Get-ManifestValue $target @("os")
            $scanArch = Get-ManifestValue $target @("architecture")
            $verifiedImage = $sourceType -is [string] -and $sourceType -ceq "image" -and
                $scanOs -is [string] -and $scanOs -ceq "linux" -and
                $scanArch -is [string] -and $scanArch -ceq $arch -and $target.repoDigests -is [System.Array]
            $assessed = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
            $scopeProblems = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
            # assessment_check.assessed_apks: decisions "no fix for this architecture" (approved or refused) and the
            # identities that the general decision in force judges exploitable (refused).
            $archApproved = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
            $archRefused = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
            $revoked = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
            foreach ($item in $assessments) {
                $key = Get-AssessmentIdentityKey @($item["id"], $item["package"], $item["version"], $item["type"])
                if ($item.Contains("fix_unavailable_for")) {
                    # Not a general assessment (assessment_check.load_assessments); it only serves the exception below.
                    $scope = $item["fix_unavailable_for"]
                    if ($null -ne (Get-AssessmentScopeProblem $item $imagePlatform $platform.digest $verifiedImage)) { continue }
                    if ($item["type"] -cne "apk" -or $scope -isnot [System.Array] -or $scope -cnotcontains $imagePlatform) { continue }
                    $validScope = $true
                    foreach ($value in $scope) { if ($value -isnot [string] -or @("linux/amd64", "linux/arm64") -cnotcontains $value) { $validScope = $false } }
                    if ($validScope -and $item["exploitable"] -is [bool] -and -not $item["exploitable"] -and
                        (Test-NonblankAssessmentString $item["reasoning"]) -and (Test-NonblankAssessmentString $item["evidence"])) { $archApproved[$key] = $item }
                    else { $archRefused[$key] = $true }
                    continue
                }
                $revoked.Remove($key)
                # The latest record supersedes earlier records even when it cannot cover this finding.
                $assessed.Remove($key)
                $scopeProblems.Remove($key)
                $scopeProblem = Get-AssessmentScopeProblem $item $imagePlatform $platform.digest $verifiedImage
                if ($null -ne $scopeProblem) { $scopeProblems[$key] = $scopeProblem; continue }
                if ($item["exploitable"] -is [bool] -and -not $item["exploitable"] -and
                    (Test-NonblankAssessmentString $item["reasoning"]) -and (Test-NonblankAssessmentString $item["evidence"])) {
                    $assessed[$key] = $item
                }
                if ($item["type"] -ceq "apk" -and $item["exploitable"] -is [bool] -and $item["exploitable"]) { $revoked[$key] = $true }
            }
            foreach ($key in @($archApproved.Keys)) { if ($archRefused.ContainsKey($key) -or $revoked.ContainsKey($key)) { $archApproved.Remove($key) } }
            # Python honors these decisions only from the repository file; the release asset is a byte copy of it.
            $archReasons = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
            if ($archApproved.Count -gt 0) {
                $repoFile = Join-Path (Join-Path $SourceDir "release") "vulnerability-assessments.json"
                $repoSha = $null
                if (Test-Path -LiteralPath $repoFile -PathType Leaf) { $repoSha = Get-Sha256Hex ([IO.File]::ReadAllBytes($repoFile)) }
                if ($repoSha -cne $Listed[$assessmentName]) {
                    foreach ($key in @($archApproved.Keys)) { $archReasons[$key] = "the release asset differs from release/vulnerability-assessments.json of the source tree" }
                    $archApproved.Clear()
                }
            }
            $expectedRepository = Get-ExpectedApkRepository $SourceDir $arch (Get-ManifestValue $scan @("distro"))
            $gateProblem = Get-GateExceptionProblem $gate $arch $platform.digest $archApproved $expectedRepository
            if ($null -ne $gateProblem) {
                if ($archReasons.Count -gt 0) { $gateProblem += " (" + (@($archReasons.Values) | Select-Object -First 1) + ")" }
                Add-Row ("vulnerabilities " + $arch) "FAIL" ("gate result: " + $gateProblem); continue
            }
            $gateEntries = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
            if ((Has-Property $gate "fix_unavailable_assessed") -and $gate.fix_unavailable_assessed -is [System.Array]) {
                foreach ($entry in $gate.fix_unavailable_assessed) { $gateEntries[(Get-AssessmentIdentityKey (Get-EntryIdentity $entry))] = $entry }
            }
            $archExceptions = New-Object System.Collections.ArrayList
            $fixable = New-Object System.Collections.ArrayList
            $missing = New-Object System.Collections.ArrayList
            $exceptions = New-Object System.Collections.ArrayList
            $count = 0
            $malformed = $false
            foreach ($match in $scan.matches) {
                $severity = [string]$match.vulnerability.severity
                $identity = @($match.vulnerability.id, $match.artifact.name, $match.artifact.version, $match.artifact.type)
                if ($KnownSeverities -cnotcontains $severity -or $identity.Where({ $_ -isnot [string] -or -not $_ }).Count -gt 0) { $malformed = $true; break }
                $count++
                $key = Get-AssessmentIdentityKey $identity
                $detail = $identity -join "|"
                if ($scopeProblems.ContainsKey($key)) { $detail += " (" + $scopeProblems[$key] + ")" }
                if ($BlockingSeverities -ccontains $severity -and $match.vulnerability.fix.state -ceq "fixed") {
                    $exception = $assessed[$key]
                    # scan_gate.evaluate: the dated form covers only High and never an apk finding; Critical always blocks.
                    if ($severity -ceq "High" -and $identity[3] -cne "apk" -and $null -ne $exception -and (Test-UnavailableFix $exception $match.vulnerability.fix)) {
                        [void]$exceptions.Add(($exception["id"] + " " + $exception["package"] + "@" + $exception["version"] +
                            " fix_unavailable_checked=" + $exception["fix_unavailable_checked"] + " " + $exception["fix_unavailable_evidence"]))
                    }
                    else {
                        # The architecture form: High, verified image, approved decision, and the gate result confirms
                        # that the APKINDEX of the pinned Alpine branch carries no fix for this architecture.
                        $accepted = $false
                        if ($severity -ceq "High" -and $archApproved.ContainsKey($key)) {
                            $entry = $gateEntries[$key]
                            if (-not $verifiedImage) { $detail += " (raw scan does not identify a verified " + $imagePlatform + " image)" }
                            elseif (-not (Test-InstalledOlderThanFix $identity[2] $match.vulnerability.fix.versions)) {
                                $detail += " (installed version " + $identity[2] + " is not older than the lowest fix " + (@($match.vulnerability.fix.versions) -join ",") + ")"
                            }
                            elseif ($null -eq $entry -or -not (Has-Property $entry "fix_versions") -or -not (Test-SameFixVersions $entry.fix_versions $match.vulnerability.fix.versions)) {
                                $detail += " (the gate result does not confirm that the APKINDEX has no fix for " + $imagePlatform + ")"
                            }
                            else {
                                $accepted = $true
                                [void]$archExceptions.Add(($identity[0] + " " + $identity[1] + "@" + $identity[2] + " " + $imagePlatform +
                                    " fix " + (@($match.vulnerability.fix.versions) -join ",") + " is not in APKINDEX " + [string](Get-ManifestValue $gate @("apk_index", "repository")) + " sha256 " + [string](Get-ManifestValue $gate @("apk_index", "sha256"))))
                            }
                        }
                        elseif ($archReasons.ContainsKey($key)) { $detail += " (" + $archReasons[$key] + ")" }
                        if ($accepted) { continue }
                        if (-not $fixable.Contains($detail)) { [void]$fixable.Add($detail) }; continue
                    }
                }
                if (-not $assessed.ContainsKey($key) -and -not $missing.Contains($detail)) { [void]$missing.Add($detail) }
            }
            if ($malformed) { Add-Row ("vulnerabilities " + $arch) "FAIL" "raw scan has a finding with unknown severity or missing id, package, version or type" }
            elseif ($fixable.Count -gt 0) { Add-Row ("vulnerabilities " + $arch) "FAIL" ("fixable High/Critical: " + ($fixable -join ", ")) }
            elseif ($missing.Count -gt 0) { Add-Row ("vulnerabilities " + $arch) "FAIL" ("not assessed for this exact package version: " + ($missing -join ", ")) }
            else { Add-Row ("vulnerabilities " + $arch) "PASS" ([string]$count + " findings in the raw scan of " + $platform.digest + " (database " + $built + "), each with a non-exploitability assessment for its exact version; fix not yet released exceptions: " + $exceptions.Count + $(if ($exceptions.Count -gt 0) { "; " + ($exceptions -join "; ") }) + $(if ($archExceptions.Count -gt 0) { "; architecture exceptions: " + $archExceptions.Count + "; " + ($archExceptions -join "; ") })) }
        }
        catch { Add-Row ("vulnerabilities " + $arch) "FAIL" ("check stopped: " + $_.Exception.Message) }
    }
}

function Get-TransferProblem($Report, $Acceptance, $Source, $Version) {
    $fromImage = $Source.image.name + "@" + $Source.image.index_digest
    $expected = @{
        schema = "netops-acceptance-transfer/1"
        from_version = $Source.version
        from_commit = $Source.source.commit
        from_image = $fromImage
        version = $Version
        overall = "PASS"
    }
    foreach ($key in $expected.Keys) {
        $value = Get-ManifestValue $Report @($key)
        if ($value -isnot [string] -or $value -cne $expected[$key]) { return "invalid transfer field: $key" }
    }
    foreach ($key in @("run_id", "targets_sha256", "protocol_sha256")) {
        $value = Get-ManifestValue $Report @($key)
        $pin = Get-ManifestValue $Acceptance @("transfer_$key")
        $pattern = if ($key -ceq "run_id") { '\A[0-9a-f]{32}\z' } else { '\A[0-9a-f]{64}\z' }
        if ($value -isnot [string] -or $value -cnotmatch $pattern -or $pin -isnot [string] -or $pin -cne $value) {
            return "transfer does not match the collected $key"
        }
    }
    # The collector closes this digest after cleanup. Bind each redacted
    # transcript to its kind, step, run and target set before hashing it.
    $fields = @($Source.version, $Source.source.commit, $fromImage, $Version, $Report.candidate_commit,
                $Report.candidate_image, $Report.run_id, $Report.targets_sha256)
    foreach ($kind in @("step", "protocol")) {
        if ($kind -ceq "step") { $ids = $TransferSteps; $items = $Report.checks }
        else { $ids = $TransferProtocols; $items = Get-ManifestValue $Report @("protocols") }
        if ($items -isnot [array] -or $items.Count -ne $ids.Count) { return "incomplete transfer $kind list" }
        for ($i = 0; $i -lt $ids.Count; $i++) {
            $item = $items[$i]
            $id = $ids[$i]
            $prefix = "$kind $id $($Report.run_id) $($Report.targets_sha256)`n"
            if ($item.check -isnot [string] -or $item.check -cne $id -or
                $item.status -isnot [string] -or $item.status -cne "PASS" -or
                -not (Test-Count $item.rc) -or $item.rc -ne 0 -or
                $item.log -isnot [string] -or -not $item.log.StartsWith($prefix, [StringComparison]::Ordinal) -or
                [string]::IsNullOrWhiteSpace($item.log.Substring($prefix.Length)) -or
                $item.log_sha256 -isnot [string] -or $item.log_sha256 -cne (Get-Sha256Hex ([Text.Encoding]::UTF8.GetBytes($item.log)))) {
                return "invalid transfer $kind $id"
            }
            $fields += $item.log_sha256
        }
    }
    $digest = Get-Sha256Hex ([Text.Encoding]::UTF8.GetBytes(($fields -join "`n")))
    if ($digest -cne $Report.protocol_sha256) { return "transfer protocol digest mismatch" }
    return $null
}

function Get-InstallProblem($Report, [bool]$Historical, $Row, $Manifest) {
    foreach ($check in $Report.checks) {
        $rc = Get-ManifestValue $check @("rc") -Exact
        if ((Test-Count $rc) -and $rc -eq 0) { continue }
        if ($check.check -ceq "audit-without-token") { return "audit-without-token PASS requires audit stats rc 0" }
        if (-not $Historical) { return "$($check.check) PASS requires command rc 0" }
    }
    if (-not $Historical) {
        $problem = Get-InstallStepProblem $Report $Row $Manifest
        if ($null -ne $problem) { return $problem }
    }
    if (Has-Property $Report "selftest" -Exact) {
        $test = $Report.selftest
        foreach ($key in @("passed", "failed", "tools_listed", "tools_expected")) {
            if (-not (Test-Count (Get-ManifestValue $test @($key) -Exact))) { return "invalid selftest counts" }
        }
        $admin = Get-ManifestValue $Report @("healthz", "body", "roles", "admin") -Exact
        $tools = if ($admin -is [string] -and $admin -ceq "disabled") { 47 } else { 66 }
        if (-not (Has-Property $test "status" -Exact) -or $test.status -isnot [string] -or $test.failed -ne 0 -or $test.tools_listed -ne $test.tools_expected -or
            -not (($test.status -ceq "PASS" -and $test.passed -eq 4 -and $test.tools_expected -eq $tools) -or
                  ($test.status -ceq "NOT RUN" -and $test.passed -eq 0 -and $test.tools_expected -eq 0))) {
            return "selftest did not match the image roles"
        }
    }
    return $null
}

# Signing requires overall PASS, so every recorded step must describe a successful installation.
function Get-InstallStepProblem($Report, $Row, $Manifest) {
    $os, $arch = $Row.Split('-')[2,3]
    $allowed = @{
        schema = "netops-acceptance-blind-install/2"
        "host.architecture" = $arch
        "host.docker_mode" = @("rootful", "rootless")
        "step3.branch" = @("root", "docker-group", "administrator", "rootless")
        "step5.branch" = @("download", "files-handed")
        "step5.signature" = @("test", "release")
        "step6.branch" = @("same-host", "other-machines")
        "compose.state" = "running"
        "compose.health" = "healthy"
        "healthz.body.status" = "ok"
        "healthz.body.version" = $Manifest.version
        "digest_check.method" = @("manifest-descriptor", "repo-digests")
        "digest_check.result" = "MATCH"
    }
    foreach ($path in $allowed.Keys) {
        $value = Get-ManifestValue $Report ($path.Split('.')) -Exact
        if ($value -isnot [string] -or -not @($allowed[$path]).Contains($value)) { return "invalid installation field: $path" }
    }
    foreach ($path in @("host.os", "host.os_version", "host.docker_version",
                        "step3.new_session.tty.server_version", "step3.new_session.no_tty.server_version")) {
        $value = Get-ManifestValue $Report ($path.Split('.')) -Exact
        if (-not (Test-NonblankAssessmentString $value)) { return "missing installation text: $path" }
    }
    if ([version]$Manifest.version -ge [version]"1.0.24" -and $Report.host.os.Split(' ')[0] -ne $os) {
        return "installation operating system differs from row"
    }
    foreach ($path in @("step3.rc", "step3.new_session.tty.rc", "step3.new_session.no_tty.rc", "step5.rc", "step6.rc")) {
        $rc = Get-ManifestValue $Report ($path.Split('.')) -Exact
        if (-not (Test-Count $rc) -or $rc -ne 0) { return "installation requires rc 0: $path" }
    }
    if (($Report.host.docker_mode -ceq "rootless") -ne ($Report.step3.branch -ceq "rootless")) {
        return "Docker mode contradicts step 3"
    }
    foreach ($session in @("tty", "no_tty")) {
        $result = Get-ManifestValue $Report @("step3", "new_session", $session) -Exact
        if ($Report.step3.branch -ceq "docker-group" -or (Has-Property $result "docker_group" -Exact)) {
            $member = Get-ManifestValue $result @("docker_group") -Exact
            if ($member -isnot [bool] -or -not $member) { return "invalid Docker group membership: $session" }
        }
    }
    if ($Report.step5.signature -ceq "test") {
        $rc = Get-ManifestValue $Report @("step5", "release_rc") -Exact
        $scope = Get-ManifestValue $Report @("signature_scope") -Exact
        if ($Report.step5.branch -cne "files-handed" -or -not (Test-Count $rc) -or $rc -eq 0 -or
            -not (Test-NonblankAssessmentString $scope)) { return "invalid TEST signature evidence" }
    }
    elseif (Has-Property $Report.step5 "release_rc" -Exact) { return "release_rc belongs only to a TEST signature" }
    $code = Get-ManifestValue $Report @("healthz", "http_code") -Exact
    if (-not (Test-Count $code) -or $code -ne 200) { return "installation requires HTTP 200 from /healthz" }
    $digest = if ($Report.digest_check.method -ceq "repo-digests") { $Manifest.image.index_digest }
              else { Get-ManifestValue $Manifest @("image", "platforms", $arch, "digest") -Exact }
    foreach ($key in @("expected", "running")) {
        $value = Get-ManifestValue $Report @("digest_check", $key) -Exact
        if ($value -isnot [string] -or $value -cnotmatch '\Asha256:[0-9a-f]{64}\z' -or $value -cne $digest) {
            return "installation does not match signed digest"
        }
    }
    return $null
}

function Test-Count($Value) {
    return ($Value -is [int]) -or ($Value -is [long])
}

function Test-ActionNumber($Value) {
    return $Value -is [string] -and $Value -cmatch '\A[1-9][0-9]*\z'
}

function Get-ActionsProblem($Report, [string]$Arch, [string]$Suite, $Manifest, $Attempts) {
    $schema = Get-ManifestValue $Report @("schema") -Exact
    if ($schema -isnot [string] -or -not $schema.Equals("netops-acceptance-$Suite/1", [StringComparison]::Ordinal)) {
        return "Actions schema does not match the suite"
    }
    $counts = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
    foreach ($check in (Get-ManifestValue $Report @("checks") -Exact)) {
        $status = Get-ManifestValue $check @("status") -Exact
        $counts[$status] += 1
    }
    $summary = Get-ManifestValue $Report @("summary") -Exact
    if ($summary -isnot [System.Management.Automation.PSCustomObject] -or
        @($summary.PSObject.Properties).Count -ne $counts.Count) { return "Actions summary has different statuses" }
    foreach ($property in $summary.PSObject.Properties) {
        if (-not $counts.ContainsKey($property.Name) -or -not (Test-Count $property.Value) -or
            $property.Value -ne $counts[$property.Name]) { return "Actions summary does not match the check counts" }
    }
    if ([version]$Manifest.version -lt [version]"1.0.29") { return $null }

    $platforms = Get-ManifestValue $Manifest @("image", "platforms") -Exact
    $platform = Get-ManifestValue $platforms @($Arch, "platform") -Exact
    $digest = Get-ManifestValue $platforms @($Arch, "digest") -Exact
    if ($platform -isnot [string] -or $platform -cne "linux/$Arch" -or $digest -isnot [string] -or
        $digest -cnotmatch '\Asha256:[0-9a-f]{64}\z' -or $digest -ceq $Manifest.image.index_digest -or
        @($platforms.PSObject.Properties).Count -ne $Arches.Count -or
        (Get-ManifestValue $platforms @("amd64", "digest")) -ceq (Get-ManifestValue $platforms @("arm64", "digest"))) {
        return "invalid Actions platform manifest"
    }
    $run = Get-ManifestValue $Manifest @("build", "workflow_run_id") -Exact
    if (-not (Test-ActionNumber $run)) { return "invalid build workflow_run_id" }
    $expected = @{ architecture = $Arch; platform_digest = $digest; workflow_run_id = $run; job = "runtime" }
    foreach ($key in $expected.Keys) {
        $value = Get-ManifestValue $Report @($key) -Exact
        if ($value -isnot [string] -or -not $value.Equals($expected[$key], [StringComparison]::Ordinal)) {
            return "Actions $key does not match the runtime job for this platform"
        }
    }

    # Positive decimal strings have numeric order by length, then ordinal order.
    $build = Get-ManifestValue $Manifest @("build", "workflow_run_attempt") -Exact
    $attempt = Get-ManifestValue $Report @("workflow_run_attempt") -Exact
    if (-not (Test-ActionNumber $build) -or -not (Test-ActionNumber $attempt) -or
        $build.Length -gt $MaxAttemptDigits -or $attempt.Length -gt $MaxAttemptDigits -or
        $attempt.Length -lt $build.Length -or
        ($attempt.Length -eq $build.Length -and [string]::CompareOrdinal($attempt, $build) -lt 0)) {
        return "Actions workflow_run_attempt is invalid or precedes the build"
    }
    # The two matrix jobs may be rerun independently.
    if ($Attempts.ContainsKey($Arch) -and $Attempts[$Arch] -cne $attempt) {
        return "Actions workflow_run_attempt differs within the architecture"
    }
    $Attempts[$Arch] = $attempt
    return $null
}

# $null when a local engine report (1.0.18 on) is the report of the whole role on its architecture and states PASS
# only with every selected test passed; otherwise the reason. Commit and image index are checked for every row.
function Get-EngineReportProblem($Report, [string]$Arch, [string]$Role) {
    if (-not (Has-Property $Report "architecture") -or $Report.architecture -isnot [string] -or $Report.architecture -cne $Arch) { return ("engine report did not run on " + $Arch) }
    if (-not (Has-Property $Report "role") -or $Report.role -isnot [string] -or $Report.role -cne $Role) { return ("engine report is not the report of role " + $Role) }
    if ((Has-Property $Report "shard") -or (Has-Property $Report "modules")) { return "engine report of a single shard, not of the whole role" }
    $checks = @($Report.checks)
    if ($checks.Count -ne 1 -or -not (Has-Property $checks[0] "check") -or $checks[0].check -isnot [string] -or $checks[0].check -cne ($Role + "-functional-regression")) { return ("engine report must have exactly the check " + $Role + "-functional-regression") }
    $counts = Get-ManifestValue $Report @("counts")
    if ($counts -isnot [System.Management.Automation.PSCustomObject]) { return "engine report has no test counts" }
    $passed = Get-ManifestValue $counts @("passed")
    if (-not (Test-Count $passed) -or $passed -le 0) { return "engine report has no passed test" }
    foreach ($property in $counts.PSObject.Properties) {
        if ($property.Name -ceq "passed") { continue }
        if ($EngineBlockingCounts -cnotcontains $property.Name -or -not (Test-Count $property.Value) -or $property.Value -ne 0) {
            return ("engine report counts " + $property.Name + " tests")
        }
    }
    if (Has-Property $Report "summary") {
        $summary = $Report.summary
        if ($summary -isnot [System.Management.Automation.PSCustomObject] -or
            (@($summary.PSObject.Properties.Name) -join ",") -cne "PASS" -or
            -not (Test-Count $summary.PASS) -or $summary.PASS -ne 1) { return "engine summary contradicts the role check" }
    }
    $skips = Get-ManifestValue $Report @("conditional_skips")
    if ($skips -isnot [array] -or $skips.Count -ne 0) { return "engine report has conditional skips" }
    if ($Role -ceq "admin") { return (Get-AdminShardsProblem $Report $passed) }
    if (Has-Property $Report "admin_shards") { return ("engine report of role " + $Role + " has admin_shards") }
    return $null
}

# $null when admin_shards of the merged Admin report lists the shards 1 to 6 in order, each of the commit, image index
# and architecture of the report, with its own test modules and every selected test passed, adding up to $Passed.
function Get-AdminShardsProblem($Report, $Passed) {
    $shards = Get-ManifestValue $Report @("admin_shards")
    if ($shards -isnot [array] -or $shards.Count -eq 0) { return "engine report has no admin_shards, not the merge of the six Admin shards" }
    if ($shards.Count -ne $AdminShards) { return ("engine report admin_shards does not list the " + $AdminShards + " Admin shards") }
    $hashes = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $total = 0
    for ($i = 0; $i -lt $AdminShards; $i++) {
        $entry = $shards[$i]
        $number = $i + 1
        if ($entry -isnot [System.Management.Automation.PSCustomObject]) { return ("engine report admin_shards entry " + $number + " is not an object") }
        $keys = [string[]]@($entry.PSObject.Properties | ForEach-Object { $_.Name })
        [Array]::Sort($keys, [StringComparer]::Ordinal)
        if (($keys -join ",") -cne ($AdminShardKeys -join ",")) { return ("engine report admin_shards entry " + $number + " does not have exactly the fields " + ($AdminShardKeys -join ", ")) }
        if (-not (Test-Count $entry.shard) -or $entry.shard -ne $number) { return "engine report admin_shards does not list the shards 1 to 6 once each in order" }
        foreach ($key in @("candidate_commit", "candidate_image", "architecture")) {
            if ($entry.$key -isnot [string] -or -not (Has-Property $Report $key) -or $entry.$key -cne $Report.$key) { return ("engine report Admin shard " + $number + " is of another candidate commit, image index or architecture") }
        }
        if (-not (Test-Count $entry.module_count) -or $entry.module_count -le 0 -or $entry.modules_sha256 -isnot [string] -or $entry.modules_sha256 -cnotmatch '\A[0-9a-f]{64}\z' -or -not $hashes.Add($entry.modules_sha256)) { return ("engine report Admin shard " + $number + " has no test modules of its own") }
        $counts = $entry.counts
        if ($entry.status -isnot [string] -or $entry.status -cne "PASS" -or $counts -isnot [System.Management.Automation.PSCustomObject]) { return ("engine report Admin shard " + $number + " did not pass every selected test") }
        $shardPassed = Get-ManifestValue $counts @("passed")
        if (-not (Test-Count $shardPassed) -or $shardPassed -le 0) { return ("engine report Admin shard " + $number + " did not pass every selected test") }
        foreach ($property in $counts.PSObject.Properties) {
            if ($property.Name -cne "passed" -and ($EngineBlockingCounts -cnotcontains $property.Name -or -not (Test-Count $property.Value) -or $property.Value -ne 0)) { return ("engine report Admin shard " + $number + " did not pass every selected test") }
        }
        $total += $shardPassed
    }
    if ($total -ne $Passed) { return "engine report passed tests differ from the sum of the Admin shards" }
    return $null
}

function Test-Scope($Scope, $Commit) {
    $steps = Get-ManifestValue $Scope @("steps")
    $sha = Get-ManifestValue $Scope @("candidate_commit")
    $mode = Get-ManifestValue $Scope @("mode")
    if ($steps -isnot [array] -or $sha -isnot [string] -or $sha -cne $Commit -or $mode -isnot [string] -or
        @($Scope.PSObject.Properties.Name).Count -ne 3) { return $false }
    $expected = if ($steps.Count) { "extended" } else { "standard" }
    $allowed = $ReceiptSteps + $OptionalInstalls + @("clients-full", "probe")
    $seen = @()
    foreach ($step in $steps) {
        if ($step -isnot [string] -or $allowed -cnotcontains $step -or $seen -ccontains $step) { return $false }
        $seen += $step
    }
    return $mode -ceq $expected
}

function Get-ClientSetProblem($Report, $Row, $Name, $Approved) {
    $set = Get-ManifestValue $Report @("check_set")
    $client = if ($Row -ceq "codex-cli-e2e") { "codex" } else { "claude" }
    if ($null -eq $set -or $set.name -isnot [string] -or $set.name -cne $Name -or
        $set.sha256 -isnot [string] -or $set.sha256 -cne $Approved.sha256 -or
        -not (Test-Count $set.count) -or $set.count -ne $Approved.checks.Count -or
        $Report.checks.Count -ne $set.count) { return "client check set differs from declared scope" }
    if ($Report.schema -cne "netops-acceptance-client/3" -or $Report.client_id -cne $client -or
        $Report.client_stub -isnot [bool] -or $Report.client_stub -or $Report.fault_injected -cne "none" -or
        $Report.candidate_image_ref -isnot [string] -or -not $Report.candidate_image_ref.EndsWith("@" + $Report.candidate_image)) {
        return "invalid client or image identity"
    }
    for ($i = 0; $i -lt $set.count; $i++) {
        if ($Report.checks[$i].check -cne $Approved.checks[$i]) { return "unexpected client check" }
    }
    return $null
}

function Test-Acceptance([string]$Dir, $Manifest, $Listed) {
    $version = Get-ManifestValue $Manifest @("version")
    $commit = Get-ManifestValue $Manifest @("source", "commit")
    $index = Get-ManifestValue $Manifest @("image", "index_digest")
    if (-not (Test-SupportedVersion $version) -or $commit -isnot [string] -or $commit -cnotmatch '^[0-9a-f]{40}\z' -or $index -isnot [string] -or $index -cnotmatch '^sha256:[0-9a-f]{64}\z') {
        Add-Row "acceptance" "FAIL" "the release manifest has no valid version, source.commit and image.index_digest to check the reports against"; return
    }
    $acceptanceName = "netops-" + $version + "-acceptance-manifest.json"
    if (-not $Listed.ContainsKey($acceptanceName)) { Add-Row "acceptance" "FAIL" ("missing signed " + $acceptanceName); return }
    $acceptance = Read-Json (Join-Path $Dir $acceptanceName)
    if ($acceptance.schema -isnot [string] -or $acceptance.candidate_commit -isnot [string] -or $acceptance.candidate_image -isnot [string] -or $acceptance.schema -cne "netops-acceptance-manifest/1" -or $acceptance.candidate_commit -cne $commit -or $acceptance.candidate_image -cne $index) {
        Add-Row "acceptance" "FAIL" "acceptance manifest is for another candidate or has an unknown schema"; return
    }
    if ($acceptance.reports -isnot [array]) { Add-Row "acceptance" "FAIL" "reports must be an array"; return }
    $declared = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
    foreach ($entry in $acceptance.reports) {
        if ($entry.row -isnot [string] -or $declared.ContainsKey($entry.row)) {
            Add-Row "acceptance" "FAIL" "invalid or duplicate acceptance row"; return
        }
        $declared.Add($entry.row, $entry)
    }
    $policy = Read-Json (Join-Path $SourceDir "release/acceptance-sets.json")
    $set = $policy.sets.($policy.release_types.$ReleaseType)
    $RequiredChecks = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
    $RequiredRows = @()
    foreach ($arch in $Arches) {
        foreach ($suite in $set.actions) {
            $RequiredRows += "actions-$arch-$suite"
            $RequiredChecks["actions-$arch-$suite"] = $policy.checks.$suite
        }
    }
    $RequiredChecks["code-review"] = $policy.checks.'code-review'
    $migration = $TransferRow
    $origin = Get-TransferSource $version
    if ($version -ceq $ArchiveVersion) {
        if ($commit -cne $origin.source.commit -or $index -cne $origin.image.index_digest -or
            $Manifest.image.name -cne $origin.image.name) {
            Add-Row "acceptance" "FAIL" "not the published 1.0.22 commit and image"; return
        }
        $migration = "blind-upgrade-amd64"
        $RequiredChecks[$migration] = @("upgrade-steps-from-docs", "health-ready", "version-is-candidate", "data-preserved", "token-preserved", "ca-preserved")
    }
    elseif ($declared.ContainsKey("blind-upgrade-amd64")) {
        Add-Row "acceptance" "FAIL" "old upgrade is not valid for transfer-amd64"
    }
    $scoped = [version]$version -ge [version]"1.0.24"
    $additional = @()
    $receipts = @()
    if ($scoped) {
        $scope = Get-ManifestValue $acceptance @("scope")
        if (-not (Test-Scope $scope $commit)) { Add-Row "acceptance" "FAIL" "invalid scope for this commit"; return }
        $additional = @($OptionalInstalls | Where-Object { $scope.steps -ccontains $_ })
        $InstallRows = @($set.rows | Where-Object { $_ -clike "blind-install-*" }) + $additional
        $receipts = @($ReceiptSteps | Where-Object { $scope.steps -ccontains $_ })
        foreach ($row in $receipts) { $RequiredChecks[$row] = @($row) }
        if ($scope.steps -ccontains "probe") {
            foreach ($arch in $Arches) {
                $additional += "probe-$arch"
                $RequiredChecks["probe-$arch"] = $ProbeChecks
            }
        }
        $setName = if ($scope.steps -ccontains "clients-full") { "netops-client-acceptance/1" } else { "netops-client-short/1" }
        $table = Read-Json (Join-Path $SourceDir "release/client-check-sets.json")
        $approved = Get-ManifestValue $table @("sets", $setName)
        if ($table.schema -cne "netops-client-check-sets/1" -or $null -eq $approved -or $approved.versions -cnotcontains $version) {
            Add-Row "acceptance" "FAIL" "client check set not approved for candidate"; return
        }
    }
    else {
        $InstallRows = @("blind-install-fedora-amd64", "blind-install-debian-amd64")
        if ($declared.ContainsKey("blind-install-debian-arm64")) { $InstallRows += "blind-install-debian-arm64" }
    }
    foreach ($row in $InstallRows) { $RequiredChecks[$row] = $BlindInstallChecks }
    $BlindRows = $InstallRows + @($migration)
    $ProtocolRows = @("code-review") + $BlindRows + $receipts
    $engines = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
    foreach ($role in $EngineRoles) { $engines["engine-amd64-$role"] = $role }
    foreach ($row in @($declared.Keys | Where-Object { $_ -is [string] -and $_ -cmatch '\A(actions-[a-z0-9]+-engine|engine-[a-z0-9]+)-(core|helper|auditor|admin)\z' -and -not $engines.ContainsKey($_) } | Sort-Object)) {
        Add-Row ("acceptance " + $row) "FAIL" ("engine row of another release scheme than netops " + $version)
    }
    if ($scoped) {
        $expected = $RequiredRows + $set.rows + $additional + $receipts
        foreach ($row in $declared.Keys) {
            if ($expected -cnotcontains $row) { Add-Row "acceptance" "FAIL" "report outside declared scope"; return }
        }
        foreach ($name in $Listed.Keys) {
            if ($name -cmatch '^acceptance-(.+)\.json\z' -and -not $declared.ContainsKey($Matches[1])) {
                Add-Row "acceptance" "FAIL" "unlisted acceptance report"; return
            }
        }
    }
    else {
        $expected = $RequiredRows + $InstallRows + @("code-review") + $ClientRows + @($migration) + @($engines.Keys | Sort-Object)
    }
    $attempts = @{}
    foreach ($row in $expected) {
        $label = "acceptance " + $row
        if ($scoped -and -not $declared.ContainsKey($row)) { Add-Row $label "FAIL" "missing scope report"; continue }
        if (-not $declared.ContainsKey($row)) { Add-Row $label "NOT RUN" "no report"; continue }
        $entry = $declared[$row]
        if ($entry.file -cne ("acceptance-" + $row + ".json") -or -not $Listed.ContainsKey($entry.file) -or $Listed[$entry.file] -cne $entry.sha256) {
            Add-Row $label "FAIL" "report file is not the signed one"; continue
        }
        try { $report = Read-Json (Join-Path $Dir $entry.file) }
        catch { Add-Row $label "FAIL" "unreadable report or conflicting JSON keys"; continue }
        $binding = Get-ManifestValue $report @("candidate_commit") -Exact
        if ($binding -isnot [string] -or -not $commit.Equals($binding)) { Add-Row $label "FAIL" "report is not for this commit"; continue }
        $binding = Get-ManifestValue $report @("candidate_image") -Exact
        if ($binding -isnot [string] -or -not $index.Equals($binding)) { Add-Row $label "FAIL" "report is not for this image index"; continue }
        if ($BlindRows -ccontains $row -and (-not (Has-Property $report "rehearsal" -Exact) -or $report.rehearsal -isnot [bool] -or $report.rehearsal)) { Add-Row $label "FAIL" "rehearsal report: rehearsal must be JSON false"; continue }
        if ($BlindRows -ccontains $row -and (-not (Has-Property $report "version" -Exact) -or $report.version -isnot [string] -or -not $report.version.Equals($version, [StringComparison]::Ordinal))) { Add-Row $label "FAIL" ("report does not name version " + $version); continue }
        if ($row -ceq "blind-upgrade-amd64" -and
            ($report.from_version -isnot [string] -or $report.from_version -cne "1.0.21" -or
             $report.from_image -isnot [string] -or $report.from_image -cne "ghcr.io/radek-cerny-soukr/netops@sha256:8126b4e40d9ca59705b6781f990812f1b824ab4d113df0e49fdebc35d3d8fc21")) {
            Add-Row $label "FAIL" "wrong upgrade origin in archived 1.0.22"; continue
        }
        $checks = Get-ManifestValue $report @("checks") -Exact
        if ($checks -isnot [array]) { Add-Row $label "FAIL" "report checks must be an array"; continue }
        if ($checks.Count -eq 0) { Add-Row $label "FAIL" "report has no checks"; continue }
        $names = New-Object System.Collections.Hashtable ([StringComparer]::Ordinal)
        $failed = @()
        $notRun = @()
        $invalidStatus = $false
        foreach ($check in $checks) {
            $name = Get-ManifestValue $check @("check") -Exact
            if ($name -is [string] -and $name.Length) { $names[$name] += 1 }
            $status = Get-ManifestValue $check @("status") -Exact
            if ($status -isnot [string] -or -not $ReportStatuses.Contains($status)) { $invalidStatus = $true; break }
            if ($status -ceq "FAIL") { $failed += $check }
            if ($status -ceq "NOT RUN") { $notRun += $check }
        }
        if ($invalidStatus) { Add-Row $label "FAIL" ("unknown status " + $status); continue }
        if ($scoped -and $row -cmatch '^probe-(amd64|arm64)$') {
            $arch = $Matches[1]
            if ($report.schema -cne "netops-acceptance-probe/1" -or $report.architecture -cne $arch -or
                $report.platform_digest -isnot [string] -or $report.platform_digest -cne $Manifest.image.platforms.$arch.digest -or
                $report.overall -cne "PASS") { Add-Row $label "FAIL" "invalid probe or platform digest"; continue }
            if ($arch -ceq "arm64") {
                $notRun = @($notRun | Where-Object { $_.check -cne "openssl-padlock-engine" -or
                    [string]::IsNullOrWhiteSpace((Get-ManifestValue $_ @("detail"))) })
            }
        }
        $required = @()
        if ($RequiredChecks.ContainsKey($row)) { $required = @($RequiredChecks[$row]) }
        $absent = @($required | Where-Object { $names[$_] -ne 1 })
        $engineProblem = $null
        if ($engines.ContainsKey($row)) { $engineProblem = Get-EngineReportProblem $report "amd64" $engines[$row] }
        $overall = Get-ManifestValue $report @("overall") -Exact
        $needsOverall = $ClientRows -ccontains $row -or $InstallRows -ccontains $row -or (Has-Property $report "overall" -Exact)
        if ($failed.Count -gt 0) { Add-Row $label "FAIL" ([string]$failed.Count + " of " + $checks.Count + " checks failed: " + $failed[0].check) }
        elseif ($absent.Count -gt 0) { Add-Row $label "FAIL" ("required check missing or repeated: " + $absent[0]) }
        elseif ($receipts -ccontains $row -and $checks.Count -ne 1) { Add-Row $label "FAIL" "invalid scope receipt" }
        elseif ($row -cne $TransferRow -and $BlindRows -ccontains $row -and $checks.Count -ne $required.Count) { Add-Row $label "FAIL" ("blind report must have exactly " + $required.Count + " checks") }
        elseif ($names.psbase.Count -ne $checks.Count) { Add-Row $label "FAIL" "invalid or repeated check name" }
        elseif ($ClientRows -ccontains $row -and $notRun.Count -gt 0) { Add-Row $label "FAIL" "required client checks not run" }
        elseif ($needsOverall -and ($overall -isnot [string] -or -not $overall.Equals("PASS"))) { Add-Row $label "FAIL" "overall is not PASS" }
        elseif ((Has-Property $report "status" -Exact) -and ($report.status -isnot [string] -or -not $report.status.Equals("PASS"))) { Add-Row $label "FAIL" "status is not PASS" }
        elseif ($null -ne $engineProblem) { Add-Row $label "FAIL" $engineProblem }
        elseif ($ProtocolRows -ccontains $row -and (-not (Has-Property $report "protocol_sha256" -Exact) -or $report.protocol_sha256 -isnot [string] -or $report.protocol_sha256 -cnotmatch '^[0-9a-f]{64}\z')) { Add-Row $label "FAIL" "no protocol SHA-256 (protocol_sha256)" }
        elseif ($notRun.Count -gt 0) {
            $why = ""
            if ((Has-Property $notRun[0] "detail") -and $notRun[0].detail -is [string]) { $why = ": " + $notRun[0].detail }
            Add-Row $label "NOT RUN" ([string]$notRun.Count + " of " + $checks.Count + " checks not run" + $why)
        }
        else {
            $problem = $null
            if ($row -ceq $TransferRow) { $problem = Get-TransferProblem $report $acceptance $origin $version }
            if ($InstallRows -ccontains $row) { $problem = Get-InstallProblem $report ($version -ceq $ArchiveVersion) $row $Manifest }
            if ($version -cne $ArchiveVersion -and $row -cmatch '\Aactions-(amd64|arm64)-(.+)\z') {
                $problem = Get-ActionsProblem $report $Matches[1] $Matches[2] $Manifest $attempts
            }
            if ($scoped -and $ClientRows -ccontains $row) { $problem = Get-ClientSetProblem $report $row $setName $approved }
            if ($null -ne $problem) { Add-Row $label "FAIL" $problem }
            else { Add-Row $label "PASS" ([string]$checks.Count + " checks") }
        }
    }
}

$Snapshot = Join-Path ([IO.Path]::GetTempPath()) ("netops-sign-" + [guid]::NewGuid().ToString())
New-SnapshotDir $Snapshot
try {
    $OriginalDir = (Resolve-Path -LiteralPath $CandidateDir).Path
    if (-not (Test-CandidateDir $OriginalDir) -or -not (Copy-Snapshot $OriginalDir $Snapshot)) {
        $script:Rows | Format-Table Area, Status, Detail -AutoSize -Wrap | Out-String -Width 220 | Write-Host
        Write-Host "OVERALL: FAIL"
        Write-Host "Signing refused: every row must be PASS."
        exit 1
    }
    $CandidateDir = $Snapshot
    $manifest = $null
    $version = $null
    $sumsPath = $null
    $listed = $null
    $manifestFiles = @(Get-ChildItem -LiteralPath $CandidateDir -Filter "netops-*-manifest.json" -File | Where-Object { $_.Name -notlike "*-acceptance-manifest.json" })
    if ($manifestFiles.Count -ne 1) { Add-Row "manifest" "FAIL" "expected exactly one release manifest netops-X.Y.Z-manifest.json in the candidate directory" }
    else {
        $readable = $true
        try { $manifest = Read-Json $manifestFiles[0].FullName }
        catch { $readable = $false; Add-Row "manifest" "FAIL" ("the release manifest is not readable JSON: " + $_.Exception.Message) }
        if ($readable) {
            $manifestVersion = Get-ManifestValue $manifest @("version")
            if ($manifestVersion -isnot [string] -or $manifestVersion -cnotmatch '^[0-9]+\.[0-9]+\.[0-9]+\z') { Add-Row "manifest" "FAIL" "the release manifest has no valid version" }
            elseif (-not (Test-SupportedVersion $manifestVersion)) { Add-Row "manifest" "FAIL" (Get-UnsupportedVersionReason $manifestVersion) }
            else { $version = $manifestVersion }
        }
    }
    if ($null -ne $version) {
        $sumsName = "netops-" + $version + "-SHA256SUMS"
        if (Test-Path -LiteralPath (Join-Path $CandidateDir $sumsName) -PathType Leaf) {
            $sumsPath = Join-Path $CandidateDir $sumsName
            try { $listed = Read-Sums $CandidateDir $sumsPath }
            catch { $listed = $null; Add-Row "checksums" "FAIL" ("check stopped: " + $_.Exception.Message) }
        }
        else { Add-Row "checksums" "FAIL" ("missing " + $sumsName) }
    }
    else { Add-Row "checksums" "FAIL" "not checked: the release manifest has no valid supported version" }
    if ($null -cne $listed) {
        Invoke-Area "manifest" { [void](Test-Manifest $manifest $listed $manifestFiles[0].Name) }
        Invoke-Area "pinned image" { Test-PinnedEnv $CandidateDir $manifest $listed }
        Invoke-Area "registry" { Test-Registry $manifest }
        Invoke-Area "vulnerabilities" { Test-Vulnerabilities $CandidateDir $manifest $listed }
        Invoke-Area "acceptance" { Test-Acceptance $CandidateDir $manifest $listed }
    }
    else {
        # Nothing of the candidate is verified: no further file is read and nothing is reported as checked.
        $why = "not checked: no verified checksum list"
        if (@($script:Rows | Where-Object { $_.Area -ceq "manifest" }).Count -eq 0) { Add-Row "manifest" "FAIL" $why }
        foreach ($area in @("pinned image", "registry", "vulnerabilities amd64", "vulnerabilities arm64", "acceptance")) { Add-Row $area "FAIL" $why }
    }
    if ($null -ne $version) { Invoke-Area "release documentation" { Test-ReleaseDocs $SourceDir $version } }
    else { Add-Row "release documentation" "FAIL" "not checked: the release manifest has no valid supported version" }

    $script:Rows | Format-Table Area, Status, Detail -AutoSize -Wrap | Out-String -Width 220 | Write-Host
    $failed = @($script:Rows | Where-Object { $_.Status -ceq "FAIL" -or @("PASS", "NOT RUN") -cnotcontains $_.Status })
    $notRun = @($script:Rows | Where-Object { $_.Status -ceq "NOT RUN" })
    $overall = "PASS"
    if ($failed.Count -gt 0 -or $script:Rows.Count -eq 0) { $overall = "FAIL" } elseif ($notRun.Count -gt 0) { $overall = "NOT RUN" }
    if ($null -eq $sumsPath) { $overall = "FAIL"; Write-Host "OVERALL: FAIL" }
    else { Write-Host ("OVERALL: " + $overall + "   checksum list SHA-256 " + (Get-FileSha256 $sumsPath)) }
    if ($overall -ne "PASS") { Write-Host "Signing refused: every row must be PASS."; exit 1 }
    if (-not $CheckOnly) {
        Write-Host "Use -CheckOnly. Only the release workflow signs the checksum list."
        exit 1
    }
    exit 0
}
finally { Remove-Item -LiteralPath $Snapshot -Recurse -Force }
