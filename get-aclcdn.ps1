<#
.SYNOPSIS
  Read-only report of owner and ACEs on CN=CDP,CN=Public Key Services,CN=Services,
  <Configuration NC> and every object beneath it.
.EXAMPLE
  .\Get-CdpAclReport.ps1
  .\Get-CdpAclReport.ps1 -Server dc01.corp.example.com -OutputPath C:\Temp\cdp.csv
#>
[CmdletBinding()]
param(
    [string]$Server,
    [string]$OutputPath = ".\CDP_ACL_Report_$(Get-Date -Format yyyyMMdd_HHmm).csv"
)
$ErrorActionPreference = 'Stop'
$prefix = if ($Server) { "$Server/" } else { '' }

$rootDse  = [ADSI]"LDAP://${prefix}RootDSE"
$configNC = [string]$rootDse.configurationNamingContext
$schemaNC = [string]$rootDse.schemaNamingContext
$rootNC   = [string]$rootDse.rootDomainNamingContext
$forest   = ($rootNC -replace '^DC=', '') -replace ',DC=', '.'
$cdpDN    = "CN=CDP,CN=Public Key Services,CN=Services,$configNC"

function Find-AD {
    param([string]$Path, [string]$Filter, [string[]]$Props, [switch]$Security)
    $s = New-Object System.DirectoryServices.DirectorySearcher([ADSI]$Path, $Filter, $Props)
    $s.PageSize = 1000
    if ($Security) { $s.SecurityMasks = 'Dacl, Owner' }
    $s.FindAll()
}

# GUID -> name map (schema classes/attributes and extended rights)
$guidMap = @{}
Find-AD "LDAP://$prefix$schemaNC" '(schemaIDGUID=*)' 'lDAPDisplayName','schemaIDGUID' | ForEach-Object {
    $g = New-Object Guid(,[byte[]]$_.Properties['schemaidguid'][0])
    $guidMap["$g"] = [string]$_.Properties['ldapdisplayname'][0]
}
Find-AD "LDAP://${prefix}CN=Extended-Rights,$configNC" '(objectClass=controlAccessRight)' 'displayName','rightsGuid' | ForEach-Object {
    $guidMap[([string]$_.Properties['rightsguid'][0]).ToLower()] = [string]$_.Properties['displayname'][0]
}
function Resolve-Guid([Guid]$Guid) {
    if ($Guid -eq [Guid]::Empty) { return 'All' }
    if ($guidMap.ContainsKey("$Guid")) { return $guidMap["$Guid"] }
    "$Guid"
}

$trusteeCache = @{}
function Resolve-Trustee([System.Security.Principal.SecurityIdentifier]$Sid) {
    $key = $Sid.Value
    if ($trusteeCache.ContainsKey($key)) { return $trusteeCache[$key] }
    try { $name = $Sid.Translate([System.Security.Principal.NTAccount]).Value } catch { $name = $key }
    $type = 'Unresolved'
    if ($key -match '^S-1-(1-0|3-\d+|5-\d{1,2})$') { $type = 'Well-known' }
    else {
        try {
            $hit = Find-AD "GC://$forest" "(objectSid=$key)" 'objectClass' | Select-Object -First 1
            if ($hit) { $type = [string]($hit.Properties['objectclass'] | Select-Object -Last 1) }
            elseif ($key -like 'S-1-5-32-*') { $type = 'group' }
        } catch { Write-Warning "Type lookup failed for $key : $_" }
    }
    $trusteeCache[$key] = [pscustomobject]@{ Name = $name; Type = $type }
    $trusteeCache[$key]
}

# ---- Classification rules: adjust to your own standard ----
$expected = '^(S-1-5-18|S-1-5-9|S-1-5-32-544|S-1-5-21-.+-(512|519))$'
$broad    = '^(S-1-1-0|S-1-5-7|S-1-5-11|S-1-5-32-545|S-1-5-21-.+-(513|515))$'
$certPub  = '^S-1-5-21-.+-517$'
$watch    = 'GenericAll','WriteDacl','WriteOwner','GenericWrite','WriteProperty',
            'CreateChild','DeleteChild','Delete','DeleteTree'

function Get-Matched([System.DirectoryServices.ActiveDirectoryRights]$Rights) {
    if (($Rights -band 983551) -eq 983551) { return 'GenericAll' }
    $hits = foreach ($w in $watch) {
        $mask = [int][System.DirectoryServices.ActiveDirectoryRights]$w
        if (([int]$Rights -band $mask) -eq $mask) { $w }
    }
    $hits -join '; '
}

function Get-Class([string]$Sid, [string]$Matched, [string]$AceType) {
    if ($AceType -eq 'Deny' -or -not $Matched)          { return 'P5', 'Info' }
    if ($Sid -match $broad)                             { return 'P1', 'Remediate' }
    if ($Sid -match $expected)                          { return 'P4', 'Baseline' }
    if ($Sid -match $certPub)                           { return 'P3', 'Review' }
    if ($Matched -match 'GenericAll|WriteDacl|WriteOwner') { return 'P2', 'Investigate' }
    'P3', 'Review'
}

function Get-AppliesTo($Inheritance, [Guid]$InheritedType) {
    $what = if ($InheritedType -eq [Guid]::Empty) { 'objects' } else { "$(Resolve-Guid $InheritedType) objects" }
    switch ("$Inheritance") {
        'None'            { 'This object only' }
        'All'             { "This object and all descendant $what" }
        'Descendents'     { "All descendant $what" }
        'SelfAndChildren' { "This object and child $what" }
        'Children'        { "Child $what only" }
    }
}

function New-Row($Sid, $Rights, $Matched, $ObjectType, $Inheritance, $AppliesTo, $DN, $Class, $AceType) {
    $t = Resolve-Trustee $Sid
    $priority, $track = Get-Class $Sid.Value $Matched $AceType
    [pscustomobject][ordered]@{
        'Domain'           = $forest
        'Priority'         = $priority
        'Track'            = $track
        'Trustee'          = $t.Name
        'Trustee type'     = $t.Type
        'Matched'          = $Matched
        'Rights'           = $Rights
        'Object type'      = $ObjectType
        'Trustee Sid'      = $Sid.Value
        'Inheritance Type' = $Inheritance
        'Applies To'       = $AppliesTo
        'Target DN'        = $DN
        'Target class'     = $Class
    }
}

$objects = Find-AD "LDAP://$prefix$cdpDN" '(objectClass=*)' 'distinguishedName','objectClass','nTSecurityDescriptor' -Security
$sidType = [System.Security.Principal.SecurityIdentifier]

$report = foreach ($o in $objects) {
    $dn    = [string]$o.Properties['distinguishedname'][0]
    $class = [string]($o.Properties['objectclass'] | Select-Object -Last 1)
    if (-not $o.Properties['ntsecuritydescriptor'].Count) {
        Write-Warning "Cannot read security descriptor: $dn"
        continue
    }
    $sd = New-Object System.DirectoryServices.ActiveDirectorySecurity
    $sd.SetSecurityDescriptorBinaryForm([byte[]]$o.Properties['ntsecuritydescriptor'][0])

    # Owner can rewrite the DACL, so it is reported as its own row
    New-Row $sd.GetOwner($sidType) 'Owner' 'WriteDacl (owner)' 'All' 'None' 'This object only' $dn $class 'Allow'

    foreach ($ace in $sd.GetAccessRules($true, $true, $sidType)) {
        $rights = "$($ace.ActiveDirectoryRights)"
        if ($ace.AccessControlType -eq 'Deny') { $rights = "DENY: $rights" }
        New-Row $ace.IdentityReference $rights (Get-Matched $ace.ActiveDirectoryRights) `
            (Resolve-Guid $ace.ObjectType) "$($ace.InheritanceType)" `
            (Get-AppliesTo $ace.InheritanceType $ace.InheritedObjectType) `
            $dn $class "$($ace.AccessControlType)"
    }
}

$report = $report | Sort-Object Priority, 'Target DN', Trustee
$report | Export-Csv -Path $OutputPath -NoTypeInformation -Encoding UTF8
$report | Group-Object Priority, Track | Sort-Object Name | Format-Table Name, Count -AutoSize
Write-Host "$(@($report).Count) rows from $(@($objects).Count) objects written to $OutputPath"
