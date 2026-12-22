
#Requires -Modules ActiveDirectory

[CmdletBinding()]
param (
    [string]$Server,

    [string]$OutputPath = "C:\Temp\AD_CDP_ACL_Report.csv",

    [switch]$ExplicitOnly,

    [switch]$IncludeParentContainers
)

Import-Module ActiveDirectory -ErrorAction Stop

# ============================================================
# 1. Discover Active Directory configuration
# ============================================================

if (-not $Server) {
    $Server = (Get-ADDomainController -Discover -Writable).HostName
}

$RootDSE = Get-ADRootDSE -Server $Server
$Domain  = (Get-ADDomain -Server $Server).DNSRoot
$ConfigNC = $RootDSE.configurationNamingContext
$SchemaNC = $RootDSE.schemaNamingContext

$ServicesDN = "CN=Services,$ConfigNC"
$PKSDN = "CN=Public Key Services,$ServicesDN"
$CDPDN = "CN=CDP,$PKSDN"

Write-Host "Domain       : $Domain" -ForegroundColor Cyan
Write-Host "Server       : $Server" -ForegroundColor Cyan
Write-Host "Search Base  : $CDPDN" -ForegroundColor Cyan

# ============================================================
# 2. Build GUID lookup table
#    Resolves attributes, classes and extended rights
# ============================================================

Write-Host "Building GUID lookup table..." -ForegroundColor Yellow

$GuidMap = @{}

$GuidMap[[guid]::Empty.ToString()] = "All"

Get-ADObject `
    -Server $Server `
    -SearchBase $SchemaNC `
    -LDAPFilter "(schemaIDGUID=*)" `
    -Properties schemaIDGUID,lDAPDisplayName |
ForEach-Object {

    if ($_.schemaIDGUID) {

        $Guid = [guid]::new([byte[]]$_.schemaIDGUID)

        $GuidMap[$Guid.ToString()] = $_.lDAPDisplayName
    }
}

Get-ADObject `
    -Server $Server `
    -SearchBase "CN=Extended-Rights,$ConfigNC" `
    -LDAPFilter "(rightsGuid=*)" `
    -Properties rightsGuid,displayName |
ForEach-Object {

    if ($_.rightsGuid) {

        $Guid = [guid]$_.rightsGuid

        $GuidMap[$Guid.ToString()] = $_.displayName
    }
}

function Resolve-ADGuid {

    param ([guid]$Guid)

    if ($GuidMap.ContainsKey($Guid.ToString())) {
        return $GuidMap[$Guid.ToString()]
    }

    return $Guid.ToString()
}

# ============================================================
# 3. Resolve trustee name and object type
# ============================================================

$TrusteeCache = @{}

function Resolve-Trustee {

    param (
        [System.Security.Principal.SecurityIdentifier]$SID
    )

    $SidValue = $SID.Value

    if ($TrusteeCache.ContainsKey($SidValue)) {
        return $TrusteeCache[$SidValue]
    }

    $TrusteeName = $SidValue
    $TrusteeType = "Unresolved"

    try {
        $TrusteeName = $SID.Translate(
            [System.Security.Principal.NTAccount]
        ).Value
    }
    catch {
        # Preserve SID if name resolution fails
    }

    # Convert SID to LDAP binary search format

    $SidBytes = New-Object byte[] $SID.BinaryLength
    $SID.GetBinaryForm($SidBytes, 0)

    $LdapSID = ($SidBytes | ForEach-Object {
        '\{0:X2}' -f $_
    }) -join ''

    try {

        $ADObject = Get-ADObject `
            -Server $Server `
            -LDAPFilter "(objectSid=$LdapSID)" `
            -SearchBase $RootDSE.defaultNamingContext `
            -ErrorAction Stop |
            Select-Object -First 1

        if ($ADObject) {

            switch ($ADObject.ObjectClass) {

                "group"    { $TrusteeType = "Group" }
                "user"     { $TrusteeType = "User" }
                "computer" { $TrusteeType = "Computer" }

                "msDS-GroupManagedServiceAccount" {
                    $TrusteeType = "gMSA"
                }

                "msDS-ManagedServiceAccount" {
                    $TrusteeType = "MSA"
                }

                "foreignSecurityPrincipal" {
                    $TrusteeType = "Foreign Security Principal"
                }

                default {
                    $TrusteeType = $ADObject.ObjectClass
                }
            }
        }
        elseif ($SidValue -notlike "S-1-5-21-*" -and
                $TrusteeName -ne $SidValue) {

            $TrusteeType = "Well-known or System SID"
        }
        elseif ($TrusteeName -ne $SidValue) {

            $TrusteeType = "Resolved - Type Unknown"
        }
    }
    catch {
        # Continue if trustee lookup fails
    }

    $Result = [PSCustomObject]@{
        Name = $TrusteeName
        Type = $TrusteeType
        SID  = $SidValue
    }

    $TrusteeCache[$SidValue] = $Result

    return $Result
}

# ============================================================
# 4. Classify permissions
# ============================================================

function Get-PermissionClassification {

    param (
        [System.DirectoryServices.ActiveDirectoryRights]$Rights
    )

    $Matched = @()
    $Priority = "Low"
    $Track = "Read / Other"

    $RightsEnum = [System.DirectoryServices.ActiveDirectoryRights]

    if (($Rights -band $RightsEnum::GenericAll) -eq
        $RightsEnum::GenericAll) {

        $Matched += "GenericAll"
        $Priority = "Critical"
        $Track = "Full Control"
    }
    else {

        $PermissionNames = @(
            "WriteDacl"
            "WriteOwner"
            "GenericWrite"
            "WriteProperty"
            "CreateChild"
            "DeleteChild"
            "Delete"
            "DeleteTree"
            "ExtendedRight"
            "Self"
            "GenericRead"
            "ReadProperty"
            "ReadControl"
            "ListChildren"
            "ListObject"
            "AccessSystemSecurity"
            "Synchronize"
        )

        foreach ($Permission in $PermissionNames) {

            $Flag = [System.Enum]::Parse(
                $RightsEnum,
                $Permission
            )

            if (($Rights -band $Flag) -eq $Flag) {
                $Matched += $Permission
            }
        }

        if ($Matched -contains "WriteDacl" -or
            $Matched -contains "WriteOwner") {

            $Priority = "Critical"
            $Track = "Permission / Ownership Control"
        }
        elseif ($Matched -contains "GenericWrite" -or
                $Matched -contains "WriteProperty" -or
                $Matched -contains "CreateChild" -or
                $Matched -contains "DeleteChild" -or
                $Matched -contains "Delete" -or
                $Matched -contains "DeleteTree") {

            $Priority = "High"
            $Track = "Object Modification"
        }
        elseif ($Matched -contains "ExtendedRight" -or
                $Matched -contains "Self" -or
                $Matched -contains "AccessSystemSecurity") {

            $Priority = "Medium"
            $Track = "Special Permissions"
        }
    }

    if ($Matched.Count -eq 0) {
        $Matched = @($Rights.ToString())
    }

    return [PSCustomObject]@{
        Priority = $Priority
        Track    = $Track
        Matched  = ($Matched -join "; ")
    }
}

# ============================================================
# 5. Resolve inheritance scope
# ============================================================

function Get-AppliesTo {

    param ($ACE)

    $Scope = switch ($ACE.InheritanceType.ToString()) {

        "None" {
            "This object only"
        }

        "All" {
            "This object and all descendant objects"
        }

        "Descendents" {
            "All descendant objects"
        }

        "SelfAndChildren" {
            "This object and immediate child objects"
        }

        "Children" {
            "Immediate child objects only"
        }

        default {
            $ACE.InheritanceType.ToString()
        }
    }

    if ($ACE.InheritedObjectType -ne [guid]::Empty) {

        $InheritedClass = Resolve-ADGuid `
            -Guid $ACE.InheritedObjectType

        $Scope = "$Scope [Inherited class: $InheritedClass]"
    }

    return $Scope
}

# ============================================================
# 6. Enumerate CDP container and all descendants
# ============================================================

Write-Host "Enumerating CDP objects..." -ForegroundColor Yellow

$Objects = @(Get-ADObject `
    -Server $Server `
    -SearchBase $CDPDN `
    -SearchScope Subtree `
    -LDAPFilter "(objectClass=*)" `
    -Properties objectClass `
    -ErrorAction Stop)

# Optionally include the parent containers

if ($IncludeParentContainers) {

    foreach ($ParentDN in @($ConfigNC, $ServicesDN, $PKSDN)) {

        $Objects += Get-ADObject `
            -Server $Server `
            -Identity $ParentDN `
            -Properties objectClass `
            -ErrorAction Stop
    }
}

$Objects = @($Objects |
    Sort-Object DistinguishedName -Unique)

Write-Host "Objects found: $($Objects.Count)" `
    -ForegroundColor Green

# ============================================================
# 7. Read ACLs and generate report
# ============================================================

$FailedObjects = New-Object `
    'System.Collections.Generic.List[object]'

$Report = @(foreach ($Object in $Objects) {

    $DN = $Object.DistinguishedName

    Write-Host "Processing: $DN" -ForegroundColor Gray

    $Entry = $null

    try {

        # Bind directly to the selected domain controller

        $Entry = New-Object `
            System.DirectoryServices.DirectoryEntry(
                "LDAP://$Server/$DN"
            )

        # Request DACL only

        $Entry.Options.SecurityMasks = `
            [System.DirectoryServices.SecurityMasks]::Dacl

        $Entry.RefreshCache(
            @("nTSecurityDescriptor")
        )

        $ACL = $Entry.ObjectSecurity

        # Retrieve explicit and inherited ACEs as SIDs

        $ACEs = $ACL.GetAccessRules(
            $true,
            (-not $ExplicitOnly.IsPresent),
            [System.Security.Principal.SecurityIdentifier]
        )

        foreach ($ACE in $ACEs) {

            $Trustee = Resolve-Trustee `
                -SID $ACE.IdentityReference

            $Classification = Get-PermissionClassification `
                -Rights $ACE.ActiveDirectoryRights

            $ObjectType = Resolve-ADGuid `
                -Guid $ACE.ObjectType

            $AppliesTo = Get-AppliesTo -ACE $ACE

            [PSCustomObject][ordered]@{

                "Domain" = $Domain

                "Priority" = $Classification.Priority

                "Track" = $Classification.Track

                "Trustee" = $Trustee.Name

                "Trustee type" = $Trustee.Type

                "Matched" = $Classification.Matched

                "Rights" = $ACE.ActiveDirectoryRights.ToString()

                "Object type" = $ObjectType

                "Trustee Sid" = $Trustee.SID

                "Inheritance Type" = `
                    $ACE.InheritanceType.ToString()

                "Applies To" = $AppliesTo

                "Target DN" = $DN

                "Target class" = $Object.ObjectClass

                "Access Type" = `
                    $ACE.AccessControlType.ToString()

                "Is Inherited" = $ACE.IsInherited
            }
        }
    }
    catch {

        Write-Warning "Failed to read ACL: $DN"

        $FailedObjects.Add([PSCustomObject]@{
            "Target DN" = $DN
            "Error" = $_.Exception.Message
        })
    }
    finally {

        if ($Entry) {
            $Entry.Dispose()
        }
    }
})

# ============================================================
# 8. Export CSV report
# ============================================================

$OutputPath = [System.IO.Path]::GetFullPath($OutputPath)
$OutputFolder = Split-Path -Path $OutputPath -Parent

if (-not (Test-Path $OutputFolder)) {

    New-Item `
        -Path $OutputFolder `
        -ItemType Directory `
        -Force | Out-Null
}

$PriorityOrder = @{
    "Critical" = 1
    "High"     = 2
    "Medium"   = 3
    "Low"      = 4
}

$Report |
    Sort-Object `
        @{Expression = {$PriorityOrder[$_.Priority]}},
        "Target DN",
        "Trustee" |
    Export-Csv `
        -Path $OutputPath `
        -NoTypeInformation `
        -Encoding UTF8

# Export failed objects separately

if ($FailedObjects.Count -gt 0) {

    $ErrorPath = Join-Path $OutputFolder (
        [System.IO.Path]::GetFileNameWithoutExtension(
            $OutputPath
        ) + "_Errors.csv"
    )

    $FailedObjects |
        Export-Csv `
            -Path $ErrorPath `
            -NoTypeInformation `
            -Encoding UTF8

    Write-Warning "Some ACLs could not be read: $ErrorPath"
}

# ============================================================
# 9. Display report summary
# ============================================================

Write-Host ""
Write-Host "========== REPORT SUMMARY ==========" `
    -ForegroundColor Cyan

Write-Host "Domain           : $Domain"
Write-Host "Domain Controller: $Server"
Write-Host "Objects Found    : $($Objects.Count)"
Write-Host "Failed Objects   : $($FailedObjects.Count)"
Write-Host "Total ACEs       : $($Report.Count)"

Write-Host "Explicit ACEs    : $(@(
    $Report | Where-Object { -not $_.'Is Inherited' }
).Count)"

Write-Host "Inherited ACEs   : $(@(
    $Report | Where-Object { $_.'Is Inherited' }
).Count)"

Write-Host ""

$Report |
    Group-Object Priority |
    Select-Object Name,Count |
    Format-Table -AutoSize

Write-Host "Report saved to: $OutputPath" `
    -ForegroundColor Green
