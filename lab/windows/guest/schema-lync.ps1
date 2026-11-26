# Lab-only schema extension: msRTCSIP-UserEnabled (T-2053, for T-2020). Idempotent. Runs on dc1 (the schema master) as a
# Schema Admins member; no Lync/Skype/Exchange install is needed or implied. It creates ONE attribute (Boolean,
# single-valued) and adds it to mayContain of `user`, so a user can carry TRUE/FALSE like a Lync-enabled account.
# A schema extension cannot be removed: rolling back to an older snapshot is the only undo (runbook windows-lab.md).
# The attributeID is a lab-only OID under Microsoft's documented self-assignment arc (1.2.840.113556.1.8000.2554),
# NOT the OID a real Lync/Skype schema uses [UNVERIFIED], so it cannot collide with a real Lync forest prep in the lab.
# Self-contained on purpose: it must work over WinRM without C:\lab\common.ps1.
Set-StrictMode -Version Latest
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$name = 'msRTCSIP-UserEnabled'
$oid  = '1.2.840.113556.1.8000.2554.99999.20531.1'   # lab-only, fixed so reruns and rebuilt labs agree
$schema = (Get-ADRootDSE).schemaNamingContext

$attr = Get-ADObject -SearchBase $schema -LDAPFilter "(lDAPDisplayName=$name)" -ErrorAction SilentlyContinue
if (-not $attr) {
  New-ADObject -Name $name -Type attributeSchema -Path $schema -OtherAttributes @{
    lDAPDisplayName = $name; attributeID = $oid; attributeSyntax = '2.5.5.8'; oMSyntax = 1
    isSingleValued = $true; searchFlags = 0; showInAdvancedViewOnly = $true
    adminDescription = 'Lab-only stand-in for the Lync/Skype user-enabled flag (T-2053)' }
  "created attribute $name"
} else { "attribute $name already present" }

# Make the schema cache pick up the new attribute before it is referenced.
$root = [ADSI]'LDAP://RootDSE'; $root.Put('schemaUpdateNow', 1); $root.SetInfo()

$user = Get-ADObject -SearchBase $schema -LDAPFilter '(lDAPDisplayName=user)' -Properties mayContain
if ($user.mayContain -notcontains $name) {
  Set-ADObject -Identity $user.DistinguishedName -Add @{ mayContain = $name }
  "added $name to user.mayContain"
} else { "user.mayContain already has $name" }
$root.Put('schemaUpdateNow', 1); $root.SetInfo()

# Prove it: attribute visible in the schema and settable TRUE then FALSE on a throwaway user, which is deleted again.
$a = Get-ADObject -SearchBase $schema -LDAPFilter "(lDAPDisplayName=$name)" -Properties attributeSyntax, isSingleValued
if (-not $a -or $a.attributeSyntax -ne '2.5.5.8') { throw "$name missing or wrong syntax after extension" }
$dom = (Get-ADDomain).DistinguishedName
$t = "t2053-$([guid]::NewGuid().ToString('N').Substring(0,8))"
$u = New-ADObject -Name $t -Type user -Path "CN=Users,$dom" -OtherAttributes @{ sAMAccountName = $t } -PassThru
try {
  foreach ($v in $true, $false) {
    Set-ADObject -Identity $u.DistinguishedName -Replace @{ $name = $v }
    $got = (Get-ADObject -Identity $u.DistinguishedName -Properties $name).$name
    if ($got -ne $v) { throw "set $v read back $got" }
    "user attribute $name = $got"
  }
} finally { Remove-ADObject -Identity $u.DistinguishedName -Confirm:$false }
'OK'
