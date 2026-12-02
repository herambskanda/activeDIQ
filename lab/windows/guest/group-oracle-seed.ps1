# T-1533: seed OU=GroupOracle (+ a reduced standard-tier filler, OU=GroupFiller) on the Windows lab DC.
# Mirrors the oracle block of lab/seed/generate.py (T-1070). Deterministic: every name and membership is a pure
# function of an index. Idempotent: existing objects are skipped, memberships are re-added only when missing.
# $Mode (prepended by the driver): 'seed' | 'remove'. Runs on dc1 under the dc1 lock. Prints OBS|/NOTE| lines only.
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$nc      = (Get-ADDomain).DistinguishedName
$managed = "OU=Managed,$nc"
$orOU    = "OU=GroupOracle,$managed"
$fiOU    = "OU=GroupFiller,$managed"
$fspSid  = 'S-1-5-21-1111111111-2222222222-3333333333-1105'   # a domain this forest does not know: stays unresolved
function Obs($s) { Write-Output ("OBS|" + $s) }

if ($Mode -eq 'remove') {
    foreach ($ou in @($orOU, $fiOU)) {
        if (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$ou'" -ErrorAction SilentlyContinue) {
            Set-ADObject -Identity $ou -ProtectedFromAccidentalDeletion $false
            Remove-ADOrganizationalUnit -Identity $ou -Recursive -Confirm:$false
            Obs "removed $ou"
        }
    }
    foreach ($sidStr in @($fspSid, 'S-1-5-11', 'S-1-5-9')) {   # the FSP objects only this seed made (S-1-5-4 only if no group still holds it)
        $f = Get-ADObject -Filter "objectClass -eq 'foreignSecurityPrincipal' -and name -eq '$sidStr'" -SearchBase "CN=ForeignSecurityPrincipals,$nc" -Properties memberOf -ErrorAction SilentlyContinue
        if ($f -and -not $f.memberOf) { Remove-ADObject -Identity $f -Confirm:$false; Obs "removed FSP $sidStr" }
    }
    return
}

function Ensure-OU($name, $parent) {
    $dn = "OU=$name,$parent"
    if (-not (Get-ADOrganizationalUnit -Filter "DistinguishedName -eq '$dn'" -ErrorAction SilentlyContinue)) {
        New-ADOrganizationalUnit -Name $name -Path $parent -ProtectedFromAccidentalDeletion $false
    }
    $dn
}
$null = Ensure-OU 'GroupOracle' $managed
$null = Ensure-OU 'GroupFiller' $managed

# ---- principals (System.DirectoryServices: ~100x faster than New-AD* for thousands of objects) -----------------
$parent = [ADSI]("LDAP://$fiOU")
$have = @{}
Get-ADObject -SearchBase $fiOU -LDAPFilter '(|(objectClass=user)(objectClass=computer))' -Properties sAMAccountName |
    ForEach-Object { $have[$_.sAMAccountName] = $true }
$rng = New-Object System.Random 1533       # passwords only; never printed, never reused
function New-Pw { -join (1..24 | ForEach-Object { 'abcdefghjkmnpqrstuvwxyzABCDEFGHJKLMNPQRSTUVWXYZ23456789!#%'[$rng.Next(0, 57)] }) + 'aA1!' }
$nUsers, $nComps, $nLive = 1500, 4500, 50
$created = 0
for ($i = 1; $i -le $nUsers; $i++) {
    $sam = 'go-u{0:D4}' -f $i
    if ($have.ContainsKey($sam)) { continue }
    $e = $parent.Children.Add("CN=$sam", 'user')
    $e.Properties['sAMAccountName'].Value = $sam
    $e.Properties['userPrincipalName'].Value = "$sam@" + (Get-ADDomain).DNSRoot
    $e.Properties['userAccountControl'].Value = 514          # disabled; no password needed
    $e.CommitChanges()
    if ($i -le $nLive) {                                     # live users: password then enable
        $e.Invoke('SetPassword', (New-Pw))
        $e.Properties['userAccountControl'].Value = 512
        $e.CommitChanges()
    }
    $created++
}
for ($i = 1; $i -le $nComps; $i++) {
    $sam = 'GOC{0:D4}$' -f $i
    if ($have.ContainsKey($sam)) { continue }
    $e = $parent.Children.Add(('CN=GOC{0:D4}' -f $i), 'computer')
    $e.Properties['sAMAccountName'].Value = $sam
    $e.Properties['userAccountControl'].Value = 4096
    $e.CommitChanges()
    $created++
}
Obs "principals created this run: $created"

$userDn = @{}; $compDn = @{}
Get-ADObject -SearchBase $fiOU -LDAPFilter '(|(objectClass=user)(objectClass=computer))' -Properties sAMAccountName |
    ForEach-Object { if ($_.ObjectClass -eq 'computer') { $compDn[$_.sAMAccountName] = $_.DistinguishedName } else { $userDn[$_.sAMAccountName] = $_.DistinguishedName } }
function U($i) { $userDn['go-u{0:D4}' -f $i] }
function C($i) { $compDn['GOC{0:D4}$' -f $i] }

# ---- groups -------------------------------------------------------------------------------------------------
# The ring (Top/Mid/Low) is domain-local on Windows: AD only accepts a well-known FSP (S-1-5-11) as a member of a
# domain-local group, never of a universal one, and an FSP for an unknown domain is refused outright. Samba's ring is
# universal (it cannot hold an FSP at all).
$GSEC = -2147483646; $USEC = -2147483644; $GDIST = 2          # global security, DOMAIN-LOCAL security (kept in the USEC name: see below), global distribution
$groupDn = @{}
function Ensure-Group($name, $path, $type, $desc) {
    $g = Get-ADGroup -Filter "sAMAccountName -eq '$name'" -SearchBase $path -Properties groupType -ErrorAction SilentlyContinue
    if ($g -and $g.groupType -ne $type) { Remove-ADGroup -Identity $g -Confirm:$false; $g = $null }   # wrong type: recreate
    if (-not $g) {
        $scope = if ($type -eq $USEC) { 'DomainLocal' } else { 'Global' }
        $cat = if ($type -eq $GDIST) { 'Distribution' } else { 'Security' }
        $g = New-ADGroup -Name $name -SamAccountName $name -Path $path -GroupScope $scope -GroupCategory $cat -Description $desc -PassThru
    }
    $groupDn[$name] = $g.DistinguishedName
}
function Add-Members($group, $dns) {
    $cur = @{}
    (Get-ADGroup -Identity $groupDn[$group] -Properties member).member | ForEach-Object { $cur[$_] = $true }
    $todo = @($dns | Where-Object { $_ -and -not $cur.ContainsKey($_) })
    for ($o = 0; $o -lt $todo.Count; $o += 500) {
        Add-ADGroupMember -Identity $groupDn[$group] -Members $todo[$o..([Math]::Min($o + 499, $todo.Count - 1))]
    }
}
$oracle = @(
    @('GG-Oracle-Top', $USEC), @('GG-Oracle-Mid', $USEC), @('GG-Oracle-Low', $USEC),
    @('GG-Oracle-1501', $GSEC), @('GG-Oracle-6000', $GSEC), @('GG-Oracle-Primary', $GSEC), @('GG-Oracle-PrimaryOnly', $GSEC))
foreach ($g in $oracle) { Ensure-Group $g[0] $orOU $g[1] "T-1533 group-dataset oracle ($($g[0]))" }
Ensure-Group 'GG-Empty' $fiOU $GSEC 'T-1533 empty group'
for ($i = 1; $i -le 100; $i++) {
    Ensure-Group ('GG-Fill-{0:D3}' -f $i) $fiOU $(if ($i % 10 -eq 0) { $GDIST } else { $GSEC }) 'T-1533 filler'
}
# three levels and a cycle; two disabled users, a computer, a user reachable by two branches (generate.py oracle block)
Add-Members 'GG-Oracle-Top' @($groupDn['GG-Oracle-Mid'], (U 21), (U 22))
Add-Members 'GG-Oracle-Mid' @($groupDn['GG-Oracle-Low'], (U 51), (C 1))
Add-Members 'GG-Oracle-Low' @($groupDn['GG-Oracle-Top'], (U 22), (U 52))
$pool = @(1..$nUsers | ForEach-Object { U $_ }) + @(1..$nComps | ForEach-Object { C $_ })
Add-Members 'GG-Oracle-1501' $pool[0..1500]
Add-Members 'GG-Oracle-6000' $pool[0..5999]
# filler: 25 users each, rotating; every fifth security group nests its predecessor; distribution groups hold users only
for ($i = 1; $i -le 100; $i++) {
    $n = 'GG-Fill-{0:D3}' -f $i
    $m = @(0..24 | ForEach-Object { U ((($i * 13 + $_) % $nUsers) + 1) })
    if ($i % 5 -eq 0 -and $i % 10 -ne 0) { $m += $groupDn['GG-Fill-{0:D3}' -f ($i - 1)] }
    Add-Members $n $m
}
Obs "groups ensured: $($groupDn.Count)"

# ---- foreign security principal in GG-Oracle-Top (a SID of a domain this forest has no trust with) -------------
# AD creates the FSP itself when a SID is added to a group through <SID=...> binding; a SID of an unknown domain is
# refused, so the fallback is the well-known S-1-5-11 (Authenticated Users) or S-1-5-9, which AD also holds as an FSP.
$topEntry = [ADSI]("LDAP://" + $groupDn['GG-Oracle-Top'])
$fspUsed = $null
$topMembers = @((Get-ADGroup -Identity $groupDn['GG-Oracle-Top'] -Properties member).member)
foreach ($sidStr in @($fspSid, 'S-1-5-11', 'S-1-5-9')) {
    $already = $topMembers | Where-Object { $_ -like "CN=$sidStr,CN=ForeignSecurityPrincipals,*" }
    if ($already) { $fspUsed = $already; break }
    try {
        $fdn = "CN=$sidStr,CN=ForeignSecurityPrincipals,$nc"
        if (-not [ADSI]::Exists("LDAP://$fdn")) { $topEntry.Add("LDAP://<SID=$sidStr>") }   # AD creates the FSP
        if (-not ($topEntry.Properties['member'] -contains $fdn)) { $topEntry.Properties['member'].Add($fdn) | Out-Null; $topEntry.CommitChanges() }
        $fspUsed = $fdn; break
    }
    catch { Obs "FSP $sidStr refused: $($_.Exception.Message)" }
}
if (-not $fspUsed) { throw 'no foreign security principal could be created' }
Obs "FSP member: $fspUsed"

# ---- primary groups: join first, switch primaryGroupID (the directory then drops the member value) ----------------------
foreach ($p in @(@('GG-Oracle-Primary', 31), @('GG-Oracle-Primary', 32), @('GG-Oracle-PrimaryOnly', 33))) {
    $gdn = $groupDn[$p[0]]; $udn = U $p[1]
    $rid = (Get-ADGroup -Identity $gdn -Properties primaryGroupToken).primaryGroupToken
    if ((Get-ADUser -Identity $udn -Properties primaryGroupID).primaryGroupID -eq $rid) { continue }   # already switched: idempotent
    Add-Members $p[0] @($udn)
    Set-ADUser -Identity $udn -Replace @{ primaryGroupID = $rid }
    # as on Samba the directory drops the explicit member value for the new primary group; it cannot be re-added
}
foreach ($g in 'GG-Oracle-Primary', 'GG-Oracle-PrimaryOnly', 'GG-Oracle-Top') {
    $x = Get-ADGroup -Identity $groupDn[$g] -Properties member
    Obs ("$g member values: " + @($x.member).Count)
}
Obs "done"
