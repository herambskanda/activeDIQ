# Account-state W rows (T-1135): LAB-PS-07, LAB-PS-08, LAB-PW-08, LAB-PW-09, LAB-PW-11, LAB-AX-03, LAB-AX-04.
# Runs ON the lab DC (dc1) over WinRM, under the dc1 lock, from lab/windows/bin/account-state-windows.
# Prints "OBS|<row>|<key>=<value>" lines (raw values) and "NOTE|..." lines. Every object it creates lives in one OU
# (T1135-<n>) or under the name prefix T1135-; everything is removed and every domain value restored in `finally`.
# No password is printed: user passwords are random, generated here, and never leave this process.
$ErrorActionPreference = 'Stop'
Import-Module ActiveDirectory
$rid = -join ((48..57 + 97..102) | Get-Random -Count 6 | ForEach-Object { [char]$_ })
$dom = Get-ADDomain
$domDN = $dom.DistinguishedName
$ouName = "T1135-$rid"
$ouDN = "OU=$ouName,$domDN"
function Obs($row, $k, $v) { Write-Output ("OBS|{0}|{1}={2}" -f $row, $k, $v) }
function Note($t) { Write-Output ("NOTE|$t") }
function NewPw { -join ((48..57 + 65..90 + 97..122) | Get-Random -Count 24 | ForEach-Object { [char]$_ }) + 'aA1!' }
function MkUser($sam) {
    $pw = NewPw
    New-ADUser -Name $sam -SamAccountName $sam -Path $ouDN -AccountPassword (ConvertTo-SecureString $pw -AsPlainText -Force) -Enabled $true
    return @{ sam = $sam; pw = $pw }
}
function Oracle($sam) {
    $u = Get-ADUser -Identity $sam -Properties 'msDS-User-Account-Control-Computed', 'msDS-UserPasswordExpiryTimeComputed', 'msDS-ResultantPSO', 'pwdLastSet', 'accountExpires', 'userAccountControl'
    @{ computed = [int]$u.'msDS-User-Account-Control-Computed'; expiry = [int64]$u.'msDS-UserPasswordExpiryTimeComputed'; pso = $u.'msDS-ResultantPSO'
       pwdLastSet = [int64]$u.pwdLastSet; accountExpires = [int64]$u.accountExpires; uac = [int]$u.userAccountControl }
}
function RawDomain($attr) { [int64](Get-ADObject -Identity $domDN -Properties $attr).$attr }
function PsoCreate($name, $prec, $maxAge) {
    New-ADFineGrainedPasswordPolicy -Name $name -Precedence $prec -ComplexityEnabled $false -LockoutDuration '00:30:00' -LockoutObservationWindow '00:30:00' `
        -LockoutThreshold 0 -MaxPasswordAge $maxAge -MinPasswordAge '0.00:00:00' -MinPasswordLength 1 -PasswordHistoryCount 0 -ReversibleEncryptionEnabled $false
}

$orig = @{ maxPwdAge = RawDomain 'maxPwdAge' }
$origSc = (Get-ADObject -Identity $domDN -Properties 'msDS-ExpirePasswordsOnSmartCardOnlyAccounts').'msDS-ExpirePasswordsOnSmartCardOnlyAccounts'
$createdPsos = New-Object System.Collections.ArrayList
try {
    Note ("dc1 {0}; domain mode {1}; forest mode {2}; {3}" -f $env:COMPUTERNAME, $dom.DomainMode, (Get-ADForest).ForestMode, [Environment]::OSVersion.VersionString)
    Obs 'domain' 'maxPwdAge_raw' $orig.maxPwdAge
    Obs 'domain' 'lockoutDuration_raw' (RawDomain 'lockoutDuration')
    Obs 'domain' 'lockoutThreshold' (Get-ADObject -Identity $domDN -Properties lockoutThreshold).lockoutThreshold
    Obs 'domain' 'ExpirePasswordsOnSmartCardOnlyAccounts_original' $origSc
    New-ADOrganizationalUnit -Name $ouName -Path $domDN -ProtectedFromAccidentalDeletion $false

    # ---- LAB-PS-07: equal precedence, tie broken by objectGUID: which order does Windows use? ---------------------
    $u7 = MkUser 't1135-ps07'
    $g7 = New-ADGroup -Name 't1135-ps07-g' -SamAccountName 't1135-ps07-g' -GroupScope Global -GroupCategory Security -Path $ouDN -PassThru
    Add-ADGroupMember -Identity $g7 -Members 't1135-ps07'
    $names = @(); $guids = @{}; $differ = $false
    for ($n = 1; $n -le 40 -and -not $differ; $n++) {
        $nm = 'T1135-P7-{0:d2}' -f $n
        PsoCreate $nm 500 ('{0}.00:00:00' -f (30 + $n)) | Out-Null
        [void]$createdPsos.Add($nm)
        Add-ADFineGrainedPasswordPolicySubject -Identity $nm -Subjects $g7
        $guids[$nm] = (Get-ADFineGrainedPasswordPolicy -Identity $nm).ObjectGUID
        $names += $nm
        $byText = $names | Sort-Object { $guids[$_].ToString() } | Select-Object -First 1
        $byWire = $names | Sort-Object { ($guids[$_].ToByteArray() | ForEach-Object { $_.ToString('x2') }) -join '' } | Select-Object -First 1
        if ($byText -ne $byWire) { $differ = $true }
    }
    $o = Oracle 't1135-ps07'
    $winner = ($o.pso -split ',')[0] -replace '^CN=', ''
    Obs 'LAB-PS-07' 'psos_created' $names.Count
    Obs 'LAB-PS-07' 'text_and_wire_order_differ' $differ
    Obs 'LAB-PS-07' 'min_by_guid_text_order' ("{0} {1}" -f $byText, $guids[$byText])
    Obs 'LAB-PS-07' 'min_by_guid_wire_bytes' ("{0} {1}" -f $byWire, $guids[$byWire])
    Obs 'LAB-PS-07' 'msDS-ResultantPSO_winner' ("{0} {1}" -f $winner, $guids[$winner])
    $cmd = Get-ADUserResultantPasswordPolicy -Identity 't1135-ps07'
    Obs 'LAB-PS-07' 'Get-ADUserResultantPasswordPolicy' $cmd.Name
    if ($differ) { Obs 'LAB-PS-07' 'verdict' $(if ($winner -eq $byWire) { 'WINDOWS=WIRE_BYTES' } elseif ($winner -eq $byText) { 'WINDOWS=TEXT_ORDER' } else { 'NEITHER (other ordering)' }) }
    else { Obs 'LAB-PS-07' 'verdict' 'INCONCLUSIVE (no discriminating set built)' }

    # ---- LAB-PS-08: the group scope/type a PSO link honours -----------------------------------------------------
    PsoCreate 'T1135-P8' 100 '30.00:00:00' | Out-Null
    [void]$createdPsos.Add('T1135-P8')
    foreach ($c in @(@('a', 'DomainLocal', 'Security'), @('b', 'Universal', 'Security'), @('c', 'Global', 'Distribution'), @('d', 'Global', 'Security'))) {
        $sam = "t1135-ps08$($c[0])"
        MkUser $sam | Out-Null
        $g = New-ADGroup -Name "$sam-g" -SamAccountName "$sam-g" -GroupScope $c[1] -GroupCategory $c[2] -Path $ouDN -PassThru
        Add-ADGroupMember -Identity $g -Members $sam
        $err = ''
        try { Add-ADFineGrainedPasswordPolicySubject -Identity 'T1135-P8' -Subjects $g } catch { $err = $_.Exception.Message }
        $o = Oracle $sam
        Obs 'LAB-PS-08' ("{0}-{1}" -f $c[1], $c[2]) ("link_error='{0}' resultant_pso='{1}' applies={2}" -f $err, $o.pso, [bool]($o.pso -like '*T1135-P8*'))
        if (-not $err) { Remove-ADFineGrainedPasswordPolicySubject -Identity 'T1135-P8' -Subjects $g -Confirm:$false }
    }

    # ---- LAB-PW-08: smartcard-required at functional level 2016+ with msDS-ExpirePasswordsOnSmartCardOnlyAccounts --
    $u8 = MkUser 't1135-pw08'
    Set-ADUser -Identity 't1135-pw08' -SmartcardLogonRequired $true
    foreach ($v in @($null, $false, $true)) {
        if ($v -eq $null) { $label = 'attribute_as_found(' + $origSc + ')' }
        else { Set-ADObject -Identity $domDN -Replace @{ 'msDS-ExpirePasswordsOnSmartCardOnlyAccounts' = $v }; $label = "attribute_$v" }
        $o = Oracle 't1135-pw08'
        Obs 'LAB-PW-08' $label ("PE_bit={0} computed=0x{1:x} expiry_raw={2} pwdLastSet_raw={3} uac=0x{4:x}" -f [bool]($o.computed -band 0x800000), $o.computed, $o.expiry, $o.pwdLastSet, $o.uac)
    }
    if ($origSc -ne $null) { Set-ADObject -Identity $domDN -Replace @{ 'msDS-ExpirePasswordsOnSmartCardOnlyAccounts' = $origSc } }
    else { Set-ADObject -Identity $domDN -Clear 'msDS-ExpirePasswordsOnSmartCardOnlyAccounts' }

    # ---- LAB-PW-09 / LAB-PW-11: stored 0 for maxPwdAge; what each tool stores for "never" -----------------------------
    $u9 = MkUser 't1135-pw09'
    $base = Oracle 't1135-pw09'
    Obs 'LAB-PW-09' 'baseline' ("expiry_raw={0} pwdLastSet_raw={1} PE_bit={2}" -f $base.expiry, $base.pwdLastSet, [bool]($base.computed -band 0x800000))
    $err = ''
    try { Set-ADObject -Identity $domDN -Replace @{ maxPwdAge = [int64]0 } } catch { $err = $_.Exception.Message }
    $stored = RawDomain 'maxPwdAge'
    $o = Oracle 't1135-pw09'
    Obs 'LAB-PW-09' 'ldap_write_of_0' ("error='{0}' stored_raw={1}" -f $err, $stored)
    Obs 'LAB-PW-09' 'oracle_with_stored_value' ("stored_raw={0} expiry_raw={1} PE_bit={2} computed=0x{3:x}" -f $stored, $o.expiry, [bool]($o.computed -band 0x800000), $o.computed)
    Set-ADObject -Identity $domDN -Replace @{ maxPwdAge = $orig.maxPwdAge }
    Obs 'LAB-PW-09' 'restored_raw' (RawDomain 'maxPwdAge')

    # PW-11: per tool
    $err = ''
    try { Set-ADDefaultDomainPasswordPolicy -Identity $dom.DNSRoot -MaxPasswordAge ([TimeSpan]::Zero) } catch { $err = $_.Exception.Message }
    Obs 'LAB-PW-11' 'Set-ADDefaultDomainPasswordPolicy -MaxPasswordAge 0' ("error='{0}' stored_raw={1}" -f $err, (RawDomain 'maxPwdAge'))
    Set-ADObject -Identity $domDN -Replace @{ maxPwdAge = $orig.maxPwdAge }
    $err = ''
    try { PsoCreate 'T1135-P11' 200 ([TimeSpan]::Zero) | Out-Null; [void]$createdPsos.Add('T1135-P11') } catch { $err = $_.Exception.Message }
    $raw = ''
    if (-not $err) { $raw = [int64](Get-ADObject -Identity "CN=T1135-P11,CN=Password Settings Container,CN=System,$domDN" -Properties 'msDS-MaximumPasswordAge').'msDS-MaximumPasswordAge' }
    Obs 'LAB-PW-11' 'New-ADFineGrainedPasswordPolicy -MaxPasswordAge 0' ("error='{0}' stored_raw={1}" -f $err, $raw)
    $err = ''
    try { Set-ADFineGrainedPasswordPolicy -Identity 'T1135-P8' -MaxPasswordAge ([TimeSpan]::Zero) } catch { $err = $_.Exception.Message }
    $raw = [int64](Get-ADObject -Identity "CN=T1135-P8,CN=Password Settings Container,CN=System,$domDN" -Properties 'msDS-MaximumPasswordAge').'msDS-MaximumPasswordAge'
    Obs 'LAB-PW-11' 'Set-ADFineGrainedPasswordPolicy -MaxPasswordAge 0' ("error='{0}' stored_raw={1}" -f $err, $raw)
    # GPO account-policy processing writes the SAM through scecli; secedit applies the same security-template value ("0 days")
    $inf = Join-Path $env:TEMP "t1135-$rid.inf"; $sdb = Join-Path $env:TEMP "t1135-$rid.sdb"
    "[Unicode]`r`nUnicode=yes`r`n[System Access]`r`nMaximumPasswordAge = 0`r`n[Version]`r`nsignature=`"`$CHICAGO`$`"`r`nRevision=1`r`n" | Set-Content -Path $inf -Encoding Unicode
    $out = (& secedit.exe /configure /db $sdb /cfg $inf /areas SECURITYPOLICY /quiet 2>&1 | Out-String).Trim()
    Obs 'LAB-PW-11' 'security template MaximumPasswordAge=0 (secedit; GPO "0 days" path)' ("secedit_output='{0}' stored_raw={1}" -f $out, (RawDomain 'maxPwdAge'))
    Set-ADObject -Identity $domDN -Replace @{ maxPwdAge = $orig.maxPwdAge }
    Remove-Item $inf, $sdb -ErrorAction SilentlyContinue
    Note 'LAB-PW-11: ADAC "Domain password policy" and an interactive GPO editor were NOT driven (GUI); they are not measured here.'

    # ---- LAB-AX-03: accountExpires one second either side of now; the authentication result --------------------------
    Add-Type -AssemblyName System.DirectoryServices.Protocols
    function BindAs($sam, $pw) {
        # simple bind over LDAPS with the default certificate verification (the DC's cert chains to the machine store):
        # Negotiate to the local host fails with a local SSPI error (code 82) before the server sees the account, and
        # a simple bind on 389 is refused by the lab's signing policy; neither proves anything about accountExpires.
        $id = New-Object System.DirectoryServices.Protocols.LdapDirectoryIdentifier($dom.PDCEmulator, 636)
        $cn = New-Object System.DirectoryServices.Protocols.LdapConnection($id, (New-Object System.Net.NetworkCredential("$sam@$($dom.DNSRoot)", $pw)), 'Basic')
        $cn.SessionOptions.ProtocolVersion = 3
        $cn.SessionOptions.SecureSocketLayer = $true
        try { $cn.Bind(); 'bind OK' } catch { "bind FAILED: {0} | {1} | code={2} | server='{3}'" -f $_.Exception.GetType().Name, $_.Exception.Message, $_.Exception.InnerException.ErrorCode, $_.Exception.InnerException.ServerErrorMessage } finally { $cn.Dispose() }
    }
    function FileTimeIn($offsetSeconds) { [DateTime]::UtcNow.AddSeconds($offsetSeconds).ToFileTimeUtc() }
    $u3 = MkUser 't1135-ax03'
    Set-ADObject -Identity (Get-ADUser 't1135-ax03').DistinguishedName -Replace @{ accountExpires = [int64](FileTimeIn 10) }
    Obs 'LAB-AX-03' 'accountExpires=now+10s' (BindAs 't1135-ax03' $u3.pw)
    Set-ADObject -Identity (Get-ADUser 't1135-ax03').DistinguishedName -Replace @{ accountExpires = [int64](FileTimeIn -1) }
    Obs 'LAB-AX-03' 'accountExpires=now-1s' (BindAs 't1135-ax03' $u3.pw)
    Obs 'LAB-AX-03' 'raw_accountExpires' (Oracle 't1135-ax03').accountExpires

    # ---- LAB-AX-04: what the tools store for "end of <date>" -------------------------------------------------------
    $u4 = MkUser 't1135-ax04'
    $d = [DateTime]::Parse('2027-01-15 00:00:00')
    Set-ADAccountExpiration -Identity 't1135-ax04' -DateTime $d
    $raw = (Oracle 't1135-ax04').accountExpires
    Obs 'LAB-AX-04' 'Set-ADAccountExpiration -DateTime 2027-01-15 (local midnight)' ("raw={0} as_local={1:o} as_utc={2:o}" -f $raw, [DateTime]::FromFileTime($raw), [DateTime]::FromFileTimeUtc($raw))
    $u = [ADSI]("LDAP://" + (Get-ADUser 't1135-ax04').DistinguishedName)
    $u.AccountExpirationDate = [DateTime]::Parse('2027-01-20')
    $u.SetInfo()
    $raw2 = (Oracle 't1135-ax04').accountExpires
    Obs 'LAB-AX-04' 'ADSI IADsUser.AccountExpirationDate = 2027-01-20' ("raw={0} as_local={1:o}" -f $raw2, [DateTime]::FromFileTime($raw2))
    Obs 'LAB-AX-04' 'local_time_zone' ([TimeZoneInfo]::Local.Id)
    Note 'LAB-AX-04: the ADUC dialog "End of <date>" was NOT driven (GUI); the stored value ADUC writes is not measured here.'
}
finally {
    Set-ADObject -Identity $domDN -Replace @{ maxPwdAge = $orig.maxPwdAge } -ErrorAction Continue
    if ($origSc -ne $null) { Set-ADObject -Identity $domDN -Replace @{ 'msDS-ExpirePasswordsOnSmartCardOnlyAccounts' = $origSc } -ErrorAction Continue }
    else { Set-ADObject -Identity $domDN -Clear 'msDS-ExpirePasswordsOnSmartCardOnlyAccounts' -ErrorAction Continue }
    foreach ($p in $createdPsos) { Remove-ADFineGrainedPasswordPolicy -Identity $p -Confirm:$false -ErrorAction Continue }
    Get-ADOrganizationalUnit -Identity $ouDN -ErrorAction SilentlyContinue | Out-Null
    if ($?) { Remove-ADOrganizationalUnit -Identity $ouDN -Recursive -Confirm:$false -ErrorAction Continue }
    Obs 'cleanup' 'maxPwdAge_raw_after' (RawDomain 'maxPwdAge')
    Obs 'cleanup' 'leftover_T1135_psos' (@(Get-ADFineGrainedPasswordPolicy -Filter 'Name -like "T1135-*"')).Count
    Obs 'cleanup' 'leftover_ou' ([bool](Get-ADOrganizationalUnit -Filter "Name -eq '$ouName'" -ErrorAction SilentlyContinue))
}
