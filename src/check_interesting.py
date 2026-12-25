# check_interesting: a handful of "deep think" LDAP-only recon checks that
# don't have a dedicated command of their own yet. Each check is read-only
# (no modifications), cheap (one or two LDAP searches), and prints anything
# worth a human's attention; a plain-text copy of the findings is also saved
# to ./logs so it survives the session.
#
# What's covered and why:
#   logonhours    - accounts with a restricted logon schedule. Useful before
#                    an op: a compromised account outside its allowed hours
#                    will fail to auth even with a correct password/ticket.
#                    Reuses the decoder already in src/logonhours.py.
#   enctypes      - SPN ("kerberoastable") accounts whose
#                    msDS-SupportedEncryptionTypes has RC4-HMAC disabled.
#                    Those accounts yield an AES $krb5tgs$17$/$18$ ticket
#                    instead of the far cheaper-to-crack RC4 $krb5tgs$23$,
#                    so it's worth knowing before spending GPU time roasting.
#   passpolicy    - the domain's default password/lockout policy plus any
#                    Fine-Grained Password Policies (PSOs), which routinely
#                    override the default for specific users/groups (e.g. a
#                    weaker policy on a service account, or a stricter one
#                    on admins) and matter for password-spraying decisions.
#   delegation    - unconstrained delegation, and constrained delegation
#                    with/without protocol transition. Classic high-value
#                    AD attack surface, one filtered LDAP search each.
#   uac           - PASSWD_NOTREQD and reversible-encryption-allowed flags
#                    on enabled accounts, plus DONT_EXPIRE_PASSWORD on
#                    adminCount=1 (privileged) accounts specifically.
#   descriptions  - description/info fields containing credential-like
#                    keywords (a classic, frequently-successful AD find).
#   logonscripts  - every user's logon script (scriptPath). A relative path
#                    is normal (the client resolves it against
#                    \\<domain>\NETLOGON\); a path pointing anywhere else is
#                    worth a second look -- whoever can write to it controls
#                    what runs the next time that user logs on.
#
# Not duplicated here on purpose (already have dedicated commands):
#   - MachineAccountQuota            -> `maq`
#   - AS-REP roastable accounts      -> `asreproast`
#   - Kerberoastable SPN accounts    -> `kerberoasting`
#   - RBCD / ACL-derived edges       -> `checkacl` / `addrbcd` / `bloodhound`
import os
import re
from datetime import datetime

from rich import print

from src.logonhours import decode_logon_hours, is_all_hours, format_logon_hours
from src.utils import UAC_FLAGS, resolve_member_name

MIN_INT64 = -9223372036854775808  # AD's "never" sentinel for interval attrs

# msDS-SupportedEncryptionTypes bit flags (MS-KILE / MS-ADA1).
ENCTYPE_BITS = [
    (0x1, "DES-CBC-CRC"),
    (0x2, "DES-CBC-MD5"),
    (0x4, "RC4-HMAC"),
    (0x8, "AES128-CTS-HMAC-SHA1-96"),
    (0x10, "AES256-CTS-HMAC-SHA1-96"),
]
RC4_BIT = 0x4

# pwdProperties domain-policy bit flags (DOMAIN_PASSWORD_INFORMATION).
PWD_PROPERTIES_BITS = [
    (0x1, "DOMAIN_PASSWORD_COMPLEX (complexity required)"),
    (0x2, "DOMAIN_PASSWORD_NO_ANON_CHANGE"),
    (0x4, "DOMAIN_PASSWORD_NO_CLEAR_CHANGE"),
    (0x8, "DOMAIN_LOCKOUT_ADMINS"),
    (0x10, "DOMAIN_PASSWORD_STORE_CLEARTEXT (reversible encryption domain-wide!)"),
    (0x20, "DOMAIN_REFUSE_PASSWORD_CHANGE"),
]

# Classic locations where someone left a password in plain sight.
DESCRIPTION_KEYWORDS = [
    "pass", "pwd", "pw=", "contrase", "secret", "initial", "temp pw",
    "default pw", "welcome1", "changeme",
]

# UAC-extensible-match filters (LDAP_MATCHING_RULE_BIT_AND).
_UAC_AND = "userAccountControl:1.2.840.113556.1.4.803:="


def _fmt_interval(value, zero_meaning="0"):
    """AD interval attrs (100ns units, negative = relative duration) -> human text."""
    try:
        v = int(value)
    except (TypeError, ValueError):
        return "unknown"
    if v == 0:
        return zero_meaning
    if v <= MIN_INT64:
        return "never"
    seconds = abs(v) / 10_000_000
    days = seconds / 86400
    if days >= 1:
        return f"{days:.2f} day(s)" if days != int(days) else f"{int(days)} day(s)"
    hours = seconds / 3600
    if hours >= 1:
        return f"{hours:.2f} hour(s)"
    minutes = seconds / 60
    if minutes >= 1:
        return f"{minutes:.2f} minute(s)"
    return f"{seconds:.0f} second(s)"


def _decode_bits(value, bit_table):
    try:
        v = int(value)
    except (TypeError, ValueError):
        return [], 0
    names = [name for bit, name in bit_table if v & bit]
    leftover = v & ~sum(bit for bit, _ in bit_table)
    return names, leftover


def _attr_raw(entry, name):
    """First raw value of an ldap3 Entry attribute, or None if absent."""
    if name not in entry:
        return None
    attr = entry[name]
    values = getattr(attr, "values", None) or []
    return values[0] if values else None


def _attr_list(entry, name):
    if name not in entry:
        return []
    attr = entry[name]
    return [str(v) for v in (getattr(attr, "values", None) or []) if str(v)]


# ---------------------------------------------------------------------------
# 1. logonHours
# ---------------------------------------------------------------------------

def check_logon_hours(conn, base_dn):
    print("\n[bold magenta]==> logonHours: accounts with restricted logon schedules[/bold magenta]")
    lines = ["== logonHours (restricted accounts) =="]
    conn.search(
        base_dn, "(sAMAccountType=805306368)",
        attributes=["sAMAccountName", "logonHours"],
    )
    restricted = 0
    for entry in conn.entries:
        if "logonHours" not in entry:
            continue
        raw_values = getattr(entry["logonHours"], "raw_values", None) or []
        if not raw_values:
            continue
        raw = bytes(raw_values[0])
        if is_all_hours(raw):
            continue
        try:
            decode_logon_hours(raw)  # validates length; raises if malformed
        except ValueError:
            continue
        restricted += 1
        user = str(entry.sAMAccountName)
        summary = format_logon_hours(raw)
        print(f"[bold yellow][!] {user}[/bold yellow]\n{summary}")
        lines.append(f"[!] {user}\n{summary}")
    if restricted == 0:
        print("[green][*] No accounts with restricted logon hours found.[/green]")
        lines.append("None found (every account allows all 168 hours or has no logonHours set).")
    else:
        print(f"[bold cyan][*] {restricted} account(s) with restricted logon hours.[/bold cyan]")
        lines.append(f"Total: {restricted} restricted account(s).")
    return lines


# ---------------------------------------------------------------------------
# 2. msDS-SupportedEncryptionTypes (RC4 vs AES-only, for roasting)
# ---------------------------------------------------------------------------

def check_encryption_types(conn, base_dn):
    print("\n[bold magenta]==> msDS-SupportedEncryptionTypes: kerberoastable accounts and RC4 support[/bold magenta]")
    lines = ["== msDS-SupportedEncryptionTypes (SPN accounts) =="]
    search_filter = (
        "(&(objectClass=user)(!(objectClass=computer))"
        "(servicePrincipalName=*)(!(sAMAccountName=krbtgt)))"
    )
    conn.search(
        base_dn, search_filter,
        attributes=["sAMAccountName", "msDS-SupportedEncryptionTypes"],
    )
    no_rc4 = []
    has_rc4 = []
    default_rc4 = []
    for entry in conn.entries:
        user = str(entry.sAMAccountName)
        raw = _attr_raw(entry, "msDS-SupportedEncryptionTypes")
        if raw is None:
            default_rc4.append(user)
            continue
        names, _ = _decode_bits(raw, ENCTYPE_BITS)
        if int(raw) & RC4_BIT:
            has_rc4.append((user, names))
        else:
            no_rc4.append((user, names or ["none/unknown"]))

    if no_rc4:
        print(f"[bold yellow][!] {len(no_rc4)} SPN account(s) do NOT accept RC4 "
              f"(will yield an AES $krb5tgs$17$/$18$ ticket, not $krb5tgs$23$):[/bold yellow]")
        lines.append(f"{len(no_rc4)} account(s) do NOT accept RC4 (AES-only):")
        for user, names in no_rc4:
            print(f"    [bold yellow]{user}[/bold yellow] - supports: {', '.join(names)}")
            lines.append(f"  - {user} (supports: {', '.join(names)})")
    else:
        print("[green][*] No SPN account restricts RC4 — all are roastable to $krb5tgs$23$ if supported.[/green]")
        lines.append("No SPN account restricts RC4.")

    print(f"[cyan][*] {len(has_rc4)} SPN account(s) explicitly allow RC4; "
          f"{len(default_rc4)} have no explicit msDS-SupportedEncryptionTypes "
          f"(RC4 typically still offered unless restricted elsewhere, e.g. GPO).[/cyan]")
    lines.append(f"{len(has_rc4)} account(s) explicitly allow RC4; "
                 f"{len(default_rc4)} have no explicit attribute set.")
    return lines


# ---------------------------------------------------------------------------
# 3. Password policy (domain default + Fine-Grained Password Policies)
# ---------------------------------------------------------------------------

def check_password_policy(conn, base_dn):
    print("\n[bold magenta]==> Password policy: domain default + Fine-Grained Password Policies (PSOs)[/bold magenta]")
    lines = ["== Password policy =="]

    conn.search(
        base_dn, "(objectClass=domain)",
        attributes=[
            "minPwdLength", "pwdHistoryLength", "maxPwdAge", "minPwdAge",
            "lockoutThreshold", "lockoutDuration", "lockOutObservationWindow",
            "pwdProperties",
        ],
    )
    if not conn.entries:
        print("[bold red][-] Could not read the domain password policy.[/bold red]")
        lines.append("Could not read the domain password policy.")
    else:
        e = conn.entries[0]
        min_len = int(e.minPwdLength.value) if "minPwdLength" in e else "unknown"
        history = int(e.pwdHistoryLength.value) if "pwdHistoryLength" in e else "unknown"
        max_age = _fmt_interval(_attr_raw(e, "maxPwdAge"), zero_meaning="0 (passwords expire immediately -- unusual)")
        min_age = _fmt_interval(_attr_raw(e, "minPwdAge"), zero_meaning="0 (no minimum; can change anytime)")
        lockout_threshold = int(e.lockoutThreshold.value) if "lockoutThreshold" in e else 0
        lockout_duration = _fmt_interval(_attr_raw(e, "lockoutDuration"),
                                          zero_meaning="0 (locked until an admin manually unlocks)")
        lockout_window = _fmt_interval(_attr_raw(e, "lockOutObservationWindow"), zero_meaning="0")
        pwd_props_names, pwd_props_leftover = _decode_bits(_attr_raw(e, "pwdProperties"), PWD_PROPERTIES_BITS)

        print(f"[cyan]Default domain policy:[/cyan]")
        print(f"    Minimum password length     : {min_len}")
        print(f"    Password history length     : {history}")
        print(f"    Maximum password age        : {max_age}")
        print(f"    Minimum password age        : {min_age}")
        print(f"    Lockout threshold           : {lockout_threshold} bad attempt(s)"
              f"{' (lockout disabled)' if lockout_threshold == 0 else ''}")
        print(f"    Lockout duration            : {lockout_duration}")
        print(f"    Lockout observation window  : {lockout_window}")
        print(f"    pwdProperties flags         : {', '.join(pwd_props_names) if pwd_props_names else 'none'}")
        if "DOMAIN_PASSWORD_STORE_CLEARTEXT (reversible encryption domain-wide!)" in pwd_props_names:
            print("[bold red][!] Reversible encryption is enabled domain-wide![/bold red]")

        lines += [
            f"Minimum password length: {min_len}",
            f"Password history length: {history}",
            f"Maximum password age: {max_age}",
            f"Minimum password age: {min_age}",
            f"Lockout threshold: {lockout_threshold} bad attempt(s)" +
            (" (lockout disabled)" if lockout_threshold == 0 else ""),
            f"Lockout duration: {lockout_duration}",
            f"Lockout observation window: {lockout_window}",
            f"pwdProperties flags: {', '.join(pwd_props_names) if pwd_props_names else 'none'}",
        ]

    pso_base = f"CN=Password Settings Container,CN=System,{base_dn}"
    pso_attrs = [
        "cn", "msDS-PasswordSettingsPrecedence", "msDS-PasswordHistoryLength",
        "msDS-PasswordComplexityEnabled", "msDS-MinimumPasswordLength",
        "msDS-MinimumPasswordAge", "msDS-MaximumPasswordAge",
        "msDS-LockoutThreshold", "msDS-LockoutObservationWindow",
        "msDS-LockoutDuration", "msDS-PSOAppliesTo",
    ]
    try:
        conn.search(pso_base, "(objectClass=msDS-PasswordSettings)", attributes=pso_attrs)
        psos = list(conn.entries)
    except Exception as exc:
        print(f"[yellow][!] Could not search for Fine-Grained Password Policies: {exc}[/yellow]")
        lines.append(f"Could not search for PSOs: {exc}")
        psos = []

    if not psos:
        print("[cyan][*] No Fine-Grained Password Policies (PSOs) found.[/cyan]")
        lines.append("No Fine-Grained Password Policies (PSOs) found.")
    else:
        print(f"[bold yellow][!] {len(psos)} Fine-Grained Password Policy (PSO) object(s) found "
              f"-- these can override the default policy above for specific users/groups:[/bold yellow]")
        lines.append(f"{len(psos)} Fine-Grained Password Policy (PSO) object(s) found:")
        for e in psos:
            name = str(e.cn) if "cn" in e else "(unnamed)"
            precedence = int(e["msDS-PasswordSettingsPrecedence"].value) if "msDS-PasswordSettingsPrecedence" in e else "?"
            complex_enabled = bool(e["msDS-PasswordComplexityEnabled"].value) if "msDS-PasswordComplexityEnabled" in e else "?"
            min_len_p = int(e["msDS-MinimumPasswordLength"].value) if "msDS-MinimumPasswordLength" in e else "?"
            min_age_p = _fmt_interval(_attr_raw(e, "msDS-MinimumPasswordAge"))
            max_age_p = _fmt_interval(_attr_raw(e, "msDS-MaximumPasswordAge"))
            lockout_th_p = int(e["msDS-LockoutThreshold"].value) if "msDS-LockoutThreshold" in e else "?"
            lockout_dur_p = _fmt_interval(_attr_raw(e, "msDS-LockoutDuration"))
            applies_to_raw = _attr_list(e, "msDS-PSOAppliesTo")
            applies_to = [resolve_member_name(conn, base_dn, dn) for dn in applies_to_raw]

            print(f"\n  [bold green]{name}[/bold green] (precedence {precedence}; lower wins)")
            print(f"      complexity: {complex_enabled}, min length: {min_len_p}, "
                  f"min age: {min_age_p}, max age: {max_age_p}")
            print(f"      lockout threshold: {lockout_th_p}, lockout duration: {lockout_dur_p}")
            print(f"      applies to: {', '.join(applies_to) if applies_to else '(nothing linked)'}")

            lines.append(
                f"  - {name} (precedence {precedence}): complexity={complex_enabled}, "
                f"min_len={min_len_p}, min_age={min_age_p}, max_age={max_age_p}, "
                f"lockout_threshold={lockout_th_p}, lockout_duration={lockout_dur_p}, "
                f"applies_to=[{', '.join(applies_to)}]"
            )
    return lines


# ---------------------------------------------------------------------------
# 4. Delegation exposure
# ---------------------------------------------------------------------------

def check_delegation(conn, base_dn):
    print("\n[bold magenta]==> Delegation: unconstrained / constrained delegation exposure[/bold magenta]")
    lines = ["== Delegation =="]

    conn.search(
        base_dn, f"(&(objectClass=user){_UAC_AND}{UAC_FLAGS['TRUSTED_FOR_DELEGATION']})",
        attributes=["sAMAccountName", "objectClass"],
    )
    unconstrained_users = [str(e.sAMAccountName) for e in conn.entries]
    conn.search(
        base_dn, f"(&(objectClass=computer){_UAC_AND}{UAC_FLAGS['TRUSTED_FOR_DELEGATION']})",
        attributes=["sAMAccountName"],
    )
    unconstrained_computers = [str(e.sAMAccountName) for e in conn.entries]

    if unconstrained_users or unconstrained_computers:
        print(f"[bold red][!] Unconstrained delegation ({len(unconstrained_users) + len(unconstrained_computers)} account(s)):[/bold red]")
        lines.append(f"Unconstrained delegation ({len(unconstrained_users) + len(unconstrained_computers)} account(s)):")
        for u in unconstrained_users:
            print(f"    [bold red]{u}[/bold red] (user)")
            lines.append(f"  - {u} (user)")
        for c in unconstrained_computers:
            print(f"    [bold red]{c}[/bold red] (computer)")
            lines.append(f"  - {c} (computer)")
    else:
        print("[green][*] No unconstrained delegation found.[/green]")
        lines.append("No unconstrained delegation found.")

    conn.search(
        base_dn,
        f"(&(msDS-AllowedToDelegateTo=*){_UAC_AND}{UAC_FLAGS['TRUSTED_TO_AUTH_FOR_DELEGATION']})",
        attributes=["sAMAccountName", "msDS-AllowedToDelegateTo"],
    )
    protocol_transition = [(str(e.sAMAccountName), _attr_list(e, "msDS-AllowedToDelegateTo")) for e in conn.entries]

    conn.search(
        base_dn,
        f"(&(msDS-AllowedToDelegateTo=*)(!{_UAC_AND}{UAC_FLAGS['TRUSTED_TO_AUTH_FOR_DELEGATION']}))",
        attributes=["sAMAccountName", "msDS-AllowedToDelegateTo"],
    )
    constrained_only = [(str(e.sAMAccountName), _attr_list(e, "msDS-AllowedToDelegateTo")) for e in conn.entries]

    if protocol_transition:
        print(f"[bold red][!] Constrained delegation WITH protocol transition "
              f"({len(protocol_transition)} account(s)) -- can impersonate ANY user to the listed SPN(s):[/bold red]")
        lines.append(f"Constrained delegation with protocol transition ({len(protocol_transition)} account(s)):")
        for user, targets in protocol_transition:
            print(f"    [bold red]{user}[/bold red] -> {', '.join(targets)}")
            lines.append(f"  - {user} -> {', '.join(targets)}")
    else:
        print("[green][*] No constrained delegation with protocol transition found.[/green]")
        lines.append("No constrained delegation with protocol transition found.")

    if constrained_only:
        print(f"[yellow][!] Constrained delegation WITHOUT protocol transition "
              f"({len(constrained_only)} account(s)):[/yellow]")
        lines.append(f"Constrained delegation without protocol transition ({len(constrained_only)} account(s)):")
        for user, targets in constrained_only:
            print(f"    [yellow]{user}[/yellow] -> {', '.join(targets)}")
            lines.append(f"  - {user} -> {', '.join(targets)}")

    return lines


# ---------------------------------------------------------------------------
# 5. Sensitive userAccountControl flags
# ---------------------------------------------------------------------------

def check_sensitive_uac(conn, base_dn):
    print("\n[bold magenta]==> userAccountControl: PASSWD_NOTREQD / reversible encryption / privileged non-expiring passwords[/bold magenta]")
    lines = ["== Sensitive userAccountControl flags =="]

    conn.search(
        base_dn, "(sAMAccountType=805306368)",
        attributes=["sAMAccountName", "userAccountControl", "adminCount"],
    )
    passwd_notreqd, reversible_enc, priv_never_expires = [], [], []
    for e in conn.entries:
        uac = int(e.userAccountControl.value) if "userAccountControl" in e else 0
        if uac & UAC_FLAGS["ACCOUNTDISABLE"]:
            continue  # disabled accounts aren't actionable here
        user = str(e.sAMAccountName)
        admin_count = int(e.adminCount.value) if "adminCount" in e else 0
        if uac & UAC_FLAGS["PASSWD_NOTREQD"]:
            passwd_notreqd.append(user)
        if uac & UAC_FLAGS["ENCRYPTED_TEXT_PWD_ALLOWED"]:
            reversible_enc.append(user)
        if admin_count == 1 and (uac & UAC_FLAGS["DONT_EXPIRE_PASSWORD"]):
            priv_never_expires.append(user)

    def _report(title, items, style):
        if items:
            print(f"[bold {style}][!] {title} ({len(items)}):[/bold {style}]")
            lines.append(f"{title} ({len(items)}):")
            for u in items:
                print(f"    [bold {style}]{u}[/bold {style}]")
                lines.append(f"  - {u}")
        else:
            print(f"[green][*] {title}: none found.[/green]")
            lines.append(f"{title}: none found.")

    _report("PASSWD_NOTREQD (no password required, enabled accounts)", passwd_notreqd, "yellow")
    _report("Reversible encryption allowed (ENCRYPTED_TEXT_PWD_ALLOWED), enabled accounts", reversible_enc, "red")
    _report("Privileged (adminCount=1) accounts with a non-expiring password", priv_never_expires, "red")
    return lines


# ---------------------------------------------------------------------------
# 6. Credential-bearing description/info fields
# ---------------------------------------------------------------------------

def check_description_fields(conn, base_dn):
    print("\n[bold magenta]==> description/info fields: possible leftover credentials[/bold magenta]")
    lines = ["== description/info fields with credential-like keywords =="]
    conn.search(
        base_dn, "(sAMAccountType=805306368)",
        attributes=["sAMAccountName", "description", "info"],
    )
    keyword_re = re.compile("|".join(re.escape(k) for k in DESCRIPTION_KEYWORDS), re.IGNORECASE)
    hits = []
    for e in conn.entries:
        user = str(e.sAMAccountName)
        for field in ("description", "info"):
            if field not in e:
                continue
            value = str(e[field])
            if value and keyword_re.search(value):
                hits.append((user, field, value))
    if not hits:
        print("[green][*] No description/info fields matched credential-like keywords.[/green]")
        lines.append("No matches.")
    else:
        print(f"[bold red][!] {len(hits)} field(s) matched credential-like keywords:[/bold red]")
        lines.append(f"{len(hits)} field(s) matched:")
        for user, field, value in hits:
            print(f"    [bold red]{user}[/bold red].{field} = {value!r}")
            lines.append(f"  - {user}.{field} = {value!r}")
    return lines


# ---------------------------------------------------------------------------
# Orchestration / shell entry point
# ---------------------------------------------------------------------------

def check_logon_scripts(conn, base_dn):
    print("\n[bold magenta]==> Logon scripts (scriptPath): what runs for each user at interactive logon[/bold magenta]")
    lines = ["== Logon scripts (scriptPath) =="]

    # Derive the domain's DNS name from base_dn (e.g. DC=corp,DC=local ->
    # corp.local) so a UNC scriptPath can be checked against it below.
    domain_parts = [c.split("=", 1)[1] for c in base_dn.split(",") if c.upper().startswith("DC=")]
    domain_fqdn = ".".join(domain_parts).lower()
    domain_label = domain_parts[0].lower() if domain_parts else ""

    conn.search(base_dn, "(sAMAccountType=805306368)", attributes=["sAMAccountName", "scriptPath"])

    normal, outside_netlogon, other_protocol = [], [], []
    for e in conn.entries:
        raw = _attr_raw(e, "scriptPath")
        if not raw:
            continue
        path = str(raw).strip()
        if not path:
            continue
        user = str(e.sAMAccountName)
        low = path.lower()

        if low.startswith("http://") or low.startswith("https://"):
            other_protocol.append((user, path))
        elif path.startswith("\\\\"):
            # \\host\share\... -- host is everything up to the next backslash.
            host = path.lstrip("\\").split("\\", 1)[0].lower()
            looks_like_domain_host = bool(host) and (
                host == domain_label
                or host == domain_fqdn
                or (domain_fqdn and host.endswith("." + domain_fqdn))
                or (domain_fqdn and domain_fqdn.endswith("." + host))
            )
            (normal if looks_like_domain_host else outside_netlogon).append((user, path))
        else:
            # A bare relative path (e.g. "login.bat") is the normal case: the
            # client resolves it against \\<domain>\NETLOGON\ itself.
            normal.append((user, path))

    total = len(normal) + len(outside_netlogon) + len(other_protocol)
    if total == 0:
        print("[green][*] No users have a logon script (scriptPath) configured.[/green]")
        lines.append("No users have a logon script configured.")
        return lines

    if outside_netlogon:
        print(f"[bold red][!] {len(outside_netlogon)} user(s) have a logon script pointing OUTSIDE the domain's "
              f"NETLOGON share -- check who can write to that target:[/bold red]")
        lines.append(f"{len(outside_netlogon)} user(s) with a logon script outside NETLOGON:")
        for user, path in outside_netlogon:
            print(f"    [bold red]{user}[/bold red] -> {path}")
            lines.append(f"  - {user} -> {path}")

    if other_protocol:
        print(f"[bold red][!] {len(other_protocol)} user(s) have a logon script using a non-SMB protocol "
              f"(http/https):[/bold red]")
        lines.append(f"{len(other_protocol)} user(s) with a non-SMB-protocol logon script:")
        for user, path in other_protocol:
            print(f"    [bold red]{user}[/bold red] -> {path}")
            lines.append(f"  - {user} -> {path}")

    if normal:
        label = domain_fqdn or "<domain>"
        print(f"[cyan][*] {len(normal)} user(s) with an ordinary logon script "
              f"(resolved against \\\\{label}\\NETLOGON):[/cyan]")
        lines.append(f"{len(normal)} user(s) with an ordinary logon script:")
        for user, path in normal:
            print(f"    {user} -> {path}")
            lines.append(f"  - {user} -> {path}")

    return lines


ALL_CHECKS = {
    "logonhours": check_logon_hours,
    "enctypes": check_encryption_types,
    "passpolicy": check_password_policy,
    "delegation": check_delegation,
    "uac": check_sensitive_uac,
    "descriptions": check_description_fields,
    "logonscripts": check_logon_scripts,
}


def _print_help():
    text = (
        "check_interesting - Deep-dive LDAP recon: a handful of 'interesting' findings\n"
        "Usage: check_interesting (--only NAME[,NAME...]) (--path DIR)\n"
        f"  --only NAME,...  Run just these checks (default: all). Names: {', '.join(ALL_CHECKS)}\n"
        "  --path DIR       Write the plain-text report into DIR (default: ./logs)\n"
        "Checks: logonhours, enctypes (RC4 vs AES-only kerberoastable accounts),\n"
        "  passpolicy (default + Fine-Grained Password Policies), delegation\n"
        "  (unconstrained/constrained), uac (PASSWD_NOTREQD / reversible encryption /\n"
        "  privileged non-expiring passwords), descriptions (credential-like keywords\n"
        "  in description/info fields), logonscripts (each user's scriptPath; flags\n"
        "  anything pointing outside the domain's NETLOGON share).\n"
        "Already covered by other commands, not duplicated here: maq, asreproast,\n"
        "  kerberoasting, checkacl/addrbcd, bloodhound.\n"
    )
    print(text, markup=False)


def _parse_args(args):
    opts = {"only": None, "path": None, "help": False, "errors": []}
    args = list(args or [])
    i = 0
    while i < len(args):
        raw = str(args[i])
        a = raw.strip()
        low = a.lower()
        stripped = low.lstrip("-")
        if "=" in stripped:
            key, val = stripped.split("=", 1)
            orig_val = a.split("=", 1)[1]
        else:
            key, val, orig_val = stripped, None, None
        if key in ("h", "help"):
            opts["help"] = True
        elif key == "path":
            if orig_val:
                opts["path"] = orig_val
            elif i + 1 < len(args):
                opts["path"] = str(args[i + 1])
                i += 1
            else:
                opts["errors"].append("--path requires a directory argument")
        elif key == "only":
            names_str = orig_val
            if names_str is None and i + 1 < len(args):
                names_str = str(args[i + 1])
                i += 1
            if not names_str:
                opts["errors"].append("--only requires a comma-separated list of check names")
            else:
                names = [n.strip().lower() for n in names_str.split(",") if n.strip()]
                unknown = [n for n in names if n not in ALL_CHECKS]
                if unknown:
                    opts["errors"].append(
                        f"unknown check name(s): {', '.join(unknown)} "
                        f"(valid: {', '.join(ALL_CHECKS)})"
                    )
                else:
                    opts["only"] = names
        else:
            opts["errors"].append(f"unknown argument: {raw}")
        i += 1
    return opts


def _sanitize_path_component(value):
    return re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", str(value))


def run_check_interesting(args=None, session=None, domain=None):
    """Shell command entry point: `check_interesting (--only NAME,...) (--path DIR)`."""
    opts = _parse_args(args)
    if opts.get("help"):
        _print_help()
        return None
    if opts.get("errors"):
        for err in opts["errors"]:
            print(f"[yellow][!] {err}[/yellow]")
        _print_help()
        return None
    if not session or not session.get("conn"):
        print("[bold red][!] No active session. Connect first (e.g. 'connect ...') or select one with 'use <id>'.[/bold red]")
        return None
    base_dn = session.get("base_dn")
    if not base_dn:
        print("[bold red][!] Active session has no base DN; reconnect and try again.[/bold red]")
        return None

    conn = session["conn"]
    selected = opts["only"] or list(ALL_CHECKS.keys())
    domain_name = domain or session.get("domain") or "domain"

    print(f"[bold cyan][*] check_interesting: running {len(selected)} check(s) against {domain_name} ...[/bold cyan]")
    report_lines = [f"check_interesting report for {domain_name} ({datetime.now().isoformat()})"]
    for name in selected:
        try:
            report_lines.extend(ALL_CHECKS[name](conn, base_dn))
        except Exception as exc:
            print(f"[bold red][-] {name} check failed: {exc}[/bold red]")
            report_lines.append(f"[{name}] check failed: {exc}")

    output_dir = opts.get("path") or os.path.join(os.getcwd(), "logs")
    try:
        os.makedirs(output_dir, exist_ok=True)
        filename = _sanitize_path_component(
            f"{domain_name}_check_interesting_{datetime.now().strftime('%Y-%m-%d_%H%M%S')}.log"
        )
        path = os.path.join(output_dir, filename)
        with open(path, "w", encoding="utf-8") as outfile:
            outfile.write("\n".join(report_lines) + "\n")
        print(f"\n[bold green][+] Report saved to {path}[/bold green]")
        return path
    except OSError as exc:
        print(f"[bold red][-] Could not save report: {exc}[/bold red]")
        return None
