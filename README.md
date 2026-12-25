# LilZey LDAP Shell

LilZey is a Python-based interactive shell designed for Active Directory interactions via LDAP. It provides comprehensive commands for enumerating domains, managing users and computers, checking ACLs, setting object properties, and more.

## Installation

1. Clone or download the repository.
2. Install the required dependencies:

```bash
pip install -r requirements.txt
```

*(This project mainly relies on `ldap3`, `impacket`, and `rich`.)*

## Usage

Start the interactive shell:

```bash
python3 ldapshell.py
```

### Connection Examples

Once inside the shell, you can connect using various authentication methods:

**Password Authentication:**
```bash
shell> connect administrator Password! domain.local 10.10.10.10
```

**Kerberos Authentication:**
```bash
shell> connectk administrator Password! domain.local 10.10.10.10
```

**Pass-the-Hash (NT Hash):**
```bash
shell> connect_hash administrator e52cac67419a9a224a3b108f3fa6cb6d domain.local 10.10.10.10
```

**SSL (LDAPS):**
```bash
shell> connectssl administrator Password! domain.local 10.10.10.10
```

*(You can also pass connection parameters directly as command-line arguments to `ldapshell.py` to auto-connect on startup.)*

## Overview of Supported Commands

Once connected, type `help` to see the full menu. Here are some of the most common actions:

- **Sessions Management**: 
  - `sessions` / `use <id>` / `status` / `disconnect`
- **Enumeration**: 
  - `users` / `groups` / `computers` / `categories`
  - `kerberoasting` - enumerate SPN accounts, request their TGS, print `$krb5tgs$` hashes, and save them to `./logs/<DOMAIN>_kerberoasting_<timestamp>.log` (works with password, NT hash, Kerberos ccache/TGT, or Kerberos session auth; crack with hashcat modes `13100` RC4, `19600` AES128, `19700` AES256).
  - `asreproast` (alias `asreproasting`) - enumerate accounts with `DONT_REQ_PREAUTH` (not disabled/computers), request AS-REPs, print `$krb5asrep$` hashes, and save them to `./logs/<DOMAIN>_asreproast_<timestamp>.log` (crack with hashcat modes `18200` RC4, `32100` AES128, `32200` AES256).
- **Querying & Cache**: 
  - `query <username>` / `batch_lookup` / `offline_search <username>`
- **Object ACL & Attributes**: 
  - `checkacl` / `genericall <target>` / `genericwrite <target>` / `setowner <target>` / `adduac <username> <FLAG>` / `rmuac <username> <FLAG>`
  - `genericall` grants full control (`0xF01FF`); `genericwrite` grants WriteProperty-on-all-properties only (`0x20028`) -- enough to set `servicePrincipalName`, `msDS-AllowedToDelegateTo`, or `logonHours`, but not to reset the password, take ownership, or edit the DACL itself. Both are idempotent (re-running skips adding a duplicate ACE if the grant is already present) and safe against a protected/DACL-less target (the DACL is created first instead of crashing).
  - `fix_logonHours <username>` - resets the target's `logonHours` to all 168 hours allowed (21 bytes of `0xFF`, base64 `////////////////////////////`), equivalent to `bloodyAD ... set object <username> logonHours -v '////////////////////////////' --raw --b64`. Requires WriteProperty on `logonHours` (e.g. GenericAll/GenericWrite on the user).
- **Active Directory Exploitation**: 
  - `addmember <group> <user>` / `addcomputer <name> <password>` / `setpass <user> [newpassword]` / `getgmsa <account>`
  - `setpass` auto-generates a strong 9-character password (upper/lower/digit/symbol) when `newpassword` is omitted, and prints it on success. It tries the password reset over the already-authenticated LDAP connection first (works for *any* auth method, including a Kerberos ticket/ccache session where there's no password or NT hash to fall back on), and only falls back to SAMR -- which needs a password or NT hash -- if the LDAP channel isn't confidential enough for AD to allow the change (plain LDAP without sealing, not LDAPS/signed+sealed Kerberos).
- **DNS Enumeration**:
  - `get-network <DCIP|FQDN>` to dump AD-integrated DNS records (works anonymously, or uses the active session if no target is given).
  - Options: `ALL=true` (include CNAME/NS/PTR records and hostnames), `ONLY_HOSTS=true` (hostnames only).
  - Results are saved to `./logs/<DOMAIN>_network_<timestamp>.log` in the current working directory.
- **Timeroasting**:
  - `timeroast [DCIP|FQDN]` to request NTP-authenticated password hashes for computer and trust accounts (hashcat mode `31300`).
  - Options: `RIDS=512-580,600-1400` (default: all until timeout), `RATE=180`, `TIMEOUT=24`, `SRC_PORT=0`, `OLD_HASHES=true`, `RESOLVE=true`, `OUT=<file>`.
  - Works unauthenticated; with an active session it uses the session's DC and resolves RIDs to computer names via LDAP.
  - Hashes are saved to `./logs/<DOMAIN>_timeroast_<timestamp>.log` in the current working directory (or `OUT=<file>`), and a human-readable report with the `Computer SID's` section (full SID + computer name) is saved alongside it as `*_report.txt`.
  - Crack with: `hashcat -m 31300 -a 0 logs/<file>.log <wordlist>`.
- **BloodHound Collection**:
  - `bloodhound [--path <dir>] [--no-transitive]` collects BloodHound CE compatible data from the active LDAP session (password, NT hash, or Kerberos auth) and writes `<UTC-YYYYMMDDTHHMMSS>_Bloodhound.zip` to `--path` (default: current directory).
  - The zip contains BloodHound v5 JSON files for `domains` (with trusts), `users`, `computers`, `groups`, `gpos`, `ous` and `containers`, including ownership and DACL-derived ACEs/edges (ACL parsing is done locally with the same right-mapping logic as BloodHound.py/bloodyAD).
  - Every object type above is always collected in one pass, and trust-following is **on by default** (equivalent to `bloodyAD ... get bloodhound --transitive`): it tries to connect to trusted domains with the active session's credentials and merges their data into the same zip (best effort; failures are reported as warnings and do not discard the collected data). Pass `--no-transitive` (or `--transitive=false`) to stay within the current domain only. `--path <dir>` writes the zip into `<dir>`.
  - Import the resulting zip in BloodHound CE (`Administration -> Data Import`).
- **High-Value Targets**:
  - `highvalue` lists members (nested membership included, same BFS as `groups`) of the well-known privileged groups worth attacking first: `Domain Admins`, `Enterprise Admins`, `Schema Admins`, `Administrators`, `Account Operators`, `Server Operators`, `Backup Operators`, `Print Operators`, `Group Policy Creator Owners`, `DnsAdmins`, `Cert Publishers`, `Key Admins`/`Enterprise Key Admins`, `Remote Desktop Users`, `Remote Management Users`, `Hyper-V Administrators` -- plus a separate section for any `adminCount=1` (AdminSDHolder-protected) user/group objects, which can surface an account that *used to be* privileged. Groups that don't exist in the domain are skipped silently. Prints only -- no log file is written.
- **Interesting AD Findings**:
  - `check_interesting [--only NAME,...] [--path <dir>]` runs a set of read-only "deep think" LDAP recon checks and saves a plain-text report to `./logs/<DOMAIN>_check_interesting_<timestamp>.log` (or `--path`).
  - `logonhours` - accounts whose `logonHours` is restricted (not all 168 hours allowed); worth knowing before an op since auth fails outside the allowed window even with valid creds.
  - `enctypes` - SPN ("kerberoastable") accounts whose `msDS-SupportedEncryptionTypes` has RC4-HMAC disabled; those yield an AES `$krb5tgs$17$`/`$18$` ticket instead of the far cheaper-to-crack RC4 `$krb5tgs$23$`.
  - `passpolicy` - the domain's default password/lockout policy plus any Fine-Grained Password Policies (PSOs), which routinely override the default for specific users/groups.
  - `delegation` - unconstrained delegation, and constrained delegation with/without protocol transition.
  - `uac` - `PASSWD_NOTREQD` and reversible-encryption-allowed flags on enabled accounts, plus `DONT_EXPIRE_PASSWORD` specifically on `adminCount=1` (privileged) accounts.
  - `descriptions` - `description`/`info` fields containing credential-like keywords (a classic, frequently-successful find).
  - `logonscripts` - every user's logon script (`scriptPath`). A relative path is normal (the client resolves it against `\\<domain>\NETLOGON\`); anything pointing elsewhere (a different UNC host, or http/https) is flagged, since whoever can write to that target controls what runs the next time that user logs on.
  - `--only logonhours,enctypes` runs just the named checks (default: all six). Not duplicated here since they already have dedicated commands: `maq` (MachineAccountQuota), `asreproast`, `kerberoasting`, `checkacl`/`addrbcd`/`bloodhound` (ACL-derived edges and RBCD).
- **SMB Shares**: 
  - `shares <ip>` to enumerate.
  - `shares <ip> <share> get <file>` to download.

## Full walkthrough
https://youtu.be/KHmygGIDWRQ

## Credits
https://github.com/fortra/impacket

https://github.com/CravateRouge/bloodyAD

https://github.com/L1nvx/AceWalk

