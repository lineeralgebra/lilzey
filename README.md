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
  - `checkacl` / `genericall <target>` / `setowner <target>` / `adduac <username> <FLAG>` / `rmuac <username> <FLAG>`
  - `fix_logonHours <username>` - resets the target's `logonHours` to all 168 hours allowed (21 bytes of `0xFF`, base64 `////////////////////////////`), equivalent to `bloodyAD ... set object <username> logonHours -v '////////////////////////////' --raw --b64`. Requires WriteProperty on `logonHours` (e.g. GenericAll/GenericWrite on the user).
- **Active Directory Exploitation**: 
  - `addmember <group> <user>` / `addcomputer <name> <password>` / `setpass <user> <newpassword>` / `getgmsa <account>`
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
- **SMB Shares**: 
  - `shares <ip>` to enumerate.
  - `shares <ip> <share> get <file>` to download.

## Full walkthrough
https://youtu.be/KHmygGIDWRQ

## Credits
https://github.com/fortra/impacket

https://github.com/CravateRouge/bloodyAD

https://github.com/L1nvx/AceWalk

