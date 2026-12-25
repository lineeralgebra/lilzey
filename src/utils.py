import time
import ssl
import os
from ldap3 import Server, ALL, Connection, NTLM, SUBTREE, Tls, MODIFY_ADD, MODIFY_REPLACE, SASL, KERBEROS
from impacket.ldap.ldaptypes import SR_SECURITY_DESCRIPTOR, LDAP_SID, ACE, ACCESS_ALLOWED_ACE, ACCESS_MASK
from rich import print
import readline
import rlcompleter
import atexit
import heapq
import shlex

from src.structs import Session, Queue, DecisionNode, TreeNode, HistoryNode, SinglyLinkedList, SessionManager, BSTNode, UserCacheBST
UAC_FLAGS = {
    "SCRIPT": 0x00000001,
    "ACCOUNTDISABLE": 0x00000002,
    "HOMEDIR_REQUIRED": 0x00000008,
    "LOCKOUT": 0x00000010,
    "PASSWD_NOTREQD": 0x00000020,
    "PASSWD_CANT_CHANGE": 0x00000040,
    "ENCRYPTED_TEXT_PWD_ALLOWED": 0x00000080,
    "TEMP_DUPLICATE_ACCOUNT": 0x00000100,
    "NORMAL_ACCOUNT": 0x00000200,
    "INTERDOMAIN_TRUST_ACCOUNT": 0x00000800,
    "WORKSTATION_TRUST_ACCOUNT": 0x00001000,
    "SERVER_TRUST_ACCOUNT": 0x00002000,
    "DONT_EXPIRE_PASSWORD": 0x00010000,
    "MNS_LOGON_ACCOUNT": 0x00020000,
    "SMARTCARD_REQUIRED": 0x00040000,
    "TRUSTED_FOR_DELEGATION": 0x00080000,
    "NOT_DELEGATED": 0x00100000,
    "USE_DES_KEY_ONLY": 0x00200000,
    "DONT_REQ_PREAUTH": 0x00400000,
    "PASSWORD_EXPIRED": 0x00800000,
    "TRUSTED_TO_AUTH_FOR_DELEGATION": 0x01000000,
    "PARTIAL_SECRETS_ACCOUNT": 0x04000000
}

COMMANDS = [
    "connect", "connectk", "connectk_hash", "connectssl", "connect_hash", "disconnect", "use", "use_ticket",
    "sessions", "status", "query", "history", "batch_lookup",
    "categories", "groups", "users", "computers", "kerberoasting", "checkacl", "addmember",
    "setpass", "help", "exit", "savepassword", "show_all_history", "offline_search", "shares",
    "get_sid", "getgmsa", "setowner", "genericall", "genericwrite", "adduac", "rmuac", "fix_logonHours",
    "addcomputer", "addrbcd", "ldap", "maq", "checkpac", "trusts", "get-network",
    "timeroast", "asreproast", "bloodhound", "check_interesting", "highvalue"
]

def shell_completer(text, state):
    options = [cmd for cmd in COMMANDS if cmd.startswith(text)]
    if state < len(options):
        return options[state]
    return None

readline.set_completer(shell_completer)
readline.parse_and_bind("tab: complete")


# (command, usage, one-line description). Grouped by category; see show_menu().
MENU = [
    ("Connect & Sessions", [
        ("connect", "<user> <pass> <domain> <dc_ip>", "NTLM connect"),
        ("connectssl", "<user> <pass> <domain> <dc_ip>", "NTLM connect over LDAPS"),
        ("connect_hash", "<user> <nthash> <domain> <dc_ip>", "Pass-the-hash (NTLM)"),
        ("connectk", "<user> <pass> <domain> <dc_ip>", "Kerberos connect"),
        ("connectk_hash", "<user> <nthash> <domain> <dc_ip>", "Kerberos w/ hash (NTLM disabled)"),
        ("use_ticket", "<path.ccache|.kirbi> <dc_ip> [domain]", "Connect from an existing ticket, no password needed"),
        ("use", "<id>", "Switch active session"),
        ("sessions", "", "List saved sessions"),
        ("status", "", "Show session status"),
        ("disconnect", "", "Drop current session"),
    ]),
    ("Recon", [
        ("categories", "", "Show object categories"),
        ("groups", "", "List groups + OUs (with members)"),
        ("users", "", "List all users"),
        ("computers", "", "List all computers"),
        ("trusts", "", "List domain trusts"),
        ("query", "<user>", "Full lookup incl. SPNs"),
        ("batch_lookup", "", "Look up a batch of users"),
        ("offline_search", "<user>", "Search cached users, offline"),
        ("get_sid", "<user>", "Resolve a user's SID"),
        ("maq", "", "Show MachineAccountQuota"),
        ("checkpac", "", "Inspect this session's Kerberos PAC"),
        ("ldap", "<ip>", "Grab domain info, unauthenticated"),
        ("get-network", "<dc> [ALL] [ONLY_HOSTS]", "Dump DNS records"),
        ("shares", "<ip> [share] [get|put f]", "Enumerate/browse/get/put SMB shares"),
    ]),
    ("High Value & Findings", [
        ("highvalue", "", "Privileged groups + adminCount=1 objects"),
        ("check_interesting", "[--only NAME,...]", "logonHours, RC4/AES, pwd policy, delegation, UAC, leaks, logon scripts"),
        ("checkacl", "", "Check this user's ACLs (aclftw)"),
        ("bloodhound", "[--no-transitive]", "Collect BloodHound CE data (all trusts by default)"),
    ]),
    ("Kerberos Attacks", [
        ("kerberoasting", "", "Roast SPN accounts -> TGS hashes"),
        ("asreproast", "", "Roast DONT_REQ_PREAUTH accounts"),
        ("timeroast", "[DCIP] [RIDS=...]", "Roast computer/trust hashes over NTP"),
        ("getgmsa", "<account>", "Read a gMSA's password"),
    ]),
    ("ACLs & Attributes", [
        ("setowner", "<target>", "Take ownership of an object"),
        ("genericall", "<target>", "Grant GenericAll (full control)"),
        ("genericwrite", "<target>", "Grant GenericWrite (write-only, no owner/pwd rights)"),
        ("addrbcd", "<target> <computer>", "Grant RBCD (S4U2Proxy)"),
        ("adduac", "<user> <FLAG>", "Add a UAC flag"),
        ("rmuac", "<user> <FLAG>", "Remove a UAC flag"),
        ("fix_logonHours", "<user>", "Clear logon-hours restriction"),
    ]),
    ("Exploitation", [
        ("addmember", "<group> <user>", "Add a user to a group"),
        ("addcomputer", "<name> <password>", "Add a computer account"),
        ("setpass", "<user> [newpass]", "Set/reset password (auto-gen if omitted)"),
    ]),
    ("Utility", [
        ("history", "", "Show query history"),
        ("show_all_history", "", "Show all query history"),
        ("savepassword", "<password>", "Save a password for later"),
        ("help", "", "Show this menu"),
        ("exit", "", "Exit the shell"),
    ]),
]


def _escape_markup_brackets(text):
    """Rich's markup parser reads a bare lowercase '[word]' as a style tag
    and silently swallows it (e.g. '[domain]' or '[newpass]' vanish, while
    '[ALL]' or '[--no-transitive]' happen to survive by luck of casing) --
    so any literal '[' meant to show an optional argument has to be escaped
    as '\\[' to always render. Applied at print time, after padding is
    computed on the plain (unescaped) text, since the escape's backslash
    doesn't occupy a visible column."""
    return text.replace("[", r"\[")


def show_menu():
    subtitle = _escape_markup_brackets("(tab-completes; '<x>' required, '[x]' optional)")
    print(f"\n[bold white]Lilzey -- available commands[/bold white]  [dim]{subtitle}[/dim]")
    for category, entries in MENU:
        print(f"\n[bold cyan]{category}[/bold cyan]")
        for cmd, usage, desc in entries:
            sig = _escape_markup_brackets(f"{cmd} {usage}".rstrip().ljust(38))
            desc = _escape_markup_brackets(desc)
            print(f"  [bold yellow]{sig}[/bold yellow] [dim]{desc}[/dim]")
def ntlm_bind(server, username, password, domain):
    """NTLM-bind `server` as `username`/`password` for `domain`, trying the
    UPN form (user@domain) first and the guessed-NetBIOS form (NETBIOS\\user,
    via infer_netbios()) as a fallback.

    UPN works whenever the domain's default UPN suffix matches its DNS name
    (true by default for every AD domain unless someone's added/changed UPN
    suffixes), and needs no NetBIOS-name guessing at all -- so it dodges the
    single biggest cause of a false "invalidCredentials" with a genuinely
    correct password: a domain whose real NetBIOS name doesn't match the
    first label of its DNS name (common in real environments), or a `domain`
    argument that was accidentally given as a host's FQDN (e.g.
    'dc01.tri.lab') rather than the domain itself ('tri.lab') -- in the
    latter case infer_netbios() would guess 'DC01', which is wrong.

    Raises LDAPBindError with both attempts' errors if neither works, so the
    caller doesn't have to guess which one mattered.
    """
    from ldap3.core.exceptions import LDAPBindError

    upn_user = f"{username}@{domain}"
    try:
        return Connection(server, user=upn_user, password=password, authentication=NTLM, auto_bind=True)
    except LDAPBindError as upn_err:
        netbios = infer_netbios(domain)
        legacy_user = f"{netbios}\\{username}"
        try:
            return Connection(server, user=legacy_user, password=password, authentication=NTLM, auto_bind=True)
        except LDAPBindError as legacy_err:
            raise LDAPBindError(
                f"tried '{upn_user}' ({upn_err}) and '{legacy_user}' ({legacy_err}). "
                f"If the password is correct, double-check that '{domain}' is the AD "
                f"domain itself (e.g. 'tri.lab'), not a DC's hostname/FQDN (e.g. "
                f"'dc01.tri.lab') -- the NetBIOS-name guess above would be wrong in "
                f"that case too."
            )


def infer_netbios(domain):
    return domain.split('.')[0].upper()
def domain_to_dn(domain):
    return ','.join(f'DC={x}' for x in domain.split('.'))

def check_connection(tree, connected):
    print(f"Decision: {tree.question}")
    if connected:
        print(f" -> [bold green]Yes[/bold green]: {tree.right.question}")
    else:
        print(f" -> [bold red]No[/bold red]: {tree.left.question}")

WELL_KNOWN_SIDS = {
    "S-1-0-0": "Nobody",
    "S-1-1-0": "Everyone",
    "S-1-2-0": "Local",
    "S-1-3-0": "Creator Owner",
    "S-1-3-1": "Creator Group",
    "S-1-5-1": "Dialup",
    "S-1-5-2": "Network",
    "S-1-5-3": "Batch",
    "S-1-5-4": "Interactive",
    "S-1-5-6": "Service",
    "S-1-5-7": "Anonymous Logon",
    "S-1-5-9": "Enterprise Domain Controllers",
    "S-1-5-10": "Self",
    "S-1-5-11": "Authenticated Users",
    "S-1-5-12": "Restricted Code",
    "S-1-5-13": "Terminal Server Users",
    "S-1-5-14": "Remote Interactive Logon",
    "S-1-5-17": "IIS APPPOOL",
    "S-1-5-18": "Local System",
    "S-1-5-19": "NT Authority\\Local Service",
    "S-1-5-20": "NT Authority\\Network Service",
}

def resolve_sid(conn, base_dn, sid):
    """Resolve a SID string to its friendly name."""
    if sid in WELL_KNOWN_SIDS:
        return WELL_KNOWN_SIDS[sid]
    # try LDAP lookup for domain-specific SIDs
    try:
        conn.search(base_dn, f"(objectSid={sid})", attributes=["cn"])
        if conn.entries:
            return str(conn.entries[0].cn)
    except Exception:
        pass
    return sid

def resolve_member_name(conn, base_dn, member):
    """Resolve a member value to a friendly name. Handles both DN and SID formats."""
    if member.startswith("CN="):
        cn = member.split(",")[0].replace("CN=", "")
        # Foreign Security Principals have SIDs as their CN
        if cn.startswith("S-1-"):
            return resolve_sid(conn, base_dn, cn)
        return cn
    if member.startswith("S-1-"):
        return resolve_sid(conn, base_dn, member)
    return member

def sid_to_string(binary_sid):
    """Convert a binary SID (bytes) to its string representation S-1-5-21-..."""
    if isinstance(binary_sid, str):
        return binary_sid
    revision = binary_sid[0]
    sub_authority_count = binary_sid[1]
    authority = int.from_bytes(binary_sid[2:8], byteorder='big')
    subs = []
    for i in range(sub_authority_count):
        offset = 8 + i * 4
        subs.append(int.from_bytes(binary_sid[offset:offset+4], byteorder='little'))
    return f"S-{revision}-{authority}-" + "-".join(str(s) for s in subs)

def generate_strong_password(length=9):
    """Cryptographically random password with at least one upper/lower/digit/symbol.

    AD-safe by construction: avoids quote/backslash characters so the value
    never collides with the unicodePwd '"password"' quoting or shell quoting
    used elsewhere in this tool.
    """
    import secrets
    import string

    if length < 4:
        length = 4  # need room for at least one of each required class

    upper = string.ascii_uppercase
    lower = string.ascii_lowercase
    digits = string.digits
    symbols = "!@#$%^&*()-_=+"
    all_chars = upper + lower + digits + symbols

    required = [
        secrets.choice(upper),
        secrets.choice(lower),
        secrets.choice(digits),
        secrets.choice(symbols),
    ]
    remaining = [secrets.choice(all_chars) for _ in range(length - len(required))]
    pool = required + remaining

    # Fisher-Yates shuffle using the same CSPRNG as the character choices
    # (random.shuffle() is not cryptographically secure; secrets has no
    # shuffle(), so this is the standard secrets-based substitute).
    for i in range(len(pool) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        pool[i], pool[j] = pool[j], pool[i]

    return "".join(pool)


def save_password(password):
    filename = "passwords.txt"

    existing = set()

    if os.path.exists(filename):
        with open(filename, "r") as f:
            existing = {line.strip() for line in f}
    if password in existing:
        print("[bold yellow][!] Password already in list[/bold yellow]")
        return

    with open(filename, "a") as f:
        f.write(password + "\n")

    print(f"[bold green][+] Password saved: {password}[/bold green]")

