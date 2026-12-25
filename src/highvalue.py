# highvalue: find the accounts worth attacking first.
#
# Enumerates membership (including nested, like `groups` does) of the
# well-known privileged groups that actually matter for an AD attack path --
# the same set BloodHound tags as "High Value" plus a few more that are
# easy to miss by hand -- and separately flags AdminSDHolder-protected
# objects (adminCount=1), since those can point at an account that *used*
# to be privileged and still carries a locked-down ACL.
#
# Read-only, prints only. No log file is written on purpose.
from rich import print

from src.structs import Queue
from src.utils import resolve_member_name

# (group sAMAccountName, why an attacker cares)
HIGH_VALUE_GROUPS = [
    ("Domain Admins", "full control of the domain"),
    ("Enterprise Admins", "full control of the entire forest"),
    ("Schema Admins", "can modify the AD schema (persistence / supply-chain-style attacks)"),
    ("Administrators", "local admin on every domain controller"),
    ("Account Operators", "can create/modify most user & group objects, incl. resetting passwords"),
    ("Server Operators", "local admin rights on domain controllers"),
    ("Backup Operators", "backup/restore privilege -- can read any file, incl. NTDS.dit"),
    ("Print Operators", "can log on locally to DCs and load drivers (SeLoadDriverPrivilege)"),
    ("Group Policy Creator Owners", "can create/edit GPOs"),
    ("DnsAdmins", "can load an arbitrary DLL into the DNS service on a DC (SYSTEM RCE)"),
    ("Cert Publishers", "can publish certificates; relevant to AD CS abuse paths"),
    ("Key Admins", "can write msDS-KeyCredentialLink -> Shadow Credentials attack"),
    ("Enterprise Key Admins", "same as Key Admins, but forest-wide"),
    ("Remote Desktop Users", "can RDP into member systems"),
    ("Remote Management Users", "can WinRM (PowerShell remoting) into member systems"),
    ("Hyper-V Administrators", "full control of Hyper-V hosts -- can access any guest VM's disk"),
]


def _expand_group(conn, base_dn, all_groups, seed_members):
    """BFS-expand nested group membership (mirrors list_groups_bfs), deduped."""
    queue = Queue()
    for m in seed_members:
        queue.enqueue(m)

    seen = set()
    resolved = []
    while not queue.is_empty():
        member = queue.dequeue()
        name = resolve_member_name(conn, base_dn, member)
        if name in seen:
            continue
        seen.add(name)
        resolved.append(name)
        if name in all_groups:
            for sub in all_groups[name]:
                queue.enqueue(sub)
    return resolved


def check_high_value(conn, base_dn):
    print("\n[bold red]==> High-value groups[/bold red]")

    # One search for every group's name + member list, same approach as
    # `groups` (list_groups_bfs) -- cheap, and lets nested membership resolve
    # without a search per group.
    conn.search(base_dn, "(objectClass=group)", attributes=["cn", "member"])
    all_groups = {}
    for entry in conn.entries:
        name = str(entry.cn)
        members = entry.member.values if "member" in entry else []
        all_groups[name] = members

    found_any = False
    for group_name, blurb in HIGH_VALUE_GROUPS:
        if group_name not in all_groups:
            continue
        found_any = True
        print(f"\n[bold red]{group_name}[/bold red] [dim]- {blurb}[/dim]")
        members = _expand_group(conn, base_dn, all_groups, all_groups[group_name])
        if not members:
            print("  [dim](no members)[/dim]")
            continue
        for name in members:
            print(f"  [bold yellow]|_ {name}[/bold yellow]")

    if not found_any:
        print("[yellow][!] None of the well-known high-value groups exist in this domain.[/yellow]")

    # Bonus: AdminSDHolder-protected objects. adminCount=1 sticks even after
    # an account is pulled out of a protected group, so this can surface a
    # privileged account that membership-based enumeration above just missed.
    print("\n[bold red]==> Protected objects (adminCount=1)[/bold red] "
          "[dim]- privileged now, or in the past, with AdminSDHolder still locking down the ACL[/dim]")
    conn.search(
        base_dn,
        "(&(|(objectCategory=person)(objectCategory=group))(adminCount=1))",
        attributes=["sAMAccountName", "cn", "objectClass"],
    )
    if not conn.entries:
        print("  [dim](none found)[/dim]")
        return

    for entry in conn.entries:
        classes = entry.objectClass.values if "objectClass" in entry else []
        kind = "group" if "group" in classes else ("computer" if "computer" in classes else "user")
        name = str(entry.sAMAccountName) if "sAMAccountName" in entry else str(entry.cn)
        print(f"  [bold magenta]|_ {name}[/bold magenta] [dim]({kind})[/dim]")
