# get-network: dump AD-integrated DNS records from the MicrosoftDNS LDAP partition.
# DNS record structures from [MS-DNSP] (credit @mpgn_x64, @dirkjanm/adidnsdump).
import os
import re
import socket
from datetime import datetime
from struct import unpack

from ldap3 import Server, Connection, ALL
from impacket.structure import Structure
from rich import print


RECORD_TYPE_MAPPING = {
    0: "ZERO",
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
}

ZERO = 0
A = 1
NS = 2
CNAME = 5
SOA = 6
PTR = 12
MX = 15
TXT = 16
AAAA = 28
SRV = 33


class DNS_RECORD(Structure):
    """dnsRecord - used in LDAP. [MS-DNSP] section 2.3.2.2."""
    structure = (
        ("DataLength", "<H-Data"),
        ("Type", "<H"),
        ("Version", "B=5"),
        ("Rank", "B"),
        ("Flags", "<H=0"),
        ("Serial", "<L"),
        ("TtlSeconds", ">L"),
        ("Reserved", "<L=0"),
        ("TimeStamp", "<L=0"),
        ("Data", ":"),
    )


class DNS_COUNT_NAME(Structure):
    """DNS_COUNT_NAME, used for FQDNs stored in LDAP. [MS-DNSP] section 2.2.2.2.2."""
    structure = (("Length", "B-RawName"), ("LabelCount", "B"), ("RawName", ":"))

    def toFqdn(self):
        ind = 0
        labels = []
        for _i in range(self["LabelCount"]):
            nextlen = unpack("B", self["RawName"][ind:ind + 1])[0]
            labels.append(self["RawName"][ind + 1:ind + 1 + nextlen].decode("utf-8"))
            ind += nextlen + 1
        # For the final dot
        labels.append("")
        return ".".join(labels)


class DNS_RPC_RECORD_NODE_NAME(Structure):
    """[MS-DNSP] section 2.2.2.2.4.2."""
    structure = (("nameNode", ":", DNS_COUNT_NAME),)


class DNS_RPC_RECORD_A(Structure):
    """[MS-DNSP] section 2.2.2.2.4.1."""
    structure = (("address", ":"),)

    def formatCanonical(self):
        return socket.inet_ntoa(self["address"])


class DNS_RPC_RECORD_AAAA(Structure):
    """[MS-DNSP] section 2.2.2.2.4.17."""
    structure = (("ipv6Address", "16s"),)

    def formatCanonical(self):
        return socket.inet_ntop(socket.AF_INET6, self["ipv6Address"])


def ldap2domain(base_dn):
    return re.sub(r",DC=", ".", base_dn[base_dn.lower().find("dc="):], flags=re.IGNORECASE)[3:]


def _sanitize_path_component(value):
    return re.sub(r'[<>:"/\\|?*\x00-\x1f]', "_", value)


def _get_attr_value(entry, name):
    try:
        if name in entry:
            return entry[name].value
    except Exception:
        pass
    return None


def _get_raw_values(entry, name):
    try:
        if name in entry and entry[name].raw_values:
            return list(entry[name].raw_values)
    except Exception:
        pass
    return []


def parse_options(args):
    """Parse ALL=true / ONLY_HOSTS=true (also bare flags) from command args.

    Returns (show_all, show_hosts, target, unknown).
    """
    show_all = False
    show_hosts = False
    target = None
    unknown = []

    for arg in args:
        low = arg.lower()
        if low in ("all", "all=true", "all=1", "all=yes"):
            show_all = True
        elif low in ("all=false", "all=0", "all=no"):
            show_all = False
        elif low in ("only_hosts", "only_hosts=true", "only_hosts=1", "only_hosts=yes", "only-hosts"):
            show_hosts = True
        elif low in ("only_hosts=false", "only_hosts=0", "only_hosts=no"):
            show_hosts = False
        elif target is None and not low.startswith(("all=", "only_hosts=", "only-hosts=")):
            target = arg
        else:
            unknown.append(arg)

    return show_all, show_hosts, target, unknown


def _anonymous_connect(target):
    """Bind anonymously to a DC (IP or FQDN) and return (conn, base_dn)."""
    server = Server(target, get_info=ALL)
    conn = Connection(server, auto_bind=True)
    base_dn = None
    try:
        others = server.info.other
        val = others.get("defaultNamingContext") or others.get("namingContexts")
        if val:
            base_dn = str(val[0]) if isinstance(val, (list, tuple)) else str(val)
    except Exception:
        pass
    if not base_dn:
        try:
            conn.search("", "(objectClass=*)", attributes=["defaultNamingContext"],
                        search_scope="BASE")
            if conn.entries:
                base_dn = str(conn.entries[0]["defaultNamingContext"])
        except Exception:
            pass
    if not base_dn:
        conn.unbind()
        raise Exception("could not read defaultNamingContext from RootDSE")
    return conn, base_dn


def get_network(conn, base_dn, show_all=False, show_hosts=False, target=None, domain=None):
    """Query all DNS records (and corresponding IPs) for the domain."""
    zone = ldap2domain(base_dn)
    dns_root = f"CN=MicrosoftDNS,DC=DomainDnsZones,{base_dn}"
    search_target = f"DC={zone},{dns_root}"
    print("[*] Querying zone for records")

    conn.search(
        search_base=search_target,
        search_filter="(DC=*)",
        attributes=["dnsRecord", "dNSTombstoned", "name"],
        paged_size=1000,
    )

    outdata = []
    for entry in conn.entries:
        recordname = _get_attr_value(entry, "name")
        if recordname is None:
            # Fall back to the RDN of the DNS node
            recordname = entry.entry_dn.split(",", 1)[0]
            if recordname.upper().startswith("DC="):
                recordname = recordname[3:]
        recordname = str(recordname)

        if recordname in ("DomainDnsZones", "ForestDnsZones"):
            continue

        raw_records = _get_raw_values(entry, "dnsRecord")
        for raw in raw_records:
            try:
                record = bytes(raw) if not isinstance(raw, bytes) else raw
                dr = DNS_RECORD(record)
                rtype = dr["Type"]

                if rtype == A:
                    address = DNS_RPC_RECORD_A(dr["Data"])
                    outdata.append({
                        "name": recordname,
                        "type": RECORD_TYPE_MAPPING[rtype],
                        "value": address.formatCanonical(),
                    })
                elif rtype in (CNAME, NS, PTR) and (show_all or show_hosts):
                    address = DNS_RPC_RECORD_NODE_NAME(dr["Data"])
                    outdata.append({
                        "name": recordname,
                        "type": RECORD_TYPE_MAPPING[rtype],
                        "value": address["nameNode"].toFqdn(),
                    })
                elif rtype == AAAA:
                    address = DNS_RPC_RECORD_AAAA(dr["Data"])
                    outdata.append({
                        "name": recordname,
                        "type": RECORD_TYPE_MAPPING[rtype],
                        "value": address.formatCanonical(),
                    })
            except Exception:
                # Skip malformed/unsupported records
                continue

    # Filter duplicate IPs unless ALL / ONLY_HOSTS is set
    if not (show_all or show_hosts):
        seen_ips = set()
        outdata = [x for x in outdata if not (x["value"] in seen_ips or seen_ips.add(x["value"]))]

    print(f"[bold cyan]Found {len(outdata)} records[/bold cyan]")

    log_domain = domain or zone
    log_dir = os.path.join(os.getcwd(), "logs")
    os.makedirs(log_dir, exist_ok=True)
    filename = _sanitize_path_component(
        f"{log_domain}_network_{datetime.now().strftime('%Y-%m-%d_%H%M%S')}.log"
    )
    path = os.path.join(log_dir, filename)

    with open(path, "w") as outfile:
        for row in outdata:
            fqdn = f"{row['name']}.{zone}"
            if show_hosts:
                outfile.write(f"{fqdn}\n")
            elif show_all:
                outfile.write(f"{fqdn} \t {row['value']}\n")
            else:
                outfile.write(f"{row['value']}\n")

    print(f"[bold green][+] Dumped {len(outdata)} records to {path}[/bold green]")
    if not show_all and not show_hosts:
        print(f"[*] To extract CIDR from the {len(outdata)} ip, run the following command: "
              f"cat {path} | mapcidr -aa -silent | mapcidr -a -silent")

    return outdata, path


def run_get_network(args, session=None, domain=None):
    """Entry point for the shell `get-network` command.

    Usage:
        get-network <DCIP|FQDN> [ALL=true] [ONLY_HOSTS=true]
        get-network [ALL=true] [ONLY_HOSTS=true]   (uses active session)
    """
    show_all, show_hosts, target, unknown = parse_options(args)
    if unknown:
        print(f"[yellow][!] Ignoring unrecognized option(s): {' '.join(unknown)}[/yellow]")

    conn = None
    base_dn = None
    own_conn = False

    use_session = False
    if session:
        if target is None:
            use_session = True
        else:
            session_variants = {
                str(session.get("ip", "")).lower(),
                str(session.get("domain", "")).lower(),
            }
            try:
                hostname = session["conn"].server.info.other.get("dnsHostName")
                if hostname:
                    hostname = hostname[0] if isinstance(hostname, (list, tuple)) else hostname
                    session_variants.add(str(hostname).lower())
            except Exception:
                pass
            if target.lower() in session_variants:
                use_session = True

    if use_session:
        conn = session["conn"]
        base_dn = session["base_dn"]
        domain = session.get("domain", domain)
    else:
        if target is None:
            print("Usage: get-network <DCIP|FQDN> [ALL=true] [ONLY_HOSTS=true]")
            print("       get-network [ALL=true] [ONLY_HOSTS=true]  (with active session)")
            return
        try:
            print(f"[*] Connecting anonymously to {target}...")
            conn, base_dn = _anonymous_connect(target)
            own_conn = True
        except Exception as e:
            print(f"[bold red][-] Failed to query {target}: {e}[/bold red]")
            return

    try:
        get_network(conn, base_dn, show_all=show_all, show_hosts=show_hosts,
                    target=target, domain=domain)
    except Exception as e:
        print(f"[bold red][-] Error querying DNS records: {e}[/bold red]")
    finally:
        if own_conn:
            try:
                conn.unbind()
            except Exception:
                pass
