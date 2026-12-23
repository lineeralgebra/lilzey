# logonHours: reset a user's allowed logon schedule to unrestricted (all hours).
# AD stores logonHours as a 21-byte octet string (168 bits): 3 bytes per day
# (Sunday..Saturday), one bit per hour, in UTC. Setting every bit to 1 (21x 0xFF)
# means "allowed to log on at any hour", equivalent to bloodyAD:
#   bloodyAD --host <DC> -d <domain> -u <user> -p '<pass>' [-k] \
#       set object <target> logonHours -v '////////////////////////////' --raw --b64
# Hashcat-style: no hashes involved; this simply clears the logon-hours restriction.
from base64 import b64encode

from rich import print

LOGON_HOURS_LENGTH = 21
ALL_HOURS = b"\xff" * LOGON_HOURS_LENGTH
ALL_HOURS_B64 = b64encode(ALL_HOURS).decode()
DAY_NAMES = ("Sun", "Mon", "Tue", "Wed", "Thu", "Fri", "Sat")


def _escape_filter_chars(value):
    """Escape RFC 4515 special characters for safe LDAP filter embedding."""
    out = []
    for ch in str(value):
        if ch in "\\*()\x00":
            out.append("\\%02x" % ord(ch))
        else:
            out.append(ch)
    return "".join(out)


def decode_logon_hours(raw):
    """Decode a 21-byte logonHours value into 7 days of (start_hour, end_hour) UTC ranges.

    Byte layout: byte = day * 3 + hour // 8, bit = hour % 8 (day 0 = Sunday).
    Hours are UTC; end_hour is exclusive (24 means through 23:00).
    """
    raw = bytes(raw or b"")
    if len(raw) != LOGON_HOURS_LENGTH:
        raise ValueError(
            f"logonHours must be {LOGON_HOURS_LENGTH} bytes, got {len(raw)}"
        )

    schedule = []
    for day in range(7):
        ranges = []
        start = None
        for hour in range(24):
            bit_index = day * 24 + hour
            byte = raw[bit_index // 8]
            allowed = bool(byte & (1 << (bit_index % 8)))
            if allowed and start is None:
                start = hour
            elif not allowed and start is not None:
                ranges.append((start, hour))
                start = None
        if start is not None:
            ranges.append((start, 24))
        schedule.append(ranges)
    return schedule


def is_all_hours(raw):
    """True when raw is the 21-byte all-0xFF logonHours value (unrestricted)."""
    return raw is not None and bytes(raw) == ALL_HOURS


def format_logon_hours(raw):
    """Return a human-readable summary of a logonHours value (UTC)."""
    if raw is None:
        return "not set (unrestricted)"
    raw = bytes(raw)
    if len(raw) != LOGON_HOURS_LENGTH:
        return f"unexpected length {len(raw)} bytes (hex: {raw.hex()})"
    if is_all_hours(raw):
        return "unrestricted (all 168 hours allowed, UTC)"

    schedule = decode_logon_hours(raw)
    lines = []
    total = 0
    for day_name, ranges in zip(DAY_NAMES, schedule):
        if not ranges:
            lines.append(f"      {day_name}: none")
            continue
        labels = []
        for start, end in ranges:
            total += end - start
            end_label = "24:00" if end == 24 else f"{end:02d}:00"
            labels.append(f"{start:02d}:00-{end_label}")
        lines.append(f"      {day_name}: " + ", ".join(labels))
    header = f"{total}/168 hours allowed (UTC)"
    return header + "\n" + "\n".join(lines)


def fix_logon_hours(conn, base_dn, target_user):
    """Set target_user's logonHours to 21x 0xFF so logon is allowed at all hours.

    Returns True on success (or when the account is already unrestricted), False
    when the user was not found or the LDAP modify failed.
    """
    from ldap3 import MODIFY_REPLACE

    escaped_user = _escape_filter_chars(target_user)
    conn.search(
        base_dn,
        f"(sAMAccountName={escaped_user})",
        attributes=["distinguishedName", "sAMAccountName", "logonHours"],
    )
    if not conn.entries:
        print(f"[bold red][-] Could not find user '{target_user}'[/bold red]")
        return False

    entry = conn.entries[0]
    try:
        target_dn = str(entry.distinguishedName)
    except Exception:
        target_dn = str(entry.distinguishedName.value)
    try:
        sam = str(entry.sAMAccountName)
    except Exception:
        sam = target_user

    current_raw = None
    if "logonHours" in entry:
        raw_values = getattr(entry["logonHours"], "raw_values", None) or []
        if raw_values:
            current_raw = bytes(raw_values[0])

    print(f"[*] Target: {sam} ({target_dn})")
    if current_raw is not None:
        print(f"[*] Current logonHours: {format_logon_hours(current_raw)}")
        print(f"[*] Current logonHours (hex): {current_raw.hex()}")
    else:
        print(f"[*] Current logonHours: {format_logon_hours(current_raw)}")

    if current_raw is None or is_all_hours(current_raw):
        print(f"[bold yellow][!] {sam} already has unrestricted logon hours; nothing to change.[/bold yellow]")
        return True

    conn.modify(target_dn, {"logonHours": [(MODIFY_REPLACE, [ALL_HOURS])]})
    result = getattr(conn, "result", {}) or {}
    if result.get("result") == 0:
        print(f"[bold green][+] Fixed logonHours for {sam}: logon allowed at all hours (UTC).[/bold green]")
        print(f"[*] New logonHours: {format_logon_hours(ALL_HOURS)}")
        print(f"[*] Equivalent bloodyAD value: -v '{ALL_HOURS_B64}' --raw --b64")
        return True

    description = result.get("description") or result.get("message") or "unknown error"
    print(f"[bold red][-] Failed to update logonHours for {target_user}: {description}[/bold red]")
    if result.get("result") == 50:
        print(
            "[bold yellow][!] The session account lacks permission to modify logonHours "
            "(insufficientAccessRights). You need WriteProperty on logonHours or GenericAll/GenericWrite on the user.[/bold yellow]"
        )
    return False
