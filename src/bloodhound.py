# bloodhound: BloodHound CE data collector for the active LDAP session.
#
# Collects domains, trusts, users, computers, groups, GPOs, OUs and containers
# (including ownership/DACL-derived ACEs) from the current ldap3 connection and
# writes BloodHound v5 JSON files into <UTC>_Bloodhound.zip, ready to import
# into BloodHound CE.
#
# Behaviour mirrors the collector used by badldap / bloodyAD
# (`bloodyAD ... get bloodhound [--transitive] [--path DIR]`) and NetExec's
# ldap/bloodhound.py, which itself builds on BloodHound.py (Dirk-jan Mollema /
# Fox-IT) for ACL parsing and schema data.
#
# Every object type (domains, trusts, users, computers, groups, GPOs, OUs,
# containers, ACL/ownership edges) is always collected in one pass; the only
# knob is whether trust-following is attempted too, and that's on by default
# here (same end result as `bloodyAD ... get bloodhound --transitive`), so a
# bare `bloodhound` already does the full, all-methods collection.
#
# Usage from the shell:
#     bloodhound [--path <dir>] [--no-transitive]
import base64
import datetime
import json
import os
import re
import shutil
import ssl
import tempfile
import zipfile
from binascii import unhexlify
from struct import pack, unpack

from ldap3 import ALL, BASE, KERBEROS, NTLM, SASL, SUBTREE, Connection, Server, Tls
from ldap3.protocol.microsoft import security_descriptor_control
from impacket.ldap.ldaptypes import LDAP_SID, SR_SECURITY_DESCRIPTOR
from rich import print


# ---------------------------------------------------------------------------
# Constants
# ---------------------------------------------------------------------------

FUNCTIONAL_LEVELS = {
    0: "2000 Mixed/Native",
    1: "2003 Interim",
    2: "2003",
    3: "2008",
    4: "2008 R2",
    5: "2012",
    6: "2012 R2",
    7: "2016",
}

# ACCESS_MASK values as used by Active Directory when *reading* security
# descriptors (BloodHound/badldap mapped constants, not the raw generic bits).
M_GENERIC_ALL = 0x000F01FF
M_GENERIC_WRITE = 0x00020028
M_WRITE_OWNER = 0x00080000
M_WRITE_DACL = 0x00040000
M_ADS_CONTROL_ACCESS = 0x00000100
M_ADS_WRITE_PROP = 0x00000020
M_ADS_READ_PROP = 0x00000010
M_ADS_SELF = 0x00000008

# ACE header flags
ACE_INHERIT_ONLY = 0x08
ACE_INHERITED = 0x10
# ACCESS_ALLOWED_OBJECT_ACE body flags
ACE_OBJECT_TYPE_PRESENT = 0x01
ACE_INHERITED_OBJECT_TYPE_PRESENT = 0x02

# User-Account-Control flags
UAC_ACCOUNTDISABLE = 0x00000002
UAC_PASSWD_NOTREQD = 0x00000020
UAC_DONT_EXPIRE_PASSWD = 0x00010000
UAC_TRUSTED_FOR_DELEGATION = 0x00080000
UAC_NOT_DELEGATED = 0x00100000
UAC_DONT_REQUIRE_PREAUTH = 0x00400000
UAC_TRUSTED_TO_AUTH_FOR_DELEGATION = 0x01000000

# TrustAttributes flags (MS-ADTS 6.1.6.7.9)
TRUST_NON_TRANSITIVE = 0x00000001
TRUST_QUARANTINED_DOMAIN = 0x00000004
TRUST_FOREST_TRANSITIVE = 0x00000008
TRUST_CROSS_ORGANIZATION = 0x00000010
TRUST_WITHIN_FOREST = 0x00000020
TRUST_TREAT_AS_EXTERNAL = 0x00000040

BH_TRUST_DIR_NAMING = {0: "Disabled", 1: "Inbound", 2: "Outbound", 3: "Bidirectional"}

GROUP_HIGHVALUE_SIDS = [
    "S-1-5-32-544",  # Administrators
    "S-1-5-32-550",  # Print Operators
    "S-1-5-32-549",  # Server Operators
    "S-1-5-32-551",  # Backup Operators
    "S-1-5-32-548",  # Account Operators
]

# Attribute lists used for each collector query (mirrors badldap client getters)
MSADINFO_ATTRS = [
    "auditingPolicy", "creationTime", "dc", "distinguishedName", "forceLogoff",
    "instanceType", "lockoutDuration", "lockOutObservationWindow",
    "lockoutThreshold", "masteredBy", "maxPwdAge", "minPwdAge", "minPwdLength",
    "name", "nextRid", "nTSecurityDescriptor", "objectCategory", "objectClass",
    "objectGUID", "objectSid", "pwdHistoryLength", "pwdProperties", "serverState",
    "systemFlags", "uASCompat", "uSNChanged", "uSNCreated", "whenChanged",
    "whenCreated", "rIDManagerReference", "msDS-Behavior-Version", "description",
    "isDeleted", "gPLink", "ms-DS-MachineAccountQuota",
]

MSADUSER_ATTRS = [
    "accountExpires", "badPasswordTime", "badPwdCount", "cn", "codePage",
    "countryCode", "displayName", "distinguishedName", "givenName", "initials",
    "lastLogoff", "lastLogon", "lastLogonTimestamp", "logonCount", "name",
    "description", "objectCategory", "objectClass", "objectGUID", "objectSid",
    "primaryGroupID", "pwdLastSet", "sAMAccountName", "sAMAccountType", "sn",
    "userAccountControl", "userPrincipalName", "whenChanged", "whenCreated",
    "memberOf", "member", "servicePrincipalName", "msDS-AllowedToDelegateTo",
    "adminCount", "isDeleted", "mail", "title", "homeDirectory",
    "unixUserPassword", "userPassword", "unicodePwd", "scriptPath", "sIDHistory",
]

MSADMACHINE_ATTRS = [
    "accountExpires", "badPasswordTime", "badPwdCount", "cn", "description",
    "codePage", "countryCode", "displayName", "distinguishedName",
    "dNSHostName", "instanceType", "isCriticalSystemObject", "lastLogoff",
    "lastLogon", "lastLogonTimestamp", "logonCount", "localPolicyFlags",
    "msDS-SupportedEncryptionTypes", "name", "objectCategory", "objectClass",
    "objectGUID", "objectSid", "operatingSystem", "operatingSystemVersion",
    "primaryGroupID", "pwdLastSet", "sAMAccountName", "sAMAccountType", "sn",
    "userAccountControl", "whenChanged", "whenCreated", "servicePrincipalName",
    "msDS-AllowedToDelegateTo", "msDS-AllowedToActOnBehalfOfOtherIdentity",
    "operatingSystemServicePack", "isDeleted",
    "sIDHistory",
]

# LAPS-related attributes are schema-extension-dependent: on a domain where the
# relevant schema class/attribute was never installed, the DC rejects an LDAP
# search that names an attribute it doesn't recognize with "invalid attribute
# type", which aborts the *whole* search (not just that field). So these are
# never added to MSADMACHINE_ATTRS unconditionally; see _laps_attrs() below,
# which only requests the ones collect_schema() confirmed exist.
LEGACY_LAPS_ATTR = "ms-Mcs-AdmPwdExpirationTime"
WINDOWS_LAPS_ATTR = "msLAPS-PasswordExpirationTime"

MSADGROUP_ATTRS = [
    "cn", "distinguishedName", "objectGUID", "objectSid", "groupType",
    "instanceType", "name", "member", "sAMAccountName", "systemFlags",
    "whenChanged", "whenCreated", "description", "nTSecurityDescriptor",
    "sAMAccountType", "adminCount", "isDeleted",
]

MSADOU_ATTRS = [
    "description", "distinguishedName", "dSCorePropagationData", "gPLink",
    "instanceType", "isCriticalSystemObject", "name", "nTSecurityDescriptor",
    "objectCategory", "objectClass", "objectGUID", "ou",
    "showInAdvancedViewOnly", "systemFlags", "uSNChanged", "uSNCreated",
    "whenChanged", "whenCreated", "isDeleted",
]

MSADCONTAINER_ATTRS = [
    "distinguishedName", "name", "objectGUID", "isCriticalSystemObject",
    "objectClass", "objectCategory", "isDeleted", "description", "whenCreated",
]

MSADGPO_ATTRS = [
    "cn", "displayName", "distinguishedName", "flags", "gPCFileSysPath",
    "gPCFunctionalityVersion", "gPCMachineExtensionNames",
    "gPCUserExtensionNames", "objectClass", "objectGUID", "systemFlags",
    "versionNumber", "whenChanged", "whenCreated", "isDeleted", "description",
]

MSADDOMAINTRUST_ATTRS = [
    "sn", "cn", "objectClass", "distinguishedName", "nTSecurityDescriptor",
    "objectGUID", "instanceType", "whenCreated", "whenChanged", "name",
    "securityIdentifier", "trustDirection", "trustPartner", "trustPosixOffset",
    "trustType", "trustAttributes", "flatName", "dSCorePropagationData",
]


# ---------------------------------------------------------------------------
# Small helpers (binary GUID/SID conversion, timestamps, DN utilities)
# ---------------------------------------------------------------------------

def bin_to_string(uuid):
    """Convert a 16-byte binary GUID/SID-schema-GUID to its dashed string form."""
    uuid = bytes(uuid)
    uuid1, uuid2, uuid3 = unpack("<LHH", uuid[:8])
    uuid4, uuid5, uuid6 = unpack(">HHL", uuid[8:16])
    return "%08X-%04X-%04X-%04X-%04X%08X" % (
        uuid1, uuid2, uuid3, uuid4, uuid5, uuid6
    )


def string_to_bin(uuid):
    """Convert a dashed GUID string to binary (AD objectGUID byte order)."""
    if isinstance(uuid, (bytes, bytearray)):
        return bytes(uuid)
    if "-" not in uuid:
        return unhexlify(uuid)
    matches = re.match(
        r"([\dA-Fa-f]{8})-([\dA-Fa-f]{4})-([\dA-Fa-f]{4})-([\dA-Fa-f]{4})-([\dA-Fa-f]{4})([\dA-Fa-f]{8})",
        uuid,
    )
    if matches is None:
        raise ValueError("Invalid GUID: %s" % uuid)
    uuid1, uuid2, uuid3, uuid4, uuid5, uuid6 = [int(x, 16) for x in matches.groups()]
    out = pack("<LHH", uuid1, uuid2, uuid3)
    out += pack(">HHL", uuid4, uuid5, uuid6)
    return out


def bh_dt_convert(dt):
    """datetime -> unix timestamp (badldap/bh_dt_convert semantics, tolerant of
    None / 0 / "0" / "" and of GeneralizedTime or ISO strings."""
    if dt is None or dt == 0 or dt == "0" or dt == "":
        return -1
    if isinstance(dt, datetime.datetime):
        try:
            if dt.tzinfo is None:
                dt = dt.replace(tzinfo=datetime.timezone.utc)
            return max(0, int(dt.timestamp()))
        except (OverflowError, OSError, ValueError):
            return -1
    if isinstance(dt, (int, float)):
        return max(0, int(dt))
    if isinstance(dt, (bytes, bytearray)):
        dt = bytes(dt).decode("utf-8", "replace")
    if isinstance(dt, str):
        s = dt.strip()
        if s in ("", "0"):
            return -1
        try:
            return max(0, int(s))
        except ValueError:
            pass
        try:
            if s.endswith("Z"):
                s = s[:-1] + "+00:00"
            if len(s) >= 14 and s[:14].isdigit():
                parsed = datetime.datetime.strptime(s[:14], "%Y%m%d%H%M%S").replace(
                    tzinfo=datetime.timezone.utc)
            else:
                parsed = datetime.datetime.fromisoformat(s)
                if parsed.tzinfo is None:
                    parsed = parsed.replace(tzinfo=datetime.timezone.utc)
            return max(0, int(parsed.timestamp()))
        except Exception:
            return -1
    return -1


def reverse_dn_components(dn):
    return ",".join(reversed(dn.split(","))).upper()


def explode_dn(dn):
    parts = []
    esc = False
    part = ""
    for char in dn:
        if esc:
            part += char
            esc = False
        elif char == "\\":
            esc = True
            part += char
        elif char == ",":
            if part:
                parts.append(part)
                part = ""
        else:
            part += char
    if part:
        parts.append(part)
    return parts


def parse_gplink_string(linkstr):
    if not linkstr:
        return
    if isinstance(linkstr, (list, tuple)):
        linkstr = linkstr[0] if linkstr else ""
    for links in str(linkstr).split("[LDAP://")[1:]:
        parts = links.rstrip("][").split(";")
        if len(parts) < 2:
            continue
        try:
            options = int(parts[1])
        except ValueError:
            options = 0
        yield parts[0], options


def is_filtered_container(containerdn):
    if not containerdn:
        return False
    up = containerdn.upper()
    if "CN=DOMAINUPDATES,CN=SYSTEM,DC=" in up:
        return True
    if "CN=POLICIES,CN=SYSTEM,DC=" in up and (
        up.startswith("CN=USER") or up.startswith("CN=MACHINE")
    ):
        return True
    return False


def is_filtered_container_child(containerdn):
    if not containerdn:
        return False
    up = containerdn.upper()
    if "CN=PROGRAM DATA,DC=" in up:
        return True
    if "CN=SYSTEM,DC=" in up:
        return True
    return False


def _sid_to_str(value):
    if value is None:
        return ""
    if isinstance(value, str):
        return value
    if isinstance(value, (bytes, bytearray)):
        try:
            return LDAP_SID(data=bytes(value)).formatCanonical()
        except Exception:
            try:
                return bytes(value).decode("utf-8", "replace")
            except Exception:
                return ""
    fn = getattr(value, "formatCanonical", None)
    if callable(fn):
        try:
            return fn()
        except Exception:
            pass
    return str(value)


def _guid_from_raw(raw):
    if raw is None:
        return ""
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) >= 16:
            try:
                return bin_to_string(raw[:16])
            except Exception:
                return ""
        return ""
    if isinstance(raw, str):
        return raw
    return ""


def _json_default(obj):
    if isinstance(obj, (bytes, bytearray)):
        try:
            return bytes(obj).decode("utf-8")
        except UnicodeDecodeError:
            return bytes(obj).decode("latin-1", "replace")
    if isinstance(obj, datetime.datetime):
        try:
            return max(0, int(obj.timestamp()))
        except Exception:
            return -1
    fn = getattr(obj, "formatCanonical", None)
    if callable(fn):
        try:
            return fn()
        except Exception:
            pass
    return str(obj)


def _domain_from_base_dn(base_dn):
    parts = []
    for piece in (base_dn or "").split(","):
        piece = piece.strip()
        if piece.lower().startswith("dc="):
            parts.append(piece.split("=", 1)[1])
    return ".".join(parts).lower()


# ---------------------------------------------------------------------------
# ACL helpers (ported from BloodHound.py's acls.py, impacket structures)
# ---------------------------------------------------------------------------

def build_relation(sid, relation, acetype="", inherited=False):
    if acetype != "":
        raise ValueError("BH 4.0 incompatible output called")
    return {"rightname": relation, "sid": sid, "inherited": inherited}


def parse_binary_acl(dn, entry, entrytype, acl, objecttype_guid_map):
    """Parse a binary security descriptor (nTSecurityDescriptor) into a list of
    {'rightname','sid','inherited'} relations. Mutates entry['IsACLProtected'].

    Uses impacket's SR_SECURITY_DESCRIPTOR / ACE structures and the same
    right-mapping logic as BloodHound.py / badldap's parse_binary_acl.
    """
    if not acl:
        return dn, entry, []
    if isinstance(acl, memoryview):
        acl = acl.tobytes()
    if isinstance(acl, str):
        acl = acl.encode("latin-1", "replace")

    sd = SR_SECURITY_DESCRIPTOR()
    sd.fromString(bytes(acl))

    entry["IsACLProtected"] = bool(int(sd["Control"]) & 0x1000)
    relations = []

    ignoresids = ["S-1-3-0", "S-1-5-18", "S-1-5-10"]

    # Owner -> Owns
    owner = sd["OwnerSid"]
    if not isinstance(owner, (bytes, bytearray)) and owner:
        osid = _sid_to_str(owner)
        if osid and osid not in ignoresids:
            relations.append(build_relation(osid, "Owns", inherited=False))

    dacl = sd["Dacl"]
    if isinstance(dacl, (bytes, bytearray)) or not hasattr(dacl, "aces"):
        return dn, entry, relations

    haslaps = bool(entry.get("Properties", {}).get("haslaps"))
    schema = objecttype_guid_map or {}

    for ace in dacl.aces:
        try:
            acetype = int(ace["AceType"])
        except Exception:
            continue
        if acetype not in (0x05, 0x00):
            # Only ACCESS_ALLOWED_OBJECT_ACE and ACCESS_ALLOWED_ACE matter
            continue
        body = ace["Ace"]
        sid = _sid_to_str(body["Sid"])
        if sid in ignoresids:
            continue

        aceflags = int(ace["AceFlags"])
        is_inherited = bool(aceflags & ACE_INHERITED)
        inherit_only = bool(aceflags & ACE_INHERIT_ONLY)
        mask = _ace_mask(body)

        if acetype == 0x05:
            # ACCESS_ALLOWED_OBJECT_ACE
            if (not is_inherited) and inherit_only:
                # ACE only applies to children, not to this object
                continue

            has_obj_type = _body_has_flag(body, ACE_OBJECT_TYPE_PRESENT)
            has_inh_type = _body_has_flag(body, ACE_INHERITED_OBJECT_TYPE_PRESENT)

            if is_inherited and has_inh_type:
                if not ace_applies(_body_guid_str(body, "InheritedObjectType"), entrytype, schema):
                    continue

            # Generic access masks first
            if (_has_priv(mask, M_GENERIC_ALL) or _has_priv(mask, M_WRITE_DACL) or
                    _has_priv(mask, M_WRITE_OWNER) or _has_priv(mask, M_GENERIC_WRITE)):
                # If restricted to specific object type, it has to apply to us
                if has_obj_type and not ace_applies(_body_guid_str(body, "ObjectType"), entrytype, schema):
                    continue
                if _has_priv(mask, M_GENERIC_ALL):
                    if (entrytype == "computer" and has_obj_type and haslaps
                            and "ms-mcs-admpwd" in schema
                            and _body_guid_str(body, "ObjectType") == schema.get("ms-mcs-admpwd")):
                        relations.append(build_relation(sid, "ReadLAPSPassword", inherited=is_inherited))
                    else:
                        relations.append(build_relation(sid, "GenericAll", inherited=is_inherited))
                    continue
                if _has_priv(mask, M_GENERIC_WRITE):
                    relations.append(build_relation(sid, "GenericWrite", inherited=is_inherited))
                    if entrytype not in ("domain", "computer"):
                        continue
                if _has_priv(mask, M_WRITE_DACL):
                    relations.append(build_relation(sid, "WriteDacl", inherited=is_inherited))
                if _has_priv(mask, M_WRITE_OWNER):
                    relations.append(build_relation(sid, "WriteOwner", inherited=is_inherited))

            # Property write privileges
            if _has_priv(mask, M_ADS_WRITE_PROP):
                if entrytype in ("user", "group", "computer", "gpo") and not has_obj_type:
                    relations.append(build_relation(sid, "GenericWrite", inherited=is_inherited))
                if entrytype == "group" and can_write_property(body, has_obj_type, EXTRIGHTS_GUID_MAPPING["WriteMember"]):
                    relations.append(build_relation(sid, "AddMember", inherited=is_inherited))
                if entrytype == "computer" and can_write_property(body, has_obj_type, EXTRIGHTS_GUID_MAPPING["AllowedToAct"]):
                    relations.append(build_relation(sid, "AddAllowedToAct", inherited=is_inherited))
                if entrytype == "computer" and can_write_property(body, has_obj_type, EXTRIGHTS_GUID_MAPPING["UserAccountRestrictionsSet"]) \
                        and not sid.endswith("-512"):
                    relations.append(build_relation(sid, "WriteAccountRestrictions", inherited=is_inherited))
                if entrytype == "organizational-unit" and can_write_property(body, has_obj_type, EXTRIGHTS_GUID_MAPPING["WriteGPLink"]):
                    relations.append(build_relation(sid, "WriteGPLink", inherited=is_inherited))

                # Key credential link property write rights
                if entrytype in ("user", "computer") and has_obj_type \
                        and "ms-ds-key-credential-link" in schema \
                        and _body_guid_str(body, "ObjectType") == schema.get("ms-ds-key-credential-link"):
                    relations.append(build_relation(sid, "AddKeyCredentialLink", inherited=is_inherited))

                # ServicePrincipalName property write rights
                if entrytype == "user" and has_obj_type \
                        and "service-principal-name" in schema \
                        and _body_guid_str(body, "ObjectType") == schema.get("service-principal-name"):
                    relations.append(build_relation(sid, "WriteSPN", inherited=is_inherited))

            elif _has_priv(mask, M_ADS_SELF):
                # Self add (AddSelf) - since BloodHound 4.0
                if entrytype == "group" and has_obj_type \
                        and _body_guid_bytes(body, "ObjectType") == EXTRIGHTS_GUID_MAPPING["WriteMember"]:
                    relations.append(build_relation(sid, "AddSelf", inherited=is_inherited))

            # Property read privileges
            if _has_priv(mask, M_ADS_READ_PROP):
                if entrytype == "computer" and has_obj_type and haslaps \
                        and "ms-mcs-admpwd" in schema \
                        and _body_guid_str(body, "ObjectType") == schema.get("ms-mcs-admpwd"):
                    relations.append(build_relation(sid, "ReadLAPSPassword", inherited=is_inherited))

            # Extended rights
            if _has_priv(mask, M_ADS_CONTROL_ACCESS):
                if entrytype in ("user", "domain") and not has_obj_type:
                    relations.append(build_relation(sid, "AllExtendedRights", inherited=is_inherited))
                if entrytype == "computer" and not has_obj_type:
                    relations.append(build_relation(sid, "AllExtendedRights", inherited=is_inherited))
                if entrytype == "domain" and has_extended_right(body, has_obj_type, EXTRIGHTS_GUID_MAPPING["GetChanges"]):
                    relations.append(build_relation(sid, "GetChanges", inherited=is_inherited))
                if entrytype == "domain" and has_extended_right(body, has_obj_type, EXTRIGHTS_GUID_MAPPING["GetChangesAll"]):
                    relations.append(build_relation(sid, "GetChangesAll", inherited=is_inherited))
                if entrytype == "domain" and has_extended_right(body, has_obj_type, EXTRIGHTS_GUID_MAPPING["GetChangesInFilteredSet"]):
                    relations.append(build_relation(sid, "GetChangesInFilteredSet", inherited=is_inherited))
                if entrytype == "user" and has_extended_right(body, has_obj_type, EXTRIGHTS_GUID_MAPPING["UserForceChangePassword"]):
                    relations.append(build_relation(sid, "ForceChangePassword", inherited=is_inherited))

        else:
            # ACCESS_ALLOWED_ACE (type 0x00)
            if (not is_inherited) and inherit_only:
                continue
            if _has_priv(mask, M_GENERIC_ALL):
                relations.append(build_relation(sid, "GenericAll", inherited=is_inherited))
                continue
            if _has_priv(mask, M_ADS_WRITE_PROP):
                if entrytype in ("user", "group", "computer", "gpo"):
                    relations.append(build_relation(sid, "GenericWrite", inherited=is_inherited))
            if _has_priv(mask, M_WRITE_OWNER):
                relations.append(build_relation(sid, "WriteOwner", inherited=is_inherited))
            if entrytype in ("user", "domain") and _has_priv(mask, M_ADS_CONTROL_ACCESS):
                relations.append(build_relation(sid, "AllExtendedRights", inherited=is_inherited))
            if entrytype == "computer" and _has_priv(mask, M_ADS_CONTROL_ACCESS) and \
                    sid != "S-1-5-32-544" and not sid.endswith("-512"):
                relations.append(build_relation(sid, "AllExtendedRights", inherited=is_inherited))
            if _has_priv(mask, M_WRITE_DACL):
                relations.append(build_relation(sid, "WriteDacl", inherited=is_inherited))

    return dn, entry, relations


def _has_priv(mask, priv):
    """True if all bits of priv are set in mask (ACCESS_MASK.has_priv)."""
    return (mask & priv) == priv


def _ace_mask(body):
    mask = body["Mask"]
    try:
        return int(mask["Mask"])
    except Exception:
        try:
            return int(mask)
        except Exception:
            return 0


def _body_has_flag(body, flag):
    try:
        return bool(int(body["Flags"]) & flag)
    except Exception:
        try:
            return bool(body.hasFlag(flag))
        except Exception:
            return False


def _body_guid_bytes(body, field):
    try:
        val = body[field]
    except Exception:
        return b""
    if val is None:
        return b""
    if isinstance(val, (bytes, bytearray, memoryview)):
        return bytes(val)
    if isinstance(val, str):
        try:
            return string_to_bin(val)
        except Exception:
            return val.encode("utf-8", "replace")
    try:
        return bytes(val)
    except Exception:
        return b""


def _body_guid_str(body, field):
    raw = _body_guid_bytes(body, field)
    if isinstance(raw, (bytes, bytearray)):
        if len(raw) >= 16:
            return bin_to_string(raw[:16]).lower()
        if raw:
            try:
                return raw.decode("utf-8", "replace").lower()
            except Exception:
                return ""
    return ""


def can_write_property(body, has_obj_type, binproperty):
    """True if the ACE grants write-property for binproperty (or for all props)."""
    if not _has_priv(_ace_mask(body), M_ADS_WRITE_PROP):
        return False
    if not has_obj_type:
        return True
    return _body_guid_bytes(body, "ObjectType") == binproperty


def has_extended_right(body, has_obj_type, binrightguid):
    """True if the ACE grants extended right binrightguid (or all extended rights)."""
    if not _has_priv(_ace_mask(body), M_ADS_CONTROL_ACCESS):
        return False
    if not has_obj_type:
        return True
    return _body_guid_bytes(body, "ObjectType") == binrightguid


def ace_applies(ace_guid, object_class, objecttype_guid_map):
    """Check whether an ACE's object-type GUID applies to object_class."""
    if not ace_guid:
        return False
    ace_guid = str(ace_guid).lower()
    if object_class == "gpo" and "gpo" not in objecttype_guid_map:
        object_class = "group-policy-container"
    if object_class not in objecttype_guid_map:
        return False
    return ace_guid == str(objecttype_guid_map[object_class]).lower()


def resolve_aces(aces, domainname, domainsid, sidcache):
    """Resolve parsed ACE relations into BloodHound PrincipalSID/PrincipalType.

    Well-known SIDs are prefixed with the current domain name and looked up in
    WELLKNOWN_SIDS; other principals come from the object cache (sidcache),
    falling back to a Base entry on cache miss. Duplicate ACEs are collapsed.
    """
    aces_out = []
    for ace in aces:
        out = {
            "RightName": ace["rightname"],
            "IsInherited": ace["inherited"],
        }
        sid = ace["sid"]
        if sid in WELLKNOWN_SIDS:
            out["PrincipalSID"] = "%s-%s" % (str(domainname).upper(), sid)
            out["PrincipalType"] = WELLKNOWN_SIDS[sid][1].capitalize()
        else:
            linkitem = sidcache.get(sid)
            if linkitem is None:
                linkitem = {
                    "ObjectIdentifier": sid,
                    "ObjectType": "Base",
                }
                sidcache[sid] = linkitem
            out["PrincipalSID"] = sid
            out["PrincipalType"] = str(linkitem["ObjectType"]).capitalize()
        for tace in aces_out:
            if (out["PrincipalSID"] == tace["PrincipalSID"]
                    and out["PrincipalType"] == tace["PrincipalType"]
                    and out["RightName"] == tace["RightName"]
                    and out["IsInherited"] == tace["IsInherited"]):
                break
        else:
            aces_out.append(out)
    return aces_out

# Well-known SIDs (from BloodHound.py's resolver): SID -> (name, object type)
WELLKNOWN_SIDS = {
    "S-1-0": ("Null Authority", "USER"),
    "S-1-0-0": ("Nobody", "USER"),
    "S-1-1": ("World Authority", "USER"),
    "S-1-1-0": ("Everyone", "GROUP"),
    "S-1-2": ("Local Authority", "USER"),
    "S-1-2-0": ("Local", "GROUP"),
    "S-1-2-1": ("Console Logon", "GROUP"),
    "S-1-3": ("Creator Authority", "USER"),
    "S-1-3-0": ("Creator Owner", "USER"),
    "S-1-3-1": ("Creator Group", "GROUP"),
    "S-1-3-2": ("Creator Owner Server", "COMPUTER"),
    "S-1-3-3": ("Creator Group Server", "COMPUTER"),
    "S-1-3-4": ("Owner Rights", "GROUP"),
    "S-1-4": ("Non-unique Authority", "USER"),
    "S-1-5": ("NT Authority", "USER"),
    "S-1-5-1": ("Dialup", "GROUP"),
    "S-1-5-2": ("Network", "GROUP"),
    "S-1-5-3": ("Batch", "GROUP"),
    "S-1-5-4": ("Interactive", "GROUP"),
    "S-1-5-6": ("Service", "GROUP"),
    "S-1-5-7": ("Anonymous", "GROUP"),
    "S-1-5-8": ("Proxy", "GROUP"),
    "S-1-5-9": ("Enterprise Domain Controllers", "GROUP"),
    "S-1-5-10": ("Principal Self", "USER"),
    "S-1-5-11": ("Authenticated Users", "GROUP"),
    "S-1-5-12": ("Restricted Code", "GROUP"),
    "S-1-5-13": ("Terminal Server Users", "GROUP"),
    "S-1-5-14": ("Remote Interactive Logon", "GROUP"),
    "S-1-5-15": ("This Organization", "GROUP"),
    "S-1-5-17": ("IUSR", "USER"),
    "S-1-5-18": ("Local System", "USER"),
    "S-1-5-19": ("NT Authority", "USER"),
    "S-1-5-20": ("Network Service", "USER"),
    "S-1-5-80-0": ("All Services ", "GROUP"),
    "S-1-5-32-544": ("Administrators", "GROUP"),
    "S-1-5-32-545": ("Users", "GROUP"),
    "S-1-5-32-546": ("Guests", "GROUP"),
    "S-1-5-32-547": ("Power Users", "GROUP"),
    "S-1-5-32-548": ("Account Operators", "GROUP"),
    "S-1-5-32-549": ("Server Operators", "GROUP"),
    "S-1-5-32-550": ("Print Operators", "GROUP"),
    "S-1-5-32-551": ("Backup Operators", "GROUP"),
    "S-1-5-32-552": ("Replicators", "GROUP"),
    "S-1-5-32-554": ("Pre-Windows 2000 Compatible Access", "GROUP"),
    "S-1-5-32-555": ("Remote Desktop Users", "GROUP"),
    "S-1-5-32-556": ("Network Configuration Operators", "GROUP"),
    "S-1-5-32-557": ("Incoming Forest Trust Builders", "GROUP"),
    "S-1-5-32-558": ("Performance Monitor Users", "GROUP"),
    "S-1-5-32-559": ("Performance Log Users", "GROUP"),
    "S-1-5-32-560": ("Windows Authorization Access Group", "GROUP"),
    "S-1-5-32-561": ("Terminal Server License Servers", "GROUP"),
    "S-1-5-32-562": ("Distributed COM Users", "GROUP"),
    "S-1-5-32-568": ("IIS_IUSRS", "GROUP"),
    "S-1-5-32-569": ("Cryptographic Operators", "GROUP"),
    "S-1-5-32-573": ("Event Log Readers", "GROUP"),
    "S-1-5-32-574": ("Certificate Service DCOM Access", "GROUP"),
    "S-1-5-32-575": ("RDS Remote Access Servers", "GROUP"),
    "S-1-5-32-576": ("RDS Endpoint Servers", "GROUP"),
    "S-1-5-32-577": ("RDS Management Servers", "GROUP"),
    "S-1-5-32-578": ("Hyper-V Administrators", "GROUP"),
    "S-1-5-32-579": ("Access Control Assistance Operators", "GROUP"),
    "S-1-5-32-580": ("Access Control Assistance Operators", "GROUP"),
    "S-1-5-32-582": ("Storage Replica Administrators", "GROUP"),
}

# Extended rights and property GUIDs, converted to binary for ACE comparisons.
EXTRIGHTS_GUID_MAPPING = {
    "GetChanges": string_to_bin("1131f6aa-9c07-11d1-f79f-00c04fc2dcd2"),
    "GetChangesAll": string_to_bin("1131f6ad-9c07-11d1-f79f-00c04fc2dcd2"),
    "GetChangesInFilteredSet": string_to_bin("89e95b76-444d-4c62-991a-0facbeda640c"),
    "WriteMember": string_to_bin("bf9679c0-0de6-11d0-a285-00aa003049e2"),
    "UserForceChangePassword": string_to_bin("00299570-246d-11d0-a768-00aa006e0529"),
    "AllowedToAct": string_to_bin("3f78c3e5-f79a-46bd-a0b8-9d18116ddc79"),
    "UserAccountRestrictionsSet": string_to_bin("4c164200-20c0-11d0-a768-00aa006e0529"),
    "WriteGPLink": string_to_bin("f30e3bbe-9ff0-11d1-b603-0000f80367c1"),
}


# Static BloodHound schema map (class/attribute name -> schemaIDGUID, lowercase).
# Mirrors the table bundled with badldap / BloodHound.py (GUIDs lowercased).
BASE_SCHEMA = {
    "account": "2628a46a-a6ad-4ae0-b854-2b12d9fe6f9e",
    "acs-policy": "7f561288-5301-11d1-a9c5-0000f80367c1",
    "acs-resource-limits": "2e899b04-2834-11d3-91d4-0000f87a57d4",
    "acs-subnet": "7f561289-5301-11d1-a9c5-0000f80367c1",
    "address-book-container": "3e74f60f-3e73-11d1-a9c0-0000f80367c1",
    "address-template": "5fd4250a-1262-11d0-a060-00aa006c33ed",
    "application-entity": "3fdfee4f-47f4-11d1-a9c3-0000f80367c1",
    "application-process": "5fd4250b-1262-11d0-a060-00aa006c33ed",
    "application-settings": "f780acc1-56f0-11d1-a9c6-0000f80367c1",
    "application-site-settings": "19195a5c-6da0-11d0-afd3-00c04fd930c9",
    "application-version": "ddc790ac-af4d-442a-8f0f-a1d4caa7dd92",
    "attribute-schema": "bf967a80-0de6-11d0-a285-00aa003049e2",
    "bootabledevice": "4bcb2477-4bb3-4545-a9fc-fb66e136b435",
    "builtin-domain": "bf967a81-0de6-11d0-a285-00aa003049e2",
    "category-registration": "7d6c0e9d-7e20-11d0-afd6-00c04fd930c9",
    "certification-authority": "3fdfee50-47f4-11d1-a9c3-0000f80367c1",
    "class-registration": "bf967a82-0de6-11d0-a285-00aa003049e2",
    "class-schema": "bf967a83-0de6-11d0-a285-00aa003049e2",
    "class-store": "bf967a84-0de6-11d0-a285-00aa003049e2",
    "com-connection-point": "bf967a85-0de6-11d0-a285-00aa003049e2",
    "computer": "bf967a86-0de6-11d0-a285-00aa003049e2",
    "configuration": "bf967a87-0de6-11d0-a285-00aa003049e2",
    "connection-point": "5cb41ecf-0e4c-11d0-a286-00aa003049e2",
    "contact": "5cb41ed0-0e4c-11d0-a286-00aa003049e2",
    "container": "bf967a8b-0de6-11d0-a285-00aa003049e2",
    "control-access-right": "8297931e-86d3-11d0-afda-00c04fd930c9",
    "country": "bf967a8c-0de6-11d0-a285-00aa003049e2",
    "crl-distribution-point": "167758ca-47f3-11d1-a9c3-0000f80367c1",
    "cross-ref": "bf967a8d-0de6-11d0-a285-00aa003049e2",
    "cross-ref-container": "ef9e60e0-56f7-11d1-a9c6-0000f80367c1",
    "device": "bf967a8e-0de6-11d0-a285-00aa003049e2",
    "dfs-configuration": "8447f9f2-1027-11d0-a05f-00aa006c33ed",
    "dhcp-class": "963d2756-48be-11d1-a9c3-0000f80367c1",
    "display-specifier": "e0fa1e8a-9b45-11d0-afdd-00c04fd930c9",
    "display-template": "5fd4250c-1262-11d0-a060-00aa006c33ed",
    "dmd": "bf967a8f-0de6-11d0-a285-00aa003049e2",
    "dns-node": "e0fa1e8c-9b45-11d0-afdd-00c04fd930c9",
    "dns-zone": "e0fa1e8b-9b45-11d0-afdd-00c04fd930c9",
    "dns-zone-scope": "696f8a61-2d3f-40ce-a4b3-e275dfcc49c5",
    "dns-zone-scope-container": "f2699093-f25a-4220-9deb-03df4cc4a9c5",
    "document": "39bad96d-c2d6-4baf-88ab-7e4207600117",
    "documentseries": "7a2be07c-302f-4b96-bc90-0795d66885f8",
    "domain": "19195a5a-6da0-11d0-afd3-00c04fd930c9",
    "domain-dns": "19195a5b-6da0-11d0-afd3-00c04fd930c9",
    "domain-policy": "bf967a99-0de6-11d0-a285-00aa003049e2",
    "domainrelatedobject": "8bfd2d3d-efda-4549-852c-f85e137aedc6",
    "dsa": "3fdfee52-47f4-11d1-a9c3-0000f80367c1",
    "ds-ui-settings": "09b10f14-6f93-11d2-9905-0000f87a57d4",
    "dynamic-object": "66d51249-3355-4c1f-b24e-81f252aca23b",
    "file-link-tracking": "dd712229-10e4-11d0-a05f-00aa006c33ed",
    "file-link-tracking-entry": "8e4eb2ed-4712-11d0-a1a0-00c04fd930c9",
    "foreign-security-principal": "89e31c12-8530-11d0-afda-00c04fd930c9",
    "friendlycountry": "c498f152-dc6b-474a-9f52-7cdba3d7d351",
    "ft-dfs": "8447f9f3-1027-11d0-a05f-00aa006c33ed",
    "group": "bf967a9c-0de6-11d0-a285-00aa003049e2",
    "group-of-names": "bf967a9d-0de6-11d0-a285-00aa003049e2",
    "groupofuniquenames": "0310a911-93a3-4e21-a7a3-55d85ab2c48b",
    "group-policy-container": "f30e3bc2-9ff0-11d1-b603-0000f80367c1",
    "ieee802device": "a699e529-a637-4b7d-a0fb-5dc466a0b8a7",
    "index-server-catalog": "7bfdcb8a-4807-11d1-a9c3-0000f80367c1",
    "inetorgperson": "4828cc14-1437-45bc-9b07-ad6f015e5f28",
    "infrastructure-update": "2df90d89-009f-11d2-aa4c-00c04fd7d83a",
    "intellimirror-group": "07383086-91df-11d1-aebc-0000f80367c1",
    "intellimirror-scp": "07383085-91df-11d1-aebc-0000f80367c1",
    "inter-site-transport": "26d97376-6070-11d1-a9c6-0000f80367c1",
    "inter-site-transport-container": "26d97375-6070-11d1-a9c6-0000f80367c1",
    "iphost": "ab911646-8827-4f95-8780-5a8f008eb68f",
    "ipnetwork": "d95836c3-143e-43fb-992a-b057f1ecadf9",
    "ipprotocol": "9c2dcbd2-fbf0-4dc7-ace0-8356dcd0f013",
    "ipsec-base": "b40ff825-427a-11d1-a9c2-0000f80367c1",
    "ipsec-filter": "b40ff826-427a-11d1-a9c2-0000f80367c1",
    "ipsec-isakmp-policy": "b40ff828-427a-11d1-a9c2-0000f80367c1",
    "ipsec-negotiation-policy": "b40ff827-427a-11d1-a9c2-0000f80367c1",
    "ipsec-nfa": "b40ff829-427a-11d1-a9c2-0000f80367c1",
    "ipsec-policy": "b7b13121-b82e-11d0-afee-0000f80367c1",
    "ipservice": "2517fadf-fa97-48ad-9de6-79ac5721f864",
    "leaf": "bf967a9e-0de6-11d0-a285-00aa003049e2",
    "licensing-site-settings": "1be8f17d-a9ff-11d0-afe2-00c04fd930c9",
    "link-track-object-move-table": "ddac0cf5-af8f-11d0-afeb-00c04fd930c9",
    "link-track-omt-entry": "ddac0cf7-af8f-11d0-afeb-00c04fd930c9",
    "link-track-vol-entry": "ddac0cf6-af8f-11d0-afeb-00c04fd930c9",
    "link-track-volume-table": "ddac0cf4-af8f-11d0-afeb-00c04fd930c9",
    "locality": "bf967aa0-0de6-11d0-a285-00aa003049e2",
    "lost-and-found": "52ab8671-5709-11d1-a9c6-0000f80367c1",
    "mail-recipient": "bf967aa1-0de6-11d0-a285-00aa003049e2",
    "meeting": "11b6cc94-48c4-11d1-a9c3-0000f80367c1",
    "ms-net-ieee-80211-grouppolicy": "1cb81863-b822-4379-9ea2-5ff7bdc6386d",
    "ms-net-ieee-8023-grouppolicy": "99a03a6a-ab19-4446-9350-0cb878ed2d9b",
    "ms-sql-olapcube": "09f0506a-cd28-11d2-9993-0000f87a57d4",
    "ms-sql-olapdatabase": "20af031a-ccef-11d2-9993-0000f87a57d4",
    "ms-sql-olapserver": "0c7e18ea-ccef-11d2-9993-0000f87a57d4",
    "ms-sql-sqldatabase": "1d08694a-ccef-11d2-9993-0000f87a57d4",
    "ms-sql-sqlpublication": "17c2f64e-ccef-11d2-9993-0000f87a57d4",
    "ms-sql-sqlrepository": "11d43c5c-ccef-11d2-9993-0000f87a57d4",
    "ms-sql-sqlserver": "05f6c878-ccef-11d2-9993-0000f87a57d4",
    "ms-authz-central-access-policies": "555c21c3-a136-455a-9397-796bbd358e25",
    "ms-authz-central-access-policy": "a5679cb0-6f9d-432c-8b75-1e3e834f02aa",
    "ms-authz-central-access-rule": "5b4a06dc-251c-4edb-8813-0bdd71327226",
    "ms-authz-central-access-rules": "99bb1b7a-606d-4f8b-800e-e15be554ca8d",
    "ms-com-partition": "c9010e74-4e58-49f7-8a89-5e3e2340fcf8",
    "ms-com-partitionset": "250464ab-c417-497a-975a-9e0d459a7ca1",
    "ms-dfs-deleted-link-v2": "25173408-04ca-40e8-865e-3f9ce9bf1bd3",
    "ms-dfs-link-v2": "7769fb7a-1159-4e96-9ccd-68bc487073eb",
    "ms-dfs-namespace-anchor": "da73a085-6e64-4d61-b064-015d04164795",
    "ms-dfs-namespace-v2": "21cb8628-f3c3-4bbf-bff6-060b2d8f299a",
    "ms-dfsr-connection": "e58f972e-64b5-46ef-8d8b-bbc3e1897eab",
    "ms-dfsr-content": "64759b35-d3a1-42e4-b5f1-a3de162109b3",
    "ms-dfsr-contentset": "4937f40d-a6dc-4d48-97ca-06e5fbfd3f16",
    "ms-dfsr-globalsettings": "7b35dbad-b3ec-486a-aad4-2fec9d6ea6f6",
    "ms-dfsr-localsettings": "fa85c591-197f-477e-83bd-ea5a43df2239",
    "ms-dfsr-member": "4229c897-c211-437c-a5ae-dbf705b696e5",
    "ms-dfsr-replicationgroup": "1c332fe0-0c2a-4f32-afca-23c5e45a9e77",
    "ms-dfsr-subscriber": "e11505d7-92c4-43e7-bf5c-295832ffc896",
    "ms-dfsr-subscription": "67212414-7bcc-4609-87e0-088dad8abdee",
    "ms-dfsr-topology": "04828aa9-6e42-4e80-b962-e2fe00754d17",
    "ms-dns-server-settings": "ef2fc3ed-6e18-415b-99e4-3114a8cb124b",
    "ms-ds-app-configuration": "90df3c3e-1854-4455-a5d7-cad40d56657a",
    "ms-ds-app-data": "9e67d761-e327-4d55-bc95-682f875e2f8e",
    "ms-ds-authn-policies": "3a9adf5d-7b97-4f7e-abb4-e5b55c1c06b4",
    "ms-ds-authn-policy": "ab6a1156-4dc7-40f5-9180-8e4ce42fe5cd",
    "ms-ds-authn-policy-silo": "f9f0461e-697d-4689-9299-37e61d617b0d",
    "ms-ds-authn-policy-silos": "d2b1470a-8f84-491e-a752-b401ee00fe5c",
    "ms-ds-az-admin-manager": "cfee1051-5f28-4bae-a863-5d0cc18a8ed1",
    "ms-ds-az-application": "ddf8de9b-cba5-4e12-842e-28d8b66f75ec",
    "ms-ds-az-operation": "860abe37-9a9b-4fa4-b3d2-b8ace5df9ec5",
    "ms-ds-az-role": "8213eac9-9d55-44dc-925c-e9a52b927644",
    "ms-ds-az-scope": "4feae054-ce55-47bb-860e-5b12063a51de",
    "ms-ds-az-task": "1ed3a473-9b1b-418a-bfa0-3a37b95a5306",
    "ms-ds-claims-transformation-policies": "c8fca9b1-7d88-bb4f-827a-448927710762",
    "ms-ds-claims-transformation-policy-type": "2eeb62b3-1373-fe45-8101-387f1676edc7",
    "ms-ds-claim-type": "81a3857c-5469-4d8f-aae6-c27699762604",
    "ms-ds-claim-type-property-base": "b8442f58-c490-4487-8a9d-d80b883271ad",
    "ms-ds-claim-types": "36093235-c715-4821-ab6a-b56fb2805a58",
    "ms-ds-cloud-extensions": "641e87a4-8326-4771-ba2d-c706df35e35a",
    "ms-ds-delegated-managed-service-account": "0feb936f-47b3-49f2-9386-1dedc2c23765",
    "ms-ds-device": "5df2b673-6d41-4774-b3e8-d52e8ee9ff99",
    "ms-ds-device-container": "7c9e8c58-901b-4ea8-b6ec-4eb9e9fc0e11",
    "ms-ds-device-registration-service": "96bc3a1a-e3d2-49d3-af11-7b0df79d67f5",
    "ms-ds-device-registration-service-container": "310b55ce-3dcd-4392-a96d-c9e35397c24f",
    "ms-ds-group-managed-service-account": "7b8b558a-93a5-4af7-adca-c017e67f1057",
    "ms-ds-key-credential": "ee1f5543-7c2e-476a-8b3f-e11f4af6c498",
    "ms-ds-managed-service-account": "ce206244-5827-4a86-ba1c-1c0c386c1b64",
    "ms-ds-optional-feature": "44f00041-35af-468b-b20a-6ce8737c580b",
    "ms-ds-password-settings": "3bcd9db8-f84b-451c-952f-6c52b81f9ec6",
    "ms-ds-password-settings-container": "5b06b06a-4cf3-44c0-bd16-43bc10a987da",
    "ms-ds-quota-container": "da83fc4f-076f-4aea-b4dc-8f4dab9b5993",
    "ms-ds-quota-control": "de91fc26-bd02-4b52-ae26-795999e96fc7",
    "ms-ds-resource-properties": "7a4a4584-b350-478f-acd6-b4b852d82cc0",
    "ms-ds-resource-property": "5b283d5e-8404-4195-9339-8450188c501a",
    "ms-ds-resource-property-list": "72e3d47a-b342-4d45-8f56-baff803cabf9",
    "ms-ds-shadow-principal": "770f4cb3-1643-469c-b766-edd77aa75e14",
    "ms-ds-shadow-principal-container": "11f95545-d712-4c50-b847-d2781537c633",
    "ms-ds-value-type": "e3c27fdf-b01d-4f4e-87e7-056eef0eb922",
    "ms-exch-configuration-container": "d03d6858-06f4-11d2-aa53-00c04fd7d83a",
    "ms-fve-recoveryinformation": "ea715d30-8f53-40d0-bd1e-6109186d782c",
    "ms-ieee-80211-policy": "7b9a2d92-b7eb-4382-9772-c3e0f9baaf94",
    "ms-imaging-postscanprocess": "1f7c257c-b8a3-4525-82f8-11ccc7bee36e",
    "ms-imaging-psps": "a0ed2ac1-970c-4777-848e-ec63a0ec44fc",
    "ms-kds-prov-rootkey": "aa02fd41-17e0-4f18-8687-b2239649736b",
    "ms-kds-prov-serverconfiguration": "5ef243a8-2a25-45a6-8b73-08a71ae677ce",
    "msmq-custom-recipient": "876d6817-35cc-436c-acea-5ef7174dd9be",
    "msmq-group": "46b27aac-aafa-4ffb-b773-e5bf621ee87b",
    "msmq-configuration": "9a0dc344-c100-11d1-bbc5-0080c76670c0",
    "msmq-enterprise-settings": "9a0dc345-c100-11d1-bbc5-0080c76670c0",
    "msmq-migrated-user": "50776997-3c3d-11d2-90cc-00c04fd91ab1",
    "msmq-queue": "9a0dc343-c100-11d1-bbc5-0080c76670c0",
    "msmq-settings": "9a0dc347-c100-11d1-bbc5-0080c76670c0",
    "msmq-site-link": "9a0dc346-c100-11d1-bbc5-0080c76670c0",
    "ms-pki-enterprise-oid": "37cfd85c-6719-4ad8-8f9e-8678ba627563",
    "ms-pki-key-recovery-agent": "26ccf238-a08e-4b86-9a82-a8c9ac7ee5cb",
    "ms-pki-private-key-recovery-agent": "1562a632-44b9-4a7e-a2d3-e426c96a3acc",
    "ms-print-connectionpolicy": "a16f33c7-7fd6-4828-9364-435138fda08d",
    "mssfu-30-domain-info": "36297dce-656b-4423-ab65-dabb2770819e",
    "mssfu-30-mail-aliases": "d6710785-86ff-44b7-85b5-f1f8689522ce",
    "mssfu-30-net-id": "e263192c-2a02-48df-9792-94f2328781a0",
    "mssfu-30-network-user": "e15334a3-0bf0-4427-b672-11f5d84acc92",
    "mssfu-30-nis-map-config": "faf733d0-f8eb-4dcf-8d75-f1753af6a50b",
    "ms-spp-activation-object": "51a0e68c-0dc5-43ca-935d-c1c911bf2ee5",
    "ms-spp-activation-objects-container": "b72f862b-bb25-4d5d-aa51-62c59bdf90ae",
    "ms-tapi-rt-conference": "ca7b9735-4b2a-4e49-89c3-99025334dc94",
    "ms-tapi-rt-person": "53ea1cb5-b704-4df9-818f-5cb4ec86cac1",
    "ms-tpm-information-object": "85045b6a-47a6-4243-a7cc-6890701f662c",
    "ms-tpm-information-objects-container": "e027a8bd-6456-45de-90a3-38593877ee74",
    "ms-wmi-intrangeparam": "50ca5d7d-5c8b-4ef3-b9df-5b66d491e526",
    "ms-wmi-intsetparam": "292f0d9a-cf76-42b0-841f-b650f331df62",
    "ms-wmi-mergeablepolicytemplate": "07502414-fdca-4851-b04a-13645b11d226",
    "ms-wmi-objectencoding": "55dd81c9-c312-41f9-a84d-c6adbdf1e8e1",
    "ms-wmi-policytemplate": "e2bc80f1-244a-4d59-acc6-ca5c4f82e6e1",
    "ms-wmi-policytype": "595b2613-4109-4e77-9013-a3bb4ef277c7",
    "ms-wmi-rangeparam": "45fb5a57-5018-4d0f-9056-997c8c9122d9",
    "ms-wmi-realrangeparam": "6afe8fe2-70bc-4cce-b166-a96f7359c514",
    "ms-wmi-rule": "3c7e6f83-dd0e-481b-a0c2-74cd96ef2a66",
    "ms-wmi-shadowobject": "f1e44bdf-8dd3-4235-9c86-f91f31f5b569",
    "ms-wmi-simplepolicytemplate": "6cc8b2b5-12df-44f6-8307-e74f5cdee369",
    "ms-wmi-som": "ab857078-0142-4406-945b-34c9b6b13372",
    "ms-wmi-stringsetparam": "0bc579a2-1da7-4cea-b699-807f3b9d63a4",
    "ms-wmi-uintrangeparam": "d9a799b2-cef3-48b3-b5ad-fb85f8dd3214",
    "ms-wmi-uintsetparam": "8f4beb31-4e19-46f5-932e-5fa03c339b1d",
    "ms-wmi-unknownrangeparam": "b82ac26b-c6db-4098-92c6-49c18a3336e1",
    "ms-wmi-wmigpo": "05630000-3927-4ede-bf27-ca91f275c26f",
    "nismap": "7672666c-02c1-4f33-9ecf-f649c1dd9b7c",
    "nisnetgroup": "72efbf84-6e7b-4a5c-a8db-8a75a7cad254",
    "nisobject": "904f8a93-4954-4c5f-b1e1-53c097a31e13",
    "ntds-connection": "19195a60-6da0-11d0-afd3-00c04fd930c9",
    "ntds-dsa": "f0f8ffab-1191-11d0-a060-00aa006c33ed",
    "ntds-dsa-ro": "85d16ec1-0791-4bc8-8ab3-70980602ff8c",
    "ntds-service": "19195a5f-6da0-11d0-afd3-00c04fd930c9",
    "ntds-site-settings": "19195a5d-6da0-11d0-afd3-00c04fd930c9",
    "ntfrs-member": "2a132586-9373-11d1-aebc-0000f80367c1",
    "ntfrs-replica-set": "5245803a-ca6a-11d0-afff-0000f80367c1",
    "ntfrs-settings": "f780acc2-56f0-11d1-a9c6-0000f80367c1",
    "ntfrs-subscriber": "2a132588-9373-11d1-aebc-0000f80367c1",
    "ntfrs-subscriptions": "2a132587-9373-11d1-aebc-0000f80367c1",
    "oncrpc": "cadd1e5e-fefc-4f3f-b5a9-70e994204303",
    "organization": "bf967aa3-0de6-11d0-a285-00aa003049e2",
    "organizational-person": "bf967aa4-0de6-11d0-a285-00aa003049e2",
    "organizational-role": "a8df74bf-c5ea-11d1-bbcb-0080c76670c0",
    "organizational-unit": "bf967aa5-0de6-11d0-a285-00aa003049e2",
    "package-registration": "bf967aa6-0de6-11d0-a285-00aa003049e2",
    "person": "bf967aa7-0de6-11d0-a285-00aa003049e2",
    "physical-location": "b7b13122-b82e-11d0-afee-0000f80367c1",
    "pki-certificate-template": "e5209ca2-3bba-11d2-90cc-00c04fd91ab1",
    "pki-enrollment-service": "ee4aa692-3bba-11d2-90cc-00c04fd91ab1",
    "posixaccount": "ad44bb41-67d5-4d88-b575-7b20674e76d8",
    "posixgroup": "2a9350b8-062c-4ed0-9903-dde10d06deba",
    "print-queue": "bf967aa8-0de6-11d0-a285-00aa003049e2",
    "query-policy": "83cc7075-cca7-11d0-afff-0000f80367c1",
    "remote-mail-recipient": "bf967aa9-0de6-11d0-a285-00aa003049e2",
    "remote-storage-service-point": "2a39c5bd-8960-11d1-aebc-0000f80367c1",
    "residential-person": "a8df74d6-c5ea-11d1-bbcb-0080c76670c0",
    "rfc822localpart": "b93e3a78-cbae-485e-a07b-5ef4ae505686",
    "rid-manager": "6617188d-8f3c-11d0-afda-00c04fd930c9",
    "rid-set": "7bfdcb89-4807-11d1-a9c3-0000f80367c1",
    "room": "7860e5d2-c8b0-4cbb-bd45-d9455beb9206",
    "rpc-container": "80212842-4bdc-11d1-a9c4-0000f80367c1",
    "rpc-entry": "bf967aac-0de6-11d0-a285-00aa003049e2",
    "rpc-group": "88611bdf-8cf4-11d0-afda-00c04fd930c9",
    "rpc-profile": "88611be1-8cf4-11d0-afda-00c04fd930c9",
    "rpc-profile-element": "f29653cf-7ad0-11d0-afd6-00c04fd930c9",
    "rpc-server": "88611be0-8cf4-11d0-afda-00c04fd930c9",
    "rpc-server-element": "f29653d0-7ad0-11d0-afd6-00c04fd930c9",
    "rras-administration-connection-point": "2a39c5be-8960-11d1-aebc-0000f80367c1",
    "rras-administration-dictionary": "f39b98ae-938d-11d1-aebd-0000f80367c1",
    "sam-domain": "bf967a90-0de6-11d0-a285-00aa003049e2",
    "sam-domain-base": "bf967a91-0de6-11d0-a285-00aa003049e2",
    "sam-server": "bf967aad-0de6-11d0-a285-00aa003049e2",
    "secret": "bf967aae-0de6-11d0-a285-00aa003049e2",
    "security-object": "bf967aaf-0de6-11d0-a285-00aa003049e2",
    "security-principal": "bf967ab0-0de6-11d0-a285-00aa003049e2",
    "server": "bf967a92-0de6-11d0-a285-00aa003049e2",
    "servers-container": "f780acc0-56f0-11d1-a9c6-0000f80367c1",
    "service-administration-point": "b7b13123-b82e-11d0-afee-0000f80367c1",
    "service-class": "bf967ab1-0de6-11d0-a285-00aa003049e2",
    "service-connection-point": "28630ec1-41d5-11d1-a9c1-0000f80367c1",
    "service-instance": "bf967ab2-0de6-11d0-a285-00aa003049e2",
    "shadowaccount": "5b6d8467-1a18-4174-b350-9cc6e7b4ac8d",
    "simplesecurityobject": "5fe69b0b-e146-4f15-b0ab-c1e5d488e094",
    "site": "bf967ab3-0de6-11d0-a285-00aa003049e2",
    "site-link": "d50c2cde-8951-11d1-aebc-0000f80367c1",
    "site-link-bridge": "d50c2cdf-8951-11d1-aebc-0000f80367c1",
    "sites-container": "7a4117da-cd67-11d0-afff-0000f80367c1",
    "storage": "bf967ab5-0de6-11d0-a285-00aa003049e2",
    "subnet": "b7b13124-b82e-11d0-afee-0000f80367c1",
    "subnet-container": "b7b13125-b82e-11d0-afee-0000f80367c1",
    "subschema": "5a8b3261-c38d-11d1-bbc9-0080c76670c0",
    "top": "bf967ab7-0de6-11d0-a285-00aa003049e2",
    "trusted-domain": "bf967ab8-0de6-11d0-a285-00aa003049e2",
    "type-library": "281416e2-1968-11d0-a28f-00aa003049e2",
    "user": "bf967aba-0de6-11d0-a285-00aa003049e2",
    "volume": "bf967abb-0de6-11d0-a285-00aa003049e2",
}


# ---------------------------------------------------------------------------
# LDAP entry wrapper
# ---------------------------------------------------------------------------

class LDAPEntry:
    """Normalised view over an ldap3 search response entry.

    Attribute lookups are case-insensitive. Binary attributes (GUIDs, SIDs,
    security descriptors, ...) are taken from raw_attributes when available.
    """

    BINARY_ATTRS = {
        "objectguid", "objectsid", "ntsecuritydescriptor", "schemaidguid",
        "msds-allowedtoactonbehalfofotheridentity", "sidhistory",
    }

    def __init__(self, attributes=None, raw_attributes=None, dn=None):
        self.attributes = {}
        self.raw_attributes = {}
        for k, v in (attributes or {}).items():
            self.attributes[str(k).lower()] = v
        for k, v in (raw_attributes or {}).items():
            key = str(k).lower()
            if v is None:
                self.raw_attributes[key] = []
            elif isinstance(v, (list, tuple)):
                self.raw_attributes[key] = list(v)
            else:
                self.raw_attributes[key] = [v]
        self.dn = dn or ""

    @classmethod
    def from_ldap3_entry(cls, ent):
        attrs = {}
        raw = {}
        try:
            attrs = ent.entry_attributes_as_dict or {}
        except Exception:
            attrs = {}
        try:
            raw = ent.entry_raw_attributes or {}
        except Exception:
            try:
                raw = ent._raw_attributes or {}
            except Exception:
                raw = {}
        try:
            dn = ent.entry_dn or ""
        except Exception:
            dn = ""
        return cls(attrs, raw, dn)

    def has(self, key):
        k = str(key).lower()
        return k in self.attributes or k in self.raw_attributes

    def raw_values(self, key):
        k = str(key).lower()
        if k in self.raw_attributes:
            out = []
            for v in self.raw_attributes[k]:
                if v is None:
                    continue
                if isinstance(v, str):
                    out.append(v.encode("utf-8"))
                elif isinstance(v, (bytes, bytearray, memoryview)):
                    out.append(bytes(v))
                else:
                    try:
                        out.append(bytes(v))
                    except Exception:
                        out.append(str(v).encode("utf-8"))
            return out
        v = self.attributes.get(k)
        if v is None:
            return []
        vals = list(v) if isinstance(v, (list, tuple)) else [v]
        out = []
        for x in vals:
            if isinstance(x, str):
                out.append(x.encode("utf-8"))
            elif isinstance(x, (bytes, bytearray, memoryview)):
                out.append(bytes(x))
            else:
                out.append(str(x).encode("utf-8"))
        return out

    def get(self, key, default=None):
        k = str(key).lower()
        if k in self.BINARY_ATTRS:
            rv = self.raw_attributes.get(k)
            if rv:
                v = rv[0]
                if isinstance(v, (bytes, bytearray, memoryview)):
                    return bytes(v)
                return v
            v = self.attributes.get(k)
            if isinstance(v, (list, tuple)):
                v = v[0] if v else None
            return v if v is not None else default
        if k in self.attributes:
            v = self.attributes[k]
            if isinstance(v, (list, tuple)):
                if len(v) == 1:
                    return v[0]
                if len(v) == 0:
                    return default
                return list(v)
            return v if v is not None else default
        if k in self.raw_attributes:
            vals = self.raw_values(k)
            if not vals:
                return default
            if len(vals) == 1:
                return vals[0].decode("utf-8", "replace")
            return [x.decode("utf-8", "replace") for x in vals]
        return default

    def first(self, key, default=None):
        v = self.get(key, None)
        if isinstance(v, (list, tuple)):
            return v[0] if v else default
        return v if v is not None else default

    def get_str(self, key, default=None):
        v = self.first(key, None)
        if v is None:
            return default
        if isinstance(v, (bytes, bytearray, memoryview)):
            return bytes(v).decode("utf-8", "replace")
        return str(v)

    def get_int(self, key, default=0):
        v = self.first(key, None)
        if v is None or v == "":
            return default
        try:
            return int(v)
        except (TypeError, ValueError):
            return default

    def get_bool(self, key):
        v = self.first(key, None)
        if isinstance(v, str):
            return v.strip().lower() in ("true", "1", "yes")
        return bool(v)

    def get_list(self, key):
        k = str(key).lower()
        if k in self.BINARY_ATTRS:
            return [bytes(x) for x in self.raw_values(k)]
        if k in self.attributes:
            v = self.attributes[k]
            if v is None:
                return []
            if isinstance(v, (list, tuple)):
                return list(v)
            return [v]
        if k in self.raw_attributes:
            return [x.decode("utf-8", "replace") for x in self.raw_values(k)]
        return []


# ---------------------------------------------------------------------------
# Collector
# ---------------------------------------------------------------------------

class BloodHoundCollector:
    MAX_ENTRIES_PER_FILE = 40000

    def __init__(self, conn, base_dn, domain=None, output_path=None, verbose=True):
        self.conn = conn
        self.base_dn = base_dn or ""
        self.domainname = (domain or _domain_from_base_dn(self.base_dn) or "").upper()
        self.output_path = output_path or os.getcwd()
        self.verbose = verbose
        self.now = datetime.datetime.now(datetime.timezone.utc)
        self.curdate = self.now.strftime("%Y%m%dT%H%M%S")
        self.zipfilepath = os.path.join(self.output_path, f"{self.curdate}_Bloodhound.zip")
        self.MAX_ENTRIES_PER_FILE = 40000

        self.schema = dict(BASE_SCHEMA)
        self.DNs = {}
        self.DNs_sorted = {}
        self.ocache = {}
        self.aces = {}
        self.computer_sidcache = {}
        self.totals = {
            "user": 0, "computer": 0, "group": 0, "ou": 0, "gpo": 0,
            "container": 0, "domain": 0, "trust": 0,
        }
        self.written = {}
        self.domainsid = ""
        self.domain_entry = None
        self.trust_entries = []
        self.trusts = []
        self.zipfile = None

    def _log(self, msg):
        if self.verbose:
            print(msg)

    # -- LDAP helpers -------------------------------------------------------

    def _search(self, base, search_filter, attributes, scope=SUBTREE):
        """Generator over LDAPEntry results using ldap3 paged search."""
        responses = self.conn.extend.standard.paged_search(
            base, search_filter, search_scope=scope, attributes=list(attributes),
            paged_size=500, generator=True,
        )
        if responses is None:
            return
        for resp in responses:
            if not isinstance(resp, dict):
                continue
            if resp.get("type") != "searchResEntry":
                continue
            attrs = resp.get("attributes") or {}
            raw = resp.get("raw_attributes") or {}
            dn = resp.get("dn") or ""
            if not dn:
                dn = attrs.get("distinguishedName") or attrs.get("distinguishedname") or ""
                if isinstance(dn, (list, tuple)):
                    dn = dn[0] if dn else ""
            yield LDAPEntry(attrs, raw, dn)

    def _search_one(self, base, search_filter, attributes, scope=BASE):
        for entry in self._search(base, search_filter, attributes, scope=scope):
            return entry
        return None

    def _lookup_entry(self, dn, attributes):
        if not dn:
            return None
        try:
            return self._search_one(dn, "(objectClass=*)", attributes, scope=BASE)
        except Exception as e:
            self._log(f"[yellow][!] Lookup failed for {dn}: {e}[/yellow]")
            return None

    def _sid_from_entry(self, entry, key="objectSid"):
        raw = entry.raw_values(key)
        for r in raw:
            s = _sid_to_str(r)
            if s.startswith("S-"):
                return s
        v = entry.attributes.get(str(key).lower())
        if isinstance(v, (list, tuple)):
            v = v[0] if v else None
        if isinstance(v, str) and v.startswith("S-"):
            return v
        if raw:
            return _sid_to_str(raw[0])
        return _sid_to_str(v) if v is not None else ""

    def _guid_from_entry(self, entry, key="objectGUID"):
        v = entry.attributes.get(str(key).lower())
        if isinstance(v, (list, tuple)):
            v = v[0] if v else None
        if isinstance(v, str) and re.match(
                r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", v):
            return v.upper()
        raw = entry.raw_values(key)
        if raw:
            if len(raw[0]) == 16:
                g = _guid_from_raw(raw[0])
                if g:
                    return g.upper()
            s = raw[0].decode("utf-8", "replace")
            if re.match(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$", s):
                return s.upper()
        s = entry.get_str(key, "") or ""
        return s.upper()

    # -- schema -------------------------------------------------------------

    def collect_schema(self):
        self.schema = dict(BASE_SCHEMA)
        self.schema["foreignsecurityprincipal"] = "89e31c12-8530-11d0-afda-00c04fd930c9"
        if not self.base_dn:
            return
        schema_base = f"CN=Schema,CN=Configuration,{self.base_dn}"
        entries_to_fetch = [
            "ms-Mcs-AdmPwd",
            "ms-LAPS-EncryptedPassword",
            "ms-DS-Key-Credential-Link",
            "Service-Principal-Name",
        ]
        for entry_name in entries_to_fetch:
            dn = f"CN={entry_name},{schema_base}"
            e = self._lookup_entry(dn, ["name", "lDAPDisplayName", "schemaIDGUID"])
            if e is None:
                continue
            guid = ""
            raw = e.raw_values("schemaIDGUID")
            if raw and len(raw[0]) >= 16:
                try:
                    guid = bin_to_string(raw[0][:16]).lower()
                except Exception:
                    guid = ""
            if not guid:
                s = e.get_str("schemaIDGUID", "") or ""
                if s:
                    guid = s.lower()
            if not guid:
                continue
            for key_attr in ("name", "lDAPDisplayName"):
                key = e.get_str(key_attr, "") or ""
                if key:
                    self.schema[key.lower()] = guid

    def _laps_attrs(self):
        """Return the LAPS expiration attributes safe to put in an LDAP
        search's attribute list on *this* domain, based on what collect_schema()
        found. Never include one blind: a DC rejects the whole search with
        "invalid attribute type" if the schema doesn't have it, which would
        otherwise take down the entire computers dump just for missing LAPS."""
        attrs = []
        if "ms-mcs-admpwd" in self.schema:
            attrs.append(LEGACY_LAPS_ATTR)
        if "ms-laps-encryptedpassword" in self.schema or "mslaps-encryptedpassword" in self.schema:
            attrs.append(WINDOWS_LAPS_ATTR)
        return attrs

    # -- lookup table -------------------------------------------------------

    def add_ocache(self, dn, objectid, principal, otype, dns="", spns=None):
        dn = dn or ""
        self.totals[otype] = self.totals.get(otype, 0) + 1
        objectid = str(objectid)
        if objectid in WELLKNOWN_SIDS:
            objectid = f"{self.domainname.upper()}-{objectid.upper()}"
        self.ocache[objectid] = {
            "dn": dn.upper(),
            "ObjectIdentifier": objectid,
            "principal": principal,
            "ObjectType": otype,
        }
        self.DNs[dn.upper()] = objectid
        if otype == "computer":
            cache_entry = {"ObjectIdentifier": objectid, "ObjectType": otype}
            self.computer_sidcache[(dns or "").lower()] = cache_entry
            for spn in (spns or []):
                if not isinstance(spn, str):
                    continue
                try:
                    target = spn.split("/")[1].split(":")[0]
                except IndexError:
                    continue
                self.computer_sidcache[target.lower()] = cache_entry

    def _build_dn_tree(self):
        self.DNs_sorted = {}
        for dn in self.DNs:
            branch = self.DNs_sorted
            for part in explode_dn(reverse_dn_components(dn)):
                key = part.upper()
                if key not in branch:
                    branch[key] = {}
                branch = branch[key]

    def collect_lookuptable(self):
        # domain object
        self.domain_entry = self._lookup_entry(self.base_dn, MSADINFO_ATTRS)
        if self.domain_entry is None:
            raise RuntimeError(f"Could not read domain object at {self.base_dn}")
        self.domainsid = self._sid_from_entry(self.domain_entry)
        if not self.domainsid:
            raise RuntimeError("Could not determine domain objectSid")
        d_dn = self.domain_entry.get_str("distinguishedName", self.base_dn) or self.base_dn
        self.add_ocache(d_dn, self.domainsid, "", "domain")

        # trusts (kept for dump_domains and --transitive)
        try:
            self.trust_entries = list(self._search(
                self.base_dn, "(objectClass=trustedDomain)", MSADDOMAINTRUST_ATTRS))
        except Exception as e:
            self._log(f"[yellow][!] Trust enumeration failed: {e}[/yellow]")
            self.trust_entries = []
        for e in self.trust_entries:
            dn = e.get_str("distinguishedName", e.dn) or e.dn
            guid = self._guid_from_entry(e, "objectGUID")
            if dn:
                self.add_ocache(dn, guid, "", "trust")

        # users
        for e in self._search(
                self.base_dn, "(sAMAccountType=805306368)",
                ["distinguishedName", "objectSid", "objectGUID", "sAMAccountName"]):
            dn = e.get_str("distinguishedName", e.dn) or e.dn
            short = e.get_str("sAMAccountName", "") or ""
            self.add_ocache(dn, self._sid_from_entry(e), f"{short}@{self.domainname}".upper(), "user")

        # computers
        for e in self._search(
                self.base_dn, "(sAMAccountType=805306369)",
                ["distinguishedName", "objectSid", "objectGUID", "sAMAccountName",
                 "dNSHostName", "servicePrincipalName"]):
            dn = e.get_str("distinguishedName", e.dn) or e.dn
            short = e.get_str("sAMAccountName", "") or ""
            dns = e.get_str("dNSHostName", "") or ""
            spns = [s for s in e.get_list("servicePrincipalName") if isinstance(s, str)]
            self.add_ocache(dn, self._sid_from_entry(e),
                            f"{short}@{self.domainname}".upper(), "computer", dns, spns)

        # groups
        for e in self._search(
                self.base_dn, "(objectClass=group)",
                ["distinguishedName", "objectSid", "objectGUID"]):
            dn = e.get_str("distinguishedName", e.dn) or e.dn
            self.add_ocache(dn, self._sid_from_entry(e), "", "group")

        # OUs
        for e in self._search(
                self.base_dn, "(objectClass=organizationalUnit)",
                ["distinguishedName", "objectSid", "objectGUID"]):
            dn = e.get_str("distinguishedName", e.dn) or e.dn
            self.add_ocache(dn, self._guid_from_entry(e, "objectGUID"), "", "ou")

        # containers
        for e in self._search(
                self.base_dn, "(&(objectCategory=container)(objectClass=container))",
                ["distinguishedName", "objectSid", "objectGUID"]):
            dn = e.get_str("distinguishedName", e.dn) or e.dn
            if is_filtered_container(dn):
                continue
            self.add_ocache(dn, self._guid_from_entry(e, "objectGUID"), "", "container")

        # GPOs
        for e in self._search(
                self.base_dn, "(objectCategory=groupPolicyContainer)",
                ["distinguishedName", "objectSid", "objectGUID"]):
            dn = e.get_str("distinguishedName", e.dn) or e.dn
            self.add_ocache(dn, self._guid_from_entry(e, "objectGUID"), "", "gpo")

        # foreign security principals (mapped directly into the cache, not counted)
        try:
            fsp_entries = list(self._search(
                self.base_dn,
                "(&(objectClass=foreignSecurityPrincipal)(objectCategory=foreignSecurityPrincipal))",
                ["name", "sAMAccountName", "objectSid", "objectGUID",
                 "distinguishedName", "objectClass"]))
        except Exception as e:
            self._log(f"[yellow][!] Foreign security principal enumeration failed: {e}[/yellow]")
            fsp_entries = []
        for e in fsp_entries:
            object_classes = [str(x).lower() for x in e.get_list("objectClass")]
            if "container" in object_classes:
                continue
            dn = e.get_str("distinguishedName", e.dn) or e.dn
            sid = self._sid_from_entry(e)
            name = e.get_str("name", "") or ""
            principal = self.domainname.upper()
            otype = "foreignsecurityprincipal"
            objectid = sid
            if name in WELLKNOWN_SIDS:
                gname, sidtype = WELLKNOWN_SIDS[name]
                otype = sidtype.capitalize()
                principal = f"{gname}@{self.domainname}".upper()
                objectid = f"{self.domainname.upper()}-{sid.upper()}"
            elif name:
                objectid = name
            if not objectid:
                continue
            self.ocache[objectid] = {
                "dn": dn.upper(),
                "ObjectIdentifier": objectid,
                "principal": principal,
                "ObjectType": otype,
            }
            self.DNs[dn.upper()] = objectid

        self._build_dn_tree()

    # -- ACL collection -----------------------------------------------------

    def _extract_sd_from_entries(self):
        entries = getattr(self.conn, "entries", None) or []
        if not entries:
            return None
        ent = entries[0]
        try:
            attr = ent["nTSecurityDescriptor"]
        except Exception:
            return None
        raw_values = getattr(attr, "raw_values", None)
        if raw_values:
            try:
                if len(raw_values) > 0:
                    v = raw_values[0]
                    if isinstance(v, (bytes, bytearray, memoryview)):
                        return bytes(v)
                    if isinstance(v, str):
                        return v.encode("latin-1", "replace")
            except Exception:
                pass
        try:
            v = attr.raw_value
            if isinstance(v, (bytes, bytearray, memoryview)):
                return bytes(v)
        except Exception:
            pass
        try:
            v = getattr(attr, "value", attr)
            if isinstance(v, (list, tuple)):
                v = v[0] if v else None
            if isinstance(v, (bytes, bytearray, memoryview)):
                return bytes(v)
            if isinstance(v, str):
                return v.encode("latin-1", "replace")
        except Exception:
            pass
        return None

    def _read_sd(self, dn):
        # Ask for OWNER | GROUP | DACL (0x07) like acls.py does
        try:
            ctrls = security_descriptor_control(sdflags=0x07)
        except Exception:
            ctrls = None
        if ctrls is not None:
            try:
                self.conn.search(dn, "(objectClass=*)", search_scope=BASE,
                                 attributes=["nTSecurityDescriptor"], controls=ctrls)
                raw = self._extract_sd_from_entries()
                if raw is not None:
                    return raw
            except Exception:
                pass
        # Retry without the control (some servers reject it)
        try:
            self.conn.search(dn, "(objectClass=*)", search_scope=BASE,
                             attributes=["nTSecurityDescriptor"])
            return self._extract_sd_from_entries()
        except Exception as e:
            self._log(f"[yellow][!] Could not read security descriptor for {dn}: {e}[/yellow]")
            return None

    def _parse_acl_safe(self, dn, entry, entrytype, raw, schema=None):
        if not raw:
            return dn, entry, []
        try:
            return parse_binary_acl(dn, entry, entrytype, raw,
                                    schema if schema is not None else self.schema)
        except Exception as e:
            self._log(f"[yellow][!] Failed to parse ACL for {dn}: {e}[/yellow]")
            entry.setdefault("IsACLProtected", False)
            return dn, entry, []

    def collect_acls(self):
        self.aces = {}
        for objectid in list(self.ocache.keys()):
            info = self.ocache[objectid]
            dn = info["dn"]
            otype = info["ObjectType"]
            if otype == "trust":
                continue
            dn_up = dn.upper()
            if dn_up in self.aces:
                continue
            raw = self._read_sd(dn)
            oentry = {
                "IsACLProtected": False,
                "Properties": {"haslaps": "ms-mcs-admpwd" in self.schema},
            }
            etype = "organizational-unit" if otype == "ou" else otype.lower()
            _, aces_entry, relations = self._parse_acl_safe(dn, oentry, etype, raw)
            self.aces[dn_up] = (aces_entry, relations)

    # -- DN tree / link resolution -----------------------------------------

    def resolve_entry(self, entry):
        resolved = {}
        account = entry.get_str("sAMAccountName", "") or ""
        resolved["objectid"] = self._sid_from_entry(entry, "objectSid") or ""
        resolved["principal"] = f"{account}@{self.domainname}".upper()
        if account:
            account_type = entry.get("sAMAccountType", None)
            try:
                account_type = int(account_type) if account_type is not None else None
            except (TypeError, ValueError):
                account_type = None
            object_class = [str(x).lower() for x in entry.get_list("objectClass")]
            if account_type in (268435456, 268435457, 536870912, 536870913) or "group" in object_class:
                resolved["type"] = "Group"
            elif account_type in (805306368,) or \
                    "msds-groupmanagedserviceaccount" in object_class or \
                    "msds-managedserviceaccount" in object_class or "person" in object_class:
                resolved["type"] = "User"
            elif account_type in (805306369,) or "computer" in object_class:
                resolved["type"] = "Computer"
                short_name = account.rstrip("$")
                resolved["principal"] = f"{short_name}.{self.domainname}".upper()
            elif account_type in (805306370,):
                resolved["type"] = "trustaccount"
            else:
                resolved["type"] = "Domain"
            return resolved

        if entry.has("objectGUID"):
            resolved["objectid"] = self._guid_from_entry(entry, "objectGUID")
            resolved["principal"] = f"{entry.get_str('name', '') or ''}@{self.domainname}".upper()
            object_class = [str(x).lower() for x in entry.get_list("objectClass")]
            if "organizationalunit" in object_class:
                resolved["type"] = "OU"
            elif "container" in object_class:
                resolved["type"] = "Container"
            else:
                resolved["type"] = "Base"
            return resolved
        return resolved

    def lookup_dn_children(self, parent_dn):
        if not parent_dn:
            return []
        parent_dn = parent_dn.upper()
        if parent_dn not in self.DNs:
            return []
        parent_dn_reversed = reverse_dn_components(parent_dn)
        branch = self.DNs_sorted
        for part in explode_dn(parent_dn_reversed):
            key = part.upper()
            if key not in branch:
                return []
            branch = branch[key]

        results = []
        for dnpart in branch:
            tdn = dnpart + "," + parent_dn
            if is_filtered_container_child(tdn):
                continue
            if tdn not in self.DNs:
                attrs = self._lookup_entry(tdn, [
                    "distinguishedName", "objectGUID", "objectClass",
                    "sAMAccountType", "sAMAccountName", "objectSid", "name",
                ])
                if attrs is None:
                    continue
                res = self.resolve_entry(attrs)
                oid = res.get("objectid", "")
                if not oid:
                    continue
                results.append({
                    "ObjectIdentifier": str(oid).upper(),
                    "ObjectType": str(res.get("type", "Base")).capitalize(),
                })
                continue
            entry = self.ocache[self.DNs[tdn]]
            otype = entry["ObjectType"]
            results.append({
                "ObjectIdentifier": entry["ObjectIdentifier"].upper(),
                "ObjectType": "OU" if otype.lower() == "ou" else otype.capitalize(),
            })
        return results

    def resolve_gplink(self, gplink_value):
        if gplink_value is None:
            return []
        if isinstance(gplink_value, (list, tuple)):
            gplink_value = gplink_value[0] if gplink_value else None
            if not gplink_value:
                return []
        links = []
        for gplink_dn, options in parse_gplink_string(gplink_value):
            link = {"IsEnforced": options == 2}
            gplink_dn = gplink_dn.upper()
            lguid = None
            if gplink_dn in self.DNs:
                lguid = self.ocache[self.DNs[gplink_dn]]["ObjectIdentifier"]
            else:
                attrs = self._lookup_entry(gplink_dn, ["objectGUID", "objectSid"])
                if attrs is None:
                    continue
                raw = attrs.raw_values("objectGUID")
                if raw:
                    if len(raw[0]) == 16:
                        lguid = _guid_from_raw(raw[0])
                    else:
                        s = raw[0].decode("utf-8", "replace")
                        if re.match(r"^[0-9a-fA-F-]{36}$", s):
                            lguid = s
                if not lguid:
                    lguid = attrs.get_str("objectGUID", "") or ""
                if not lguid:
                    continue
            link["GUID"] = str(lguid).upper()
            links.append(link)
        return links

    # -- BloodHound object conversion --------------------------------------

    @staticmethod
    def _empty_gpochanges():
        return {
            "LocalAdmins": [],
            "RemoteDesktopUsers": [],
            "DcomUsers": [],
            "PSRemoteUsers": [],
            "AffectedComputers": [],
        }

    @staticmethod
    def remove_hidden(entry):
        for k in [k for k in entry if str(k).startswith("_")]:
            del entry[k]
        return entry

    def get_json_wrapper(self, enumtype):
        return {
            "data": [],
            "meta": {
                "methods": 0,
                "type": enumtype,
                "version": 5,
                "count": 0,
            },
        }

    def _write_json_to_zip(self, enumtype, data, filepart=0):
        if filepart == 0:
            filename = f"{self.curdate}_{enumtype}.json"
        else:
            filename = f"{self.curdate}_{enumtype}_{filepart:02d}.json"
        if self.zipfile is None:
            raise RuntimeError("ZIP file is not open")
        self.zipfile.writestr(filename, json.dumps(data, default=_json_default))

    def _write_entries(self, enumtype, entries, process_fn):
        wrapper = self.get_json_wrapper(enumtype)
        filectr = 0
        for e in entries:
            entry = process_fn(e)
            if entry is None:
                continue
            wrapper["data"].append(entry)
            wrapper["meta"]["count"] += 1
            self.written[enumtype] = self.written.get(enumtype, 0) + 1
            if wrapper["meta"]["count"] == self.MAX_ENTRIES_PER_FILE:
                self._write_json_to_zip(enumtype, wrapper, filectr)
                wrapper = self.get_json_wrapper(enumtype)
                filectr += 1
        if wrapper["meta"]["count"] > 0:
            self._write_json_to_zip(enumtype, wrapper, filectr)
        return self.written.get(enumtype, 0)

    def domain_to_bh(self, e=None):
        if e is None:
            e = self.domain_entry
        sid = self.domainsid or self._sid_from_entry(e)
        mode = e.get("msDS-Behavior-Version")
        try:
            functional_level = FUNCTIONAL_LEVELS[int(mode)]
        except (KeyError, TypeError, ValueError):
            functional_level = "Unknown"
        dn = e.get_str("distinguishedName", self.base_dn) or self.base_dn
        return {
            "_gPLink": e.get("gPLink"),
            "Aces": [],
            "ObjectIdentifier": str(sid),
            "IsDeleted": e.get_bool("isDeleted"),
            "IsACLProtected": False,
            "Trusts": [],
            "ChildObjects": [],
            "GPOChanges": self._empty_gpochanges(),
            "Links": [],
            "Properties": {
                "name": self.domainname,
                "domain": self.domainname,
                "domainsid": str(sid).rsplit("-", 1)[0],
                "distinguishedname": dn.upper(),
                "description": e.get("description"),
                "functionallevel": functional_level,
                "highvalue": True,
                "whencreated": bh_dt_convert(e.get("whenCreated")),
            },
        }

    def trust_to_bh(self, e):
        try:
            attr_val = int(e.get("trustAttributes") or 0)
        except (TypeError, ValueError):
            attr_val = 0
        if attr_val & TRUST_WITHIN_FOREST:
            is_transitive = True
            sid_filtering = bool(attr_val & TRUST_QUARANTINED_DOMAIN)
            bh_type = "ParentChild"
        elif attr_val & TRUST_FOREST_TRANSITIVE:
            is_transitive = True
            sid_filtering = True
            bh_type = "Forest"
        elif attr_val & (TRUST_CROSS_ORGANIZATION | TRUST_TREAT_AS_EXTERNAL):
            is_transitive = False
            sid_filtering = True
            bh_type = "External"
        else:
            is_transitive = not bool(attr_val & TRUST_NON_TRANSITIVE)
            sid_filtering = True
            bh_type = "External"

        name = e.get_str("name", "") or e.get_str("trustPartner", "") or ""
        sid = ""
        for r in e.raw_values("securityIdentifier"):
            s = _sid_to_str(r)
            if s.startswith("S-"):
                sid = s
                break
        if not sid:
            sid = e.get_str("securityIdentifier", "") or ""
        try:
            direction = int(e.get("trustDirection") or 0)
        except (TypeError, ValueError):
            direction = 0
        return {
            "TargetDomainName": name.upper(),
            "TargetDomainSid": sid,
            "IsTransitive": is_transitive,
            "TrustDirection": BH_TRUST_DIR_NAMING.get(direction, "Disabled"),
            "TrustType": bh_type,
            "SidFilteringEnabled": sid_filtering,
        }

    def _sidhistory(self, e):
        out = []
        for r in e.raw_values("sIDHistory"):
            s = _sid_to_str(r)
            if s:
                out.append(s)
        return out

    @staticmethod
    def _string_list(entry, key):
        out = []
        for v in entry.get_list(key):
            if isinstance(v, (bytes, bytearray, memoryview)):
                out.append(bytes(v).decode("utf-8", "replace"))
            elif v is not None:
                out.append(str(v))
        return out

    def user_to_bh(self, e):
        sid = self._sid_from_entry(e)
        uac = e.get_int("userAccountControl", 0)
        sam = e.get_str("sAMAccountName", "") or ""
        spns = self._string_list(e, "servicePrincipalName")
        allowed_to_delegate = self._string_list(e, "msDS-AllowedToDelegateTo")
        if not allowed_to_delegate:
            allowed_to_delegate = None
        pgid = e.get("primaryGroupID")
        pgid_str = str(pgid) if pgid is not None else "0"
        dn = e.get_str("distinguishedName", e.dn) or e.dn
        return {
            "_allowerdtodelegateto": allowed_to_delegate,
            "Aces": [],
            "AllowedToDelegate": [],
            "ObjectIdentifier": sid,
            "PrimaryGroupSID": str(sid).rsplit("-", 1)[0] + "-" + pgid_str,
            "SPNTargets": [],
            "HasSIDHistory": [],
            "IsDeleted": e.get_bool("isDeleted"),
            "IsACLProtected": False,
            "Properties": {
                "name": f"{sam}@{self.domainname}".upper(),
                "domain": self.domainname,
                "domainsid": str(sid).rsplit("-", 1)[0],
                "distinguishedname": dn.upper(),
                "unconstraineddelegation": bool(uac & UAC_TRUSTED_FOR_DELEGATION),
                "trustedtoauth": bool(uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION),
                "passwordnotreqd": bool(uac & UAC_PASSWD_NOTREQD),
                "enabled": not bool(uac & UAC_ACCOUNTDISABLE),
                "lastlogon": bh_dt_convert(e.get("lastLogon")),
                "lastlogontimestamp": bh_dt_convert(e.get("lastLogonTimestamp")),
                "pwdlastset": bh_dt_convert(e.get("pwdLastSet")),
                "dontreqpreauth": bool(uac & UAC_DONT_REQUIRE_PREAUTH),
                "pwdneverexpires": bool(uac & UAC_DONT_EXPIRE_PASSWD),
                "sensitive": bool(uac & UAC_NOT_DELEGATED),
                "serviceprincipalnames": spns,
                "hasspn": bool(spns),
                "displayname": e.get("displayName"),
                "email": e.get("mail"),
                "title": e.get("title"),
                "homedirectory": e.get("homeDirectory"),
                "description": e.get("description"),
                "userpassword": e.get_str("userPassword"),
                "admincount": e.get_bool("adminCount"),
                "sidhistory": self._sidhistory(e),
                "whencreated": bh_dt_convert(e.get("whenCreated")),
                "unixpassword": e.get_str("unixUserPassword"),
                "unicodepassword": e.get_str("unicodePwd"),
                "logonscript": e.get("scriptPath"),
                "samaccountname": e.get("sAMAccountName"),
                "highvalue": False,
                "sfupassword": None,
            },
        }

    def _not_collected(self):
        return {"Collected": False, "FailureReason": None, "Results": []}

    def computer_to_bh(self, e):
        sid = self._sid_from_entry(e)
        uac = e.get_int("userAccountControl", 0)
        op = e.get_str("operatingSystem")
        sp = e.get_str("operatingSystemServicePack")
        if op is not None and sp is not None:
            op = op + " " + sp
        sam = e.get_str("sAMAccountName", "") or ""
        dn = e.get_str("distinguishedName", e.dn) or e.dn
        pgid = e.get("primaryGroupID")
        pgid_str = str(pgid) if pgid is not None else "0"
        spns = self._string_list(e, "servicePrincipalName")
        alloweddeleg = self._string_list(e, "msDS-AllowedToDelegateTo")
        actonbehalf = None
        raw = e.raw_values("msDS-AllowedToActOnBehalfOfOtherIdentity")
        if raw and len(raw[0]) > 0:
            actonbehalf = base64.b64encode(raw[0]).decode()
        return {
            "_allowedtoactonbehalfofotheridentity": actonbehalf,
            "_dns": e.get_str("dNSHostName"),
            "Aces": [],
            "AllowedToDelegate": [],
            "AllowedToAct": [],
            "ObjectIdentifier": sid,
            "PrimaryGroupSID": str(sid).rsplit("-", 1)[0] + "-" + pgid_str,
            "SPNTargets": [],
            "HasSIDHistory": [],
            "IsDeleted": e.get_bool("isDeleted"),
            "IsACLProtected": False,
            "Status": None,
            "DumpSMSAPassword": [],
            "Properties": {
                "name": f"{sam}@{self.domainname}".upper(),
                "domain": self.domainname,
                "domainsid": str(sid).rsplit("-", 1)[0],
                "distinguishedname": dn.upper(),
                "unconstraineddelegation": bool(uac & UAC_TRUSTED_FOR_DELEGATION),
                "enabled": not bool(uac & UAC_ACCOUNTDISABLE),
                "trustedtoauth": bool(uac & UAC_TRUSTED_TO_AUTH_FOR_DELEGATION),
                "samaccountname": e.get("sAMAccountName"),
                "haslaps": (e.get(LEGACY_LAPS_ATTR) is not None
                            or e.get(WINDOWS_LAPS_ATTR) is not None),
                "lastlogon": bh_dt_convert(e.get("lastLogon")),
                "lastlogontimestamp": bh_dt_convert(e.get("lastLogonTimestamp")),
                "whencreated": bh_dt_convert(e.get("whenCreated")),
                "serviceprincipalnames": spns,
                "description": e.get("description"),
                "operatingsystem": op,
                "sidhistory": self._sidhistory(e),
                "allowedtodelegate": alloweddeleg,
            },
            "LocalAdmins": self._not_collected(),
            "PSRemoteUsers": self._not_collected(),
            "RemoteDesktopUsers": self._not_collected(),
            "DcomUsers": self._not_collected(),
            "Sessions": self._not_collected(),
            "PrivilegedSessions": self._not_collected(),
            "RegistrySessions": self._not_collected(),
        }

    def group_to_bh(self, e):
        sid = self._sid_from_entry(e)
        dn = e.get_str("distinguishedName", e.dn) or e.dn

        def is_highvalue(s):
            if not s:
                return False
            if s.endswith("-512") or s.endswith("-516") or s.endswith("-519") or s.endswith("-520"):
                return True
            return s in GROUP_HIGHVALUE_SIDS

        name = e.get_str("name", "") or e.get_str("sAMAccountName", "") or ""
        return {
            "Aces": [],
            "Members": [],
            "ObjectIdentifier": sid,
            "IsDeleted": e.get_bool("isDeleted"),
            "IsACLProtected": False,
            "Properties": {
                "name": f"{name}@{self.domainname}".upper(),
                "domain": self.domainname,
                "domainsid": str(sid).rsplit("-", 1)[0],
                "distinguishedname": dn.upper(),
                "highvalue": is_highvalue(str(sid)),
                "admincount": e.get_bool("adminCount"),
                "description": e.get("description"),
                "samaccountname": e.get("sAMAccountName"),
                "whencreated": bh_dt_convert(e.get("whenCreated")),
            },
        }

    def ou_to_bh(self, e):
        guid = self._guid_from_entry(e, "objectGUID")
        dn = e.get_str("distinguishedName", e.dn) or e.dn
        name = e.get_str("name", "") or ""
        return {
            "Aces": [],
            "Links": [],
            "ObjectIdentifier": guid.upper(),
            "IsDeleted": e.get_bool("isDeleted"),
            "IsACLProtected": False,
            "Properties": {
                "name": f"{name}@{self.domainname}".upper(),
                "domain": self.domainname,
                "domainsid": self.domainsid,
                "distinguishedname": dn.upper(),
                "highvalue": False,
                "whencreated": bh_dt_convert(e.get("whenCreated")),
                "description": e.get("description"),
                "blocksinheritance": False,
            },
            "GPOChanges": self._empty_gpochanges(),
            "_gPLink": e.get("gPLink"),
        }

    def container_to_bh(self, e):
        guid = self._guid_from_entry(e, "objectGUID")
        dn = e.get_str("distinguishedName", e.dn) or e.dn
        return {
            "Aces": [],
            "ObjectIdentifier": guid.upper(),
            "IsDeleted": e.get_bool("isDeleted"),
            "IsACLProtected": False,
            "ChildObjects": [],
            "Properties": {
                "name": e.get("name"),
                "domain": self.domainname,
                "domainsid": self.domainsid,
                "distinguishedname": dn.upper(),
                "highvalue": False,
                "whencreated": bh_dt_convert(e.get("whenCreated")),
                "description": e.get("description"),
            },
        }

    def gpo_to_bh(self, e):
        guid = self._guid_from_entry(e, "objectGUID")
        dn = e.get_str("distinguishedName", e.dn) or e.dn
        display = e.get_str("displayName", "") or ""
        return {
            "Aces": [],
            "ObjectIdentifier": guid.upper(),
            "IsDeleted": e.get_bool("isDeleted"),
            "IsACLProtected": False,
            "Properties": {
                "name": f"{display}@{self.domainname}".upper(),
                "domain": self.domainname,
                "domainsid": self.domainsid,
                "distinguishedname": dn.upper(),
                "highvalue": False,
                "whencreated": bh_dt_convert(e.get("whenCreated")),
                "description": e.get("description"),
                "gpcpath": (e.get_str("gPCFileSysPath", "") or "").upper(),
            },
        }

    # -- dumping ------------------------------------------------------------

    def _aces_for(self, dn):
        return self.aces.get((dn or "").upper(), ({"IsACLProtected": False}, []))

    def _apply_aces(self, entry, relations, meta, dn):
        entry["IsACLProtected"] = bool(meta.get("IsACLProtected", False))
        entry["Aces"] = resolve_aces(relations, self.domainname, self.domainsid, self.ocache)
        return entry

    def dump_domains(self):
        self._log("[cyan][*] Dumping domains[/cyan]")
        entry = self.domain_to_bh(self.domain_entry)
        dn = entry["Properties"]["distinguishedname"]
        meta, relations = self._aces_for(dn)
        self._apply_aces(entry, relations, meta, dn)
        entry["ChildObjects"] = self.lookup_dn_children(dn)
        entry["Links"] = self.resolve_gplink(entry.get("_gPLink"))
        for t in self.trust_entries:
            entry["Trusts"].append(self.trust_to_bh(t))
        entry = self.remove_hidden(entry)
        wrapper = self.get_json_wrapper("domains")
        wrapper["data"].append(entry)
        wrapper["meta"]["count"] = 1
        self._write_json_to_zip("domains", wrapper, 0)
        self.written["domains"] = 1
        return 1

    def dump_users(self):
        self._log("[cyan][*] Dumping users[/cyan]")

        def proc(e):
            entry = self.user_to_bh(e)
            dn = entry["Properties"]["distinguishedname"]
            meta, relations = self._aces_for(dn)
            self._apply_aces(entry, relations, meta, dn)
            deleg = entry.get("_allowerdtodelegateto")
            if deleg is not None:
                seen = set()
                for host in deleg:
                    try:
                        target = str(host).split("/")[1].split(":")[0]
                    except (IndexError, AttributeError):
                        continue
                    sid_entry = self.computer_sidcache.get(target.lower())
                    if sid_entry is not None:
                        if sid_entry["ObjectIdentifier"] in seen:
                            continue
                        seen.add(sid_entry["ObjectIdentifier"])
                        entry["AllowedToDelegate"].append(dict(sid_entry))
                    elif "." in target:
                        entry["AllowedToDelegate"].append(target.upper())
            return self.remove_hidden(entry)

        return self._write_entries(
            "users",
            self._search(self.base_dn, "(sAMAccountType=805306368)", MSADUSER_ATTRS),
            proc,
        )

    def dump_computers(self):
        self._log("[cyan][*] Dumping computers[/cyan]")

        def proc(e):
            entry = self.computer_to_bh(e)
            dn = entry["Properties"]["distinguishedname"]
            meta, relations = self._aces_for(dn)
            self._apply_aces(entry, relations, meta, dn)

            raw_act = entry.get("_allowedtoactonbehalfofotheridentity")
            if raw_act is not None:
                try:
                    acl_bytes = base64.b64decode(raw_act)
                    tmp_entry = {
                        "IsACLProtected": entry.get("IsACLProtected", False),
                        "Properties": {"haslaps": entry["Properties"].get("haslaps", False)},
                    }
                    _, _, act_relations = self._parse_acl_safe(
                        dn, tmp_entry, "computer", acl_bytes, self.schema)
                    for ace in resolve_aces(act_relations, self.domainname, self.domainsid, self.ocache):
                        if ace["RightName"] == "Owner":
                            continue
                        if ace["RightName"] == "GenericAll":
                            entry["AllowedToAct"].append({
                                "ObjectIdentifier": ace["PrincipalSID"],
                                "ObjectType": ace["PrincipalType"].capitalize(),
                            })
                except Exception as ex:
                    self._log(f"[yellow][!] Failed to parse RBCD ACL on {dn}: {ex}[/yellow]")

            allowed = entry["Properties"].get("allowedtodelegate") or []
            seen = set()
            for host in allowed:
                try:
                    target = str(host).split("/")[1].split(":")[0]
                except (IndexError, AttributeError):
                    continue
                sid_entry = self.computer_sidcache.get(target.lower())
                if sid_entry is not None:
                    if sid_entry["ObjectIdentifier"] in seen:
                        continue
                    seen.add(sid_entry["ObjectIdentifier"])
                    entry["AllowedToDelegate"].append(dict(sid_entry))
                elif "." in target:
                    entry["AllowedToDelegate"].append({
                        "ObjectIdentifier": target.upper(),
                        "ObjectType": "Computer",
                    })
            return self.remove_hidden(entry)

        return self._write_entries(
            "computers",
            self._search(self.base_dn, "(sAMAccountType=805306369)",
                         MSADMACHINE_ATTRS + self._laps_attrs()),
            proc,
        )

    def dump_groups(self):
        self._log("[cyan][*] Dumping groups[/cyan]")

        def proc(e):
            entry = self.group_to_bh(e)
            dn = entry["Properties"]["distinguishedname"]
            meta, relations = self._aces_for(dn)
            self._apply_aces(entry, relations, meta, dn)
            for member in self._string_list(e, "member"):
                if member.upper() in self.DNs:
                    oid = self.DNs[member.upper()]
                    oc = self.ocache.get(oid)
                    if oc is None:
                        continue
                    entry["Members"].append({
                        "ObjectIdentifier": oc["ObjectIdentifier"],
                        "ObjectType": oc["ObjectType"].capitalize(),
                    })
                elif "foreignsecurityprincipals" in member.lower():
                    continue
            return self.remove_hidden(entry)

        return self._write_entries(
            "groups",
            self._search(self.base_dn, "(objectClass=group)", MSADGROUP_ATTRS),
            proc,
        )

    def dump_gpos(self):
        self._log("[cyan][*] Dumping GPOs[/cyan]")

        def proc(e):
            entry = self.gpo_to_bh(e)
            dn = entry["Properties"]["distinguishedname"]
            meta, relations = self._aces_for(dn)
            self._apply_aces(entry, relations, meta, dn)
            return self.remove_hidden(entry)

        return self._write_entries(
            "gpos",
            self._search(self.base_dn, "(objectCategory=groupPolicyContainer)", MSADGPO_ATTRS),
            proc,
        )

    def dump_ous(self):
        self._log("[cyan][*] Dumping OUs[/cyan]")

        def proc(e):
            entry = self.ou_to_bh(e)
            dn = entry["Properties"]["distinguishedname"]
            meta, relations = self._aces_for(dn)
            self._apply_aces(entry, relations, meta, dn)
            entry["ChildObjects"] = self.lookup_dn_children(dn)
            entry["Links"] = self.resolve_gplink(entry.get("_gPLink"))
            return self.remove_hidden(entry)

        return self._write_entries(
            "ous",
            self._search(self.base_dn, "(objectClass=organizationalUnit)", MSADOU_ATTRS),
            proc,
        )

    def dump_containers(self):
        self._log("[cyan][*] Dumping containers[/cyan]")

        def proc(e):
            dn = e.get_str("distinguishedName", e.dn) or e.dn
            if is_filtered_container(dn):
                return None
            entry = self.container_to_bh(e)
            bhdn = entry["Properties"]["distinguishedname"]
            meta, relations = self._aces_for(bhdn)
            self._apply_aces(entry, relations, meta, bhdn)
            entry["ChildObjects"] = self.lookup_dn_children(bhdn)
            return self.remove_hidden(entry)

        return self._write_entries(
            "containers",
            self._search(self.base_dn,
                         "(&(objectCategory=container)(objectClass=container))",
                         MSADCONTAINER_ATTRS),
            proc,
        )

    def get_trusts(self):
        trusts = []
        for e in self.trust_entries:
            hostname = e.get_str("name", "") or e.get_str("trustPartner", "") or ""
            sid = ""
            for r in e.raw_values("securityIdentifier"):
                s = _sid_to_str(r)
                if s.startswith("S-"):
                    sid = s
                    break
            if not sid:
                sid = e.get_str("securityIdentifier", "") or ""
            if hostname and sid:
                trusts.append((hostname, sid.upper()))
        return trusts

    def summary(self):
        w = self.written
        labels = [
            ("domains", "domains"), ("users", "users"), ("computers", "computers"),
            ("groups", "groups"), ("gpos", "gpos"), ("ous", "ous"),
            ("containers", "containers"),
        ]
        parts = [f"{label}: {w.get(key, 0)}" for key, label in labels]
        parts.append(f"trusts: {len(self.trust_entries)}")
        return ", ".join(parts)

    # -- orchestration ------------------------------------------------------

    def collect(self):
        self._log(f"[cyan][*] Collecting BloodHound data for {self.domainname} ...[/cyan]")
        self.collect_schema()
        self.collect_lookuptable()
        self._log(f"[cyan][*] Lookup table: {len(self.ocache)} objects; reading ACLs ...[/cyan]")
        self.collect_acls()
        os.makedirs(self.output_path, exist_ok=True)
        self.written = {}
        with zipfile.ZipFile(self.zipfilepath, "w", zipfile.ZIP_DEFLATED) as zf:
            self.zipfile = zf
            try:
                self.dump_domains()
                self.dump_users()
                self.dump_computers()
                self.dump_groups()
                self.dump_gpos()
                self.dump_ous()
                self.dump_containers()
            finally:
                self.zipfile = None
        self.trusts = self.get_trusts()
        self._log(f"[bold green][+] BloodHound data saved to {self.zipfilepath}[/bold green]")
        self._log(f"[cyan]    {self.summary()}[/cyan]")
        return self.zipfilepath

# ---------------------------------------------------------------------------
# --transitive support (best effort, bounded, never fails the core collection)
# ---------------------------------------------------------------------------

def _domain_to_dn(domain):
    return ",".join(f"DC={part}" for part in (domain or "").strip(".").split(".") if part)


def _extract_default_naming_context(conn):
    try:
        info = conn.server.info
        other = getattr(info, "other", {}) or {}
        vals = other.get("defaultNamingContext") or other.get("namingContexts")
        if vals:
            if isinstance(vals, (list, tuple)):
                return str(vals[0])
            return str(vals)
    except Exception:
        pass
    return None


def _connect_trust_host(hostname, session):
    """Try to open an LDAP connection to a trusted domain with the active
    session's credentials. Raises on failure. Returns (conn, base_dn)."""
    if not hostname:
        raise ValueError("empty trust hostname")
    password = session.get("password")
    nthash = session.get("nthash")
    if password is None and nthash:
        password = "aad3b435b51404eeaad3b435b51404ee:" + str(nthash)
    username = session.get("username") or ""
    domain = session.get("domain") or _domain_from_base_dn(session.get("base_dn", "")) or ""
    netbios = domain.split(".")[0].upper() if domain else ""

    attempts = []
    if session.get("kerberos") or session.get("ccache"):
        ccache = session.get("ccache")
        if ccache:
            os.environ["KRB5CCNAME"] = ccache

        def _kerb_attempt():
            return Connection(
                Server(hostname, get_info=ALL),
                authentication=SASL, sasl_mechanism=KERBEROS,
                sasl_credentials=(hostname, None),
                auto_bind=True, receive_timeout=15, auto_referrals=False,
            )
        attempts.append(("kerberos", _kerb_attempt))
    if password:
        user = f"{netbios}\\{username}" if netbios else username

        def _ntlm_attempt():
            return Connection(
                Server(hostname, get_info=ALL),
                user=user, password=password, authentication=NTLM,
                auto_bind=True, receive_timeout=15,
            )
        attempts.append(("ntlm", _ntlm_attempt))

    if not attempts:
        raise RuntimeError("no reusable credentials in the active session")

    errors = []
    for label, attempt in attempts:
        try:
            conn = attempt()
        except Exception as e:
            errors.append(f"{label}: {e}")
            continue
        base_dn = _extract_default_naming_context(conn)
        if not base_dn and "." in hostname:
            base_dn = _domain_to_dn(hostname)
        return conn, base_dn
    raise RuntimeError("; ".join(errors))


def _merge_zip(dst_zip, src_zip, filectr):
    """Append all JSON members of src_zip to dst_zip with a _NN chunk suffix.

    Existing member names are never overwritten; the counter is bumped until a
    free name is found so repeated trust merges can't collide with earlier data
    (including chunks written by the main collector).
    """
    with zipfile.ZipFile(src_zip, "r") as zin:
        with zipfile.ZipFile(dst_zip, "a", zipfile.ZIP_DEFLATED) as zout:
            existing = set(zout.namelist())
            ctr = int(filectr)
            for name in zin.namelist():
                if name.endswith("/"):
                    continue
                data = zin.read(name)
                if name.endswith(".json"):
                    base = name[:-5]
                    new_name = f"{base}_{ctr:02d}.json"
                    while new_name in existing:
                        ctr += 1
                        new_name = f"{base}_{ctr:02d}.json"
                    ctr += 1
                else:
                    new_name = name
                    while new_name in existing:
                        stem, dot, ext = name.rpartition(".")
                        new_name = f"{stem}_{ctr}{dot}{ext}" if dot else f"{name}_{ctr}"
                        ctr += 1
                zout.writestr(new_name, data)
                existing.add(new_name)


def _follow_trusts(session, collector, output_dir, zip_path, max_domains=20):
    seen = {}
    if collector.domainsid:
        seen[collector.domainsid.upper()] = "SELF"
    queue = list(collector.trusts)
    collected = 0
    while queue and collected < max_domains:
        hostname, sid = queue.pop(0)
        sid = (sid or "").upper()
        if not sid or sid in seen:
            continue
        seen[sid] = hostname
        print(f"[*] [--transitive] Trust {sid}: connecting to {hostname} ...")
        conn = None
        try:
            conn, new_base = _connect_trust_host(hostname, session)
            if not new_base:
                raise RuntimeError("could not determine target base DN")
            target_domain = _domain_from_base_dn(new_base) or hostname.lower()
            print(f"[*] [--transitive] Connected to {hostname} ({new_base}); collecting ...")
            # Collect into a private directory so a fast trust traversal can't
            # collide with the main <timestamp>_Bloodhound.zip file name.
            sub_dir = tempfile.mkdtemp(prefix="bh_trust_", dir=output_dir)
            try:
                sub = BloodHoundCollector(
                    conn, new_base, domain=target_domain,
                    output_path=sub_dir, verbose=True,
                )
                sub_zip = sub.collect()
                try:
                    _merge_zip(zip_path, sub_zip, collected + 1)
                except Exception as e:
                    print(f"[yellow][!] [--transitive] Could not merge {sub_zip}: {e}[/yellow]")
            finally:
                shutil.rmtree(sub_dir, ignore_errors=True)
            collected += 1
            for th, tsid in sub.trusts:
                tsid_up = (tsid or "").upper()
                if tsid_up and tsid_up not in seen and not any(
                        tsid_up == (q[1] or "").upper() for q in queue):
                    queue.append((th, tsid))
        except Exception as e:
            print(f"[yellow][!] [--transitive] Could not follow trust {hostname} ({sid}): {e}[/yellow]")
            print("[yellow]    Continuing with the data already collected.[/yellow]")
        finally:
            if conn is not None:
                try:
                    conn.unbind()
                except Exception:
                    pass
    if collected == 0:
        print("[yellow][!] [--transitive] No additional domains could be collected.[/yellow]")
    else:
        print(f"[bold green][+] [--transitive] Collected {collected} additional domain(s) into {zip_path}[/bold green]")


# ---------------------------------------------------------------------------
# Shell entry point
# ---------------------------------------------------------------------------

def _print_bloodhound_help():
    text = (
        "bloodhound - Collect BloodHound CE compatible JSON data from the active LDAP session\n"
        "Usage: bloodhound (--path DIR) (--no-transitive)\n"
        "  --path DIR       Write the zip into DIR (default: current directory)\n"
        "  --no-transitive  Disable trust-following (on by default; see --transitive below)\n"
        "  --transitive     Explicit on/off form, e.g. --transitive=false (default: on)\n"
        "By default this command runs every collection method in one pass: domains,\n"
        "users, computers, groups, GPOs, OUs, containers, ACL/ownership edges, and\n"
        "(best effort) every reachable domain trust via the active session's\n"
        "credentials -- i.e. the equivalent of bloodyAD's 'get bloodhound --transitive'\n"
        "or NetExec's '--collection All' with cross-trust enumeration. Nothing is left\n"
        "opt-in; disable only trust-following with --no-transitive if you want to stay\n"
        "within the current domain.\n"
        "Output: <UTC-YYYYMMDDTHHMMSS>_Bloodhound.zip containing BloodHound v5 JSON files\n"
        "  (domains, users, computers, groups, gpos, ous, containers)\n"
        "Import the zip in BloodHound CE (Administration -> Data Import).\n"
    )
    print(text, markup=False)


def _parse_bloodhound_args(args):
    # Default to the fullest collection: every object type (always dumped) plus
    # trust-following, so a bare `bloodhound` already matches `bloodyAD ... get
    # bloodhound --transitive` / NetExec's all-methods collection. Use
    # --no-transitive or --transitive=false to opt back out.
    opts = {"transitive": True, "path": None, "help": False, "errors": []}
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
            if orig_val is not None:
                if orig_val:
                    opts["path"] = orig_val
                else:
                    opts["errors"].append("--path requires a directory argument")
            elif i + 1 < len(args):
                opts["path"] = str(args[i + 1])
                i += 1
            else:
                opts["errors"].append("--path requires a directory argument")
        elif key in ("no-transitive", "no_transitive", "notransitive"):
            opts["transitive"] = False
        elif key == "transitive":
            if val is None:
                opts["transitive"] = True
            else:
                opts["transitive"] = val not in ("false", "0", "no", "off")
        else:
            opts["errors"].append(f"unknown argument: {raw}")
        i += 1
    return opts


def run_bloodhound(args=None, session=None, domain=None):
    """Shell command entry point: `bloodhound [--path <dir>] [--no-transitive]`.

    Runs the full collection every time (domains, trusts, users, computers,
    groups, GPOs, OUs, containers, ACLs); trust-following defaults to on
    unless --no-transitive / --transitive=false is passed.
    """
    opts = _parse_bloodhound_args(args)
    if opts.get("help"):
        _print_bloodhound_help()
        return None
    if opts.get("errors"):
        for err in opts["errors"]:
            print(f"[yellow][!] {err}[/yellow]")
        _print_bloodhound_help()
        return None
    if not session or not session.get("conn"):
        print("[bold red][!] No active session. Connect first (e.g. 'connect ...') or select one with 'use <id>'.[/bold red]")
        return None
    base_dn = session.get("base_dn")
    if not base_dn:
        print("[bold red][!] Active session has no base DN; reconnect and try again.[/bold red]")
        return None

    output_dir = opts.get("path") or os.getcwd()
    try:
        os.makedirs(output_dir, exist_ok=True)
    except Exception as e:
        print(f"[bold red][!] Cannot create output directory {output_dir}: {e}[/bold red]")
        return None

    domain_name = (domain or session.get("domain") or _domain_from_base_dn(base_dn) or "").lower()
    collector = BloodHoundCollector(
        session["conn"], base_dn, domain=domain_name,
        output_path=output_dir, verbose=True,
    )
    try:
        zip_path = collector.collect()
    except Exception as e:
        print(f"[bold red][!] BloodHound collection failed: {e}[/bold red]")
        return None

    if opts.get("transitive"):
        if not collector.trusts:
            print("[yellow][!] --transitive: no domain trusts found to follow.[/yellow]")
        else:
            print(f"[*] --transitive: {len(collector.trusts)} trust(s) found; trying current session credentials (best effort).")
            _follow_trusts(session, collector, output_dir, zip_path)
    return zip_path
