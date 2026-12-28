"""GeoIP for whitelist rules (3.21.0).

A rule's "Source countries" (src_geo = "BD,SG") makes the agent accept that rule's traffic only from those
countries: the agent (1.15.0+) keeps one ipset per country, brgeo_<cc>, filled with the country's IPv4 networks
that the portal hands out (POST /api/agent/geo). The portal downloads the lists from a public source (setting
geoip_url, default ipdeny.com aggregated zones), keeps them in br_geo_lists, refreshes the ones in use every
geoip_refresh_days, and a user with ruddho.geoip.manage can update or upload a list by hand (/ruddho/geoip).
"""
from __future__ import annotations

import datetime as dt
import hashlib
import ipaddress
import logging
import urllib.request

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core import get_int, get_setting
from ...models import GeoList, Host, ProfileRule, utcnow

log = logging.getLogger("baaknet.geoip")
DEFAULT_URL = "https://www.ipdeny.com/ipblocks/data/aggregated/{cc}-aggregated.zone"
MAX_NETS = 500_000

_C = """AD Andorra|AE United Arab Emirates|AF Afghanistan|AG Antigua and Barbuda|AI Anguilla|AL Albania|AM Armenia|AO Angola|AQ Antarctica|AR Argentina|AS American Samoa|AT Austria|AU Australia|AW Aruba|AX Aland Islands|AZ Azerbaijan|BA Bosnia and Herzegovina|BB Barbados|BD Bangladesh|BE Belgium|BF Burkina Faso|BG Bulgaria|BH Bahrain|BI Burundi|BJ Benin|BL Saint Barthelemy|BM Bermuda|BN Brunei|BO Bolivia|BQ Caribbean Netherlands|BR Brazil|BS Bahamas|BT Bhutan|BW Botswana|BY Belarus|BZ Belize|CA Canada|CD Congo (DRC)|CF Central African Republic|CG Congo|CH Switzerland|CI Cote d'Ivoire|CK Cook Islands|CL Chile|CM Cameroon|CN China|CO Colombia|CR Costa Rica|CU Cuba|CV Cabo Verde|CW Curacao|CY Cyprus|CZ Czechia|DE Germany|DJ Djibouti|DK Denmark|DM Dominica|DO Dominican Republic|DZ Algeria|EC Ecuador|EE Estonia|EG Egypt|ER Eritrea|ES Spain|ET Ethiopia|FI Finland|FJ Fiji|FK Falkland Islands|FM Micronesia|FO Faroe Islands|FR France|GA Gabon|GB United Kingdom|GD Grenada|GE Georgia|GF French Guiana|GG Guernsey|GH Ghana|GI Gibraltar|GL Greenland|GM Gambia|GN Guinea|GP Guadeloupe|GQ Equatorial Guinea|GR Greece|GT Guatemala|GU Guam|GW Guinea-Bissau|GY Guyana|HK Hong Kong|HN Honduras|HR Croatia|HT Haiti|HU Hungary|ID Indonesia|IE Ireland|IL Israel|IM Isle of Man|IN India|IO British Indian Ocean Territory|IQ Iraq|IR Iran|IS Iceland|IT Italy|JE Jersey|JM Jamaica|JO Jordan|JP Japan|KE Kenya|KG Kyrgyzstan|KH Cambodia|KI Kiribati|KM Comoros|KN Saint Kitts and Nevis|KP North Korea|KR South Korea|KW Kuwait|KY Cayman Islands|KZ Kazakhstan|LA Laos|LB Lebanon|LC Saint Lucia|LI Liechtenstein|LK Sri Lanka|LR Liberia|LS Lesotho|LT Lithuania|LU Luxembourg|LV Latvia|LY Libya|MA Morocco|MC Monaco|MD Moldova|ME Montenegro|MF Saint Martin|MG Madagascar|MH Marshall Islands|MK North Macedonia|ML Mali|MM Myanmar|MN Mongolia|MO Macao|MP Northern Mariana Islands|MQ Martinique|MR Mauritania|MS Montserrat|MT Malta|MU Mauritius|MV Maldives|MW Malawi|MX Mexico|MY Malaysia|MZ Mozambique|NA Namibia|NC New Caledonia|NE Niger|NF Norfolk Island|NG Nigeria|NI Nicaragua|NL Netherlands|NO Norway|NP Nepal|NR Nauru|NU Niue|NZ New Zealand|OM Oman|PA Panama|PE Peru|PF French Polynesia|PG Papua New Guinea|PH Philippines|PK Pakistan|PL Poland|PM Saint Pierre and Miquelon|PR Puerto Rico|PS Palestine|PT Portugal|PW Palau|PY Paraguay|QA Qatar|RE Reunion|RO Romania|RS Serbia|RU Russia|RW Rwanda|SA Saudi Arabia|SB Solomon Islands|SC Seychelles|SD Sudan|SE Sweden|SG Singapore|SI Slovenia|SK Slovakia|SL Sierra Leone|SM San Marino|SN Senegal|SO Somalia|SR Suriname|SS South Sudan|ST Sao Tome and Principe|SV El Salvador|SX Sint Maarten|SY Syria|SZ Eswatini|TC Turks and Caicos Islands|TD Chad|TG Togo|TH Thailand|TJ Tajikistan|TK Tokelau|TL Timor-Leste|TM Turkmenistan|TN Tunisia|TO Tonga|TR Turkey|TT Trinidad and Tobago|TV Tuvalu|TW Taiwan|TZ Tanzania|UA Ukraine|UG Uganda|US United States|UY Uruguay|UZ Uzbekistan|VA Vatican City|VC Saint Vincent and the Grenadines|VE Venezuela|VG British Virgin Islands|VI U.S. Virgin Islands|VN Vietnam|VU Vanuatu|WF Wallis and Futuna|WS Samoa|YE Yemen|YT Mayotte|ZA South Africa|ZM Zambia|ZW Zimbabwe"""
COUNTRIES: dict[str, str] = {x[:2]: x[3:] for x in _C.split("|")}


def parse_networks(text: str) -> list[str]:
    """IPv4 networks from a zone / text / CSV file: the first token of each line that is an address or CIDR."""
    out = []
    for line in (text or "").splitlines():
        tok = line.strip().split("#", 1)[0].replace(",", " ").replace(";", " ").split()
        for t in tok[:3]:
            try:
                net = ipaddress.ip_network(t, strict=False)
            except ValueError:
                continue
            if net.version == 4:
                out.append(str(net))
            break
        if len(out) >= MAX_NETS:
            break
    return sorted(set(out), key=lambda n: ipaddress.ip_network(n))


def store(db: Session, cc: str, nets: list[str], source: str) -> GeoList:
    row = db.get(GeoList, cc) or GeoList(cc=cc)
    body = "\n".join(nets)
    row.cidrs, row.count, row.sha = body, len(nets), hashlib.sha256(body.encode()).hexdigest()
    row.source, row.updated_at, row.error = source[:255], utcnow(), ""
    db.add(row)
    return row


def download(db: Session, cc: str) -> GeoList:
    """Fetch one country's list from the configured source. Raises on failure (and records the error)."""
    url = (get_setting(db, "geoip_url").strip() or DEFAULT_URL).replace("{cc}", cc.lower()).replace("{CC}", cc.upper())
    try:
        req = urllib.request.Request(url, headers={"User-Agent": "BaakSAL-GeoIP/1"})
        with urllib.request.urlopen(req, timeout=30) as resp:
            text = resp.read(50_000_000).decode("utf-8", "replace")
        nets = parse_networks(text)
        if not nets:
            raise ValueError("the file had no IPv4 networks")
    except Exception as exc:  # noqa: BLE001
        row = db.get(GeoList, cc) or GeoList(cc=cc)
        row.error = f"{utcnow():%Y-%m-%d %H:%M} UTC: {exc}"[:500]
        db.add(row)
        raise
    return store(db, cc, nets, url)


def used_codes(db: Session) -> set[str]:
    out = set()
    for v in db.scalars(select(ProfileRule.src_geo).where(ProfileRule.src_geo != "")):
        out.update(c for c in (v or "").split(",") if c)
    return out


def host_geo(db: Session, host: Host) -> dict[str, str]:
    """{cc: sha} of the countries the host's active rules use (what the agent should have loaded)."""
    import json
    from .fwbackend import effective, of_policy
    codes = set()
    for hp in host.assignments:
        if hp.active and of_policy(hp.profile) == effective(host):
            for r in json.loads(hp.snapshot_json or "[]"):
                codes.update(c for c in (r.get("src_geo") or "").split(",") if c)
    if not codes:
        return {}
    rows = {g.cc: g for g in db.scalars(select(GeoList).where(GeoList.cc.in_(codes)))}
    return {c: (rows[c].sha if c in rows else "") for c in sorted(codes)}


_last_try: dict[str, float] = {}


def refresh_due(db: Session, limit: int = 3) -> int:
    """Worker: download lists that are used but missing, or older than geoip_refresh_days (0 = never refresh).
    A failed download is retried after an hour."""
    import time
    days = get_int(db, "geoip_refresh_days", 7)
    n = 0
    for cc in sorted(used_codes(db)):
        row = db.get(GeoList, cc)
        stale = row is None or not row.sha or (days > 0 and (not row.updated_at or utcnow() - row.updated_at > dt.timedelta(days=days)))
        if not stale or time.time() - _last_try.get(cc, 0) < 3600:
            continue
        _last_try[cc] = time.time()
        try:
            download(db, cc)
            log.info("GeoIP list %s downloaded", cc)
        except Exception as exc:  # noqa: BLE001
            log.warning("GeoIP list %s: %s", cc, exc)
        db.commit()
        n += 1
        if n >= limit:
            break
    return n
