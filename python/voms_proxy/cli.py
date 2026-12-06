"""Command-line interface for inspecting and creating RFC 3820 VOMS grid proxies."""

from __future__ import annotations

import argparse
import json
import os
import sys
from typing import List, Optional, Sequence, Tuple

import voms_proxy


def _parse_valid_duration(spec: str) -> int:
    """Parse an HH or HH:MM validity duration string into seconds."""
    text = spec.strip()
    if ":" in text:
        parts = text.split(":")
        if len(parts) != 2:
            raise ValueError(f"invalid duration {spec!r}: expected HH or HH:MM")
        hours = int(parts[0])
        minutes = int(parts[1])
        if hours < 0 or minutes < 0 or minutes >= 60:
            raise ValueError(f"invalid duration {spec!r}: hours >= 0 and 0 <= minutes < 60 required")
        total = hours * 3600 + minutes * 60
    else:
        hours = int(text)
        total = hours * 3600
    if total <= 0:
        raise ValueError(f"duration must be positive, got {spec!r}")
    return total


def _parse_voms_spec(spec: str) -> Tuple[str, str]:
    """Parse a VO specification such as 'cms' or 'cms:/cms/Role=production' into (vo, fqan)."""
    if ":" in spec:
        vo, fqan = spec.split(":", 1)
        vo = vo.strip().lower()
        fqan = fqan.strip()
        if not vo or not fqan:
            raise ValueError(f"invalid --voms specification {spec!r}")
        if not fqan.startswith("/"):
            fqan = f"/{fqan}"
        return vo, fqan
    vo = spec.strip().lower()
    if not vo:
        raise ValueError("VO name must not be empty")
    return vo, f"/{vo}"


def _cmd_info(args: argparse.Namespace) -> int:
    creds = voms_proxy.Credentials.chosen(
        proxy=args.proxy,
        experiment=args.vo,
    )
    st = voms_proxy.status(creds)

    if args.exists:
        ok = st.usable and not (args.vo and st.renew)
        return 0 if ok else 1

    if args.timeleft:
        left = max(0, st.seconds_left or 0) if st.usable else 0
        print(left)
        return 0 if (st.usable and left > 0) else 1

    if args.actimeleft:
        left = max(0, st.attributes_left or 0) if (st.usable and st.attributes_left is not None) else 0
        print(left)
        return 0 if (st.usable and st.attributes_left is not None and left > 0) else 1

    if args.json:
        print(json.dumps(st.to_dict(), indent=2))
        return 0 if st.usable else 1

    rows = [
        ("state", st.state),
        ("path", st.path or "(none)"),
        ("identity", st.identity or "(unknown)"),
    ]
    if st.expires is not None:
        left_s = st.seconds_left if st.seconds_left is not None else 0
        rows.append(("expires", f"{st.expires} ({left_s} s)"))
    if st.organisation is not None:
        rows.append(("vo", st.organisation))
    if st.attributes_expire is not None:
        ac_left_s = st.attributes_left if st.attributes_left is not None else 0
        rows.append(("ac expires", f"{st.attributes_expire} ({ac_left_s} s)"))
    if st.warning:
        rows.append(("warning", st.warning))
    if not st.usable:
        rows.append(("message", st.message))

    width = max(len(k) for k, _ in rows)
    for key, value in rows:
        print(f"{key:<{width}} : {value}")
    return 0 if st.usable else 1


def _cmd_init(args: argparse.Namespace) -> int:
    if args.valid and args.hours is not None:
        raise ValueError("specify at most one of --valid or --hours")
    if args.valid:
        lifetime = _parse_valid_duration(args.valid)
    elif args.hours is not None:
        if args.hours <= 0:
            raise ValueError("--hours must be positive")
        lifetime = int(args.hours * 3600)
    else:
        lifetime = 12 * 3600

    out_path = args.out or voms_proxy.default_proxy_path()
    if not out_path:
        raise ValueError("could not determine default proxy path; specify --out")

    cert_arg = args.cert or os.environ.get("X509_USER_CERT")
    key_arg = args.key or os.environ.get("X509_USER_KEY")
    source = voms_proxy.UserSource.find(
        globus_dir=args.globus_dir,
        certificate=cert_arg,
        key=key_arg,
    )
    source.check_private()

    passphrase = ""
    if source.is_encrypted():
        if args.pwstdin:
            line = sys.stdin.readline()
            passphrase = line.rstrip("\r\n")
        else:
            passphrase = voms_proxy.read_passphrase("Grid certificate passphrase: ")

    user = source.read(passphrase)
    passphrase = ""

    creds = voms_proxy.Credentials.chosen(authorities=args.ca_dir)
    ca_dir = creds.authorities

    ac_der: Optional[bytes] = None
    if not args.no_voms:
        if args.server:
            fqans: List[str] = list(args.fqan or [])
            if not fqans:
                raise ValueError("--server requires at least one --fqan (e.g. --fqan /cms)")
            ac_der = voms_proxy.fetch_attributes_from(
                args.server, fqans, user, lifetime=lifetime, ca_dir=ca_dir
            )
        elif args.voms:
            servers = voms_proxy.known_servers()
            parsed = [_parse_voms_spec(spec) for spec in args.voms]
            vos = {vo for vo, _ in parsed}
            if len(vos) > 1:
                raise ValueError(
                    "multiple distinct VOs requested; request one VO per proxy or use --server/--fqan"
                )
            vo = next(iter(vos))
            host = servers.get(vo)
            if host is None:
                known = ", ".join(sorted(servers))
                raise ValueError(
                    f"unknown VO {vo!r}; known VOs are {known} (or pass --server HOST --fqan FQAN)"
                )
            fqans = [fqan for _, fqan in parsed]
            ac_der = voms_proxy.fetch_attributes_from(
                host, fqans, user, lifetime=lifetime, ca_dir=ca_dir
            )

    made = voms_proxy.make_proxy(user, attributes=ac_der, lifetime=lifetime)
    made.write(out_path)
    if not args.quiet:
        subject = user.subject() or "(unknown)"
        print(f"Created proxy at {out_path}")
        print(f"Identity : {subject}")
        print(f"Expires  : {voms_proxy.utc(made.not_after)}")
    return 0


def _cmd_servers(_args: argparse.Namespace) -> int:
    servers = voms_proxy.known_servers()
    width = max((len(vo) for vo in servers), default=4)
    for vo in sorted(servers):
        print(f"{vo:<{width}}  {servers[vo]}")
    return 0


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="voms-proxy",
        description="Discover, inspect, and generate RFC 3820 X.509 VOMS grid proxy certificates.",
    )
    parser.add_argument(
        "--version",
        action="version",
        version=f"%(prog)s {voms_proxy.__version__}",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    p_info = sub.add_parser("info", help="Inspect an existing grid proxy certificate.")
    p_info.add_argument("--proxy", help="Explicit proxy certificate file path.")
    p_info.add_argument("--vo", help="Expected Virtual Organisation name (warns on mismatch).")
    p_info.add_argument("--json", action="store_true", help="Emit proxy status as JSON.")
    p_info.add_argument(
        "--exists", action="store_true", help="Exit 0 if a usable proxy exists, 1 otherwise."
    )
    p_info.add_argument(
        "--timeleft", action="store_true", help="Print remaining proxy lifetime in seconds."
    )
    p_info.add_argument(
        "--actimeleft",
        action="store_true",
        help="Print remaining VOMS attribute lifetime in seconds.",
    )
    p_info.set_defaults(func=_cmd_info)

    p_init = sub.add_parser("init", help="Generate a new RFC 3820 proxy certificate.")
    p_init.add_argument(
        "--voms",
        action="append",
        metavar="VO[:FQAN]",
        help="Request VOMS attributes for a known VO (e.g. 'cms' or 'cms:/cms/Role=production').",
    )
    p_init.add_argument(
        "--server",
        metavar="HOST[:PORT]",
        help="Explicit INDIGO IAM VOMS-AA hostname (or host:port) to query.",
    )
    p_init.add_argument(
        "--fqan",
        action="append",
        metavar="FQAN",
        help="FQAN to request when using --server (may be repeated).",
    )
    p_init.add_argument(
        "--no-voms",
        action="store_true",
        help="Create a plain RFC 3820 proxy without querying a VOMS server.",
    )
    p_init.add_argument("--hours", type=float, help="Proxy lifetime in hours (default: 12).")
    p_init.add_argument(
        "--valid", metavar="HH[:MM]", help="Proxy lifetime formatted as HH or HH:MM."
    )
    p_init.add_argument("--out", help="Output proxy file path (default: $X509_USER_PROXY or /tmp/x509up_u<uid>).")
    p_init.add_argument("--cert", help="Path to user certificate PEM or PKCS #12 (.p12) file.")
    p_init.add_argument("--key", help="Path to user private key PEM file.")
    p_init.add_argument("--globus-dir", help="Credential directory (default: ~/.globus).")
    p_init.add_argument("--ca-dir", help="Trusted CA directory (default: $X509_CERT_DIR or /etc/grid-security/certificates).")
    p_init.add_argument(
        "--pwstdin", action="store_true", help="Read key passphrase from stdin without a TTY prompt."
    )
    p_init.add_argument("--quiet", "-q", action="store_true", help="Suppress informational output.")
    p_init.set_defaults(func=_cmd_init)

    p_servers = sub.add_parser("servers", help="List built-in VO VOMS-AA server hostnames.")
    p_servers.set_defaults(func=_cmd_servers)

    return parser


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    try:
        return args.func(args)
    except (voms_proxy.VomsProxyError, ValueError, OSError) as exc:
        print(f"voms-proxy: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
