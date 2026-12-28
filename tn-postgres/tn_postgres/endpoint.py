"""Direct libpq connections for an explicitly named database."""

import ipaddress
import os
import re

import psycopg
from psycopg.conninfo import conninfo_to_dict

_ALLOWED = {"host", "port", "user", "password", "dbname", "sslmode", "sslrootcert"}
_NAME = re.compile(r"[a-z_][a-z0-9_]{0,62}")


def _host(value):
    if value == "localhost":
        value = "127.0.0.1"
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        label = r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?"
        if (len(value) > 253 or re.fullmatch(r"[0-9.]+", value)
                or not all(re.fullmatch(label, part) for part in value.split("."))):
            raise ValueError("Specify a single PostgreSQL host") from None
        return value.lower(), False
    if "%" in value:
        raise ValueError("Scoped PostgreSQL addresses are unsupported")
    return str(address), address.is_loopback


def _parameters(dsn):
    try:
        args = conninfo_to_dict(dsn)
    except psycopg.Error:
        raise ValueError("Invalid PostgreSQL connection string") from None
    if args.keys() - _ALLOWED or not args.get("user"):
        raise ValueError("Specify a PostgreSQL user, host and database without extra options")
    if not re.fullmatch(r"[a-zA-Z0-9_-]{1,63}", args.get("dbname", "")):
        raise ValueError("Specify a PostgreSQL database name")
    host, local = _host(args.get("host", ""))
    port = args.get("port", "5432")
    if not re.fullmatch(r"[0-9]{1,5}", port) or not 0 < int(port) <= 65535:
        raise ValueError("Invalid PostgreSQL port")
    mode = args.get("sslmode", "disable" if local else "verify-full")
    if mode != "verify-full" and not (local and mode == "disable"):
        raise ValueError("Remote PostgreSQL connections require sslmode=verify-full")
    if local:
        args["hostaddr"] = host
    elif not args.get("sslrootcert", "").strip():
        raise ValueError("Remote PostgreSQL connections require explicit sslrootcert")
    return dict(args, host=host, port=int(port), sslmode=mode, gssencmode="disable",
                connect_timeout=5, options="-c search_path=pg_catalog -c statement_timeout=30000")


class Endpoint:
    def __init__(self, dsn, schema):
        if not _NAME.fullmatch(schema) or schema == "public" or schema.startswith("pg_"):
            raise ValueError("Use a private PostgreSQL schema")
        self._args = _parameters(dsn)
        host = self._args["host"]
        server = f"[{host}]" if ":" in host else host
        self.destination = f"postgresql://{server}:{self._args['port']}/{self._args['dbname']}/{schema}/publications"

    def open(self):
        if "hostaddr" not in self._args and (os.getenv("PGHOSTADDR") or os.getenv("PGSERVICE")):
            raise ValueError("Unset PGHOSTADDR and PGSERVICE for remote PostgreSQL connections")
        return psycopg.connect(**self._args)
