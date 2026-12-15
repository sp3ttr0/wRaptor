#!/usr/bin/env python3

# ===============================================================
# wRaptor - Automated Web App Scanning Script
# ---------------------------------------------------------------
# Author: Howell King Jr. | Github: https://github.com/sp3ttr0
# ===============================================================

import argparse
import copy
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timezone
import hashlib
import html
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import sys
import tempfile
import threading
import time
from urllib.parse import quote, urlsplit, urlunsplit
import uuid

from colorama import Fore, Style, init as colorama_init
import httpx

colorama_init(autoreset=True)


def print_banner():
    banner = fr"""
        ⣠⣶⣶⠶⠖⠒⠒⠦⣄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⠀⢠⠞⠁⠙⠏⢀⣀⣠⣤⣤⢬⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⡰⠃⠀⠐⠒⠉⠉⠉⠉⠉⠉⣩⡇⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⣀⣀⡀⠀⠀⠀⠀⠀⠀⠀
    ⢀⠃⠀⠀⠀⠀⠀⠀⣀⣀⠤⠚⠉⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⡤⠒⣉⠥⠄⠀⠩⠽⢶⣤⣀⠀⠀⠀
    ⢸⠀⠀⠀⠀⣼⠛⠉⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⡴⢋⡴⠋⠀⠀⠀⠀⠀⠀⠀⠈⠙⠳⢦⡀
    ⠘⠀⠀⠀⠀⢿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢠⠊⢠⠞⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⡇⠀⠀⠀⠀⠑⢤⣀⣀⣀⣠⠤⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⡴⠁⢠⡏⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⢿⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠉⠂⠤⣀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣀⠤⠒⠁⠀⣰⠏⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⠘⣷⠀⠀⠀⠀⠀⠀⠠⣀⠀⠀⠀⠀⠀⠀⠈⠉⠒⠒⠒⠒⠒⠂⠉⠁⠀⠀⠀⢀⡴⠃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⠀⠹⣆⠀⠀⣄⠀⠀⠀⠈⠑⢄⠀⠀⠀⡴⠀⠀⠀⢄⠀⠀⠀⠀⠀⠀⠀⢀⡴⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⠀⠀⠙⢦⡀⠈⠑⠢⢤⡤⠄⠀⢱⠀⢰⠁⠀⠀⠀⠈⢆⠀⠀⣀⡠⠔⠚⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⠀⠀⢰⠏⢹⣶⠒⣋⡥⣤⡄⠊⠁⠀⢸⡆⠀⠀⠀⠀⣸⠶⠋⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⠀⠀⢿⣿⣿⣿⡀⠘⣿⣶⡷⢤⢄⣀⠀⡇⠀⠀⠀⠀⢼⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⠀⠀⠀⠙⠻⠿⢧⠱⣤⡼⣧⡞⠀⢾⡉⠻⢦⡀⠀⠀⠈⠓⠲⢄⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⠀⠀⠀⠀⠀⠀⠈⠒⠛⢿⡁⠀⠀⠠⡇⠀⠀⠙⣄⠀⠀⠀⠀⠈⢣⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠙⠢⣄⠀⠑⢄⠀⠀⠈⠓⠤⢄⣀⣀⡀⢣⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⢀⣼⠃⢀⠼⠀⠀⠀⠀⠀⠀⠀⠀⠹⡀⢣⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⠀⠀⠀⠀⠀⠀⠀⠀⣀⣀⡤⢋⣍⣴⠃⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⡇⠀⢣⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⠀⠀⠀⠀⠀⢰⣟⢻⠋⢿⠭⠋⡾⠋⠀⠀⠀⠀⠀⠀⠀⠀⠀⢴⣿⣰⠀⡎⠣⣀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀
    ⠀⠀⠀⠀⠀⠀⠈⣉⡙⠒⢚⣒⠚⠁⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠈⠙⣿⡧⠻⠤⠿⡷⠀ {Style.BRIGHT} by sp3ttr0⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀⠀

        wRaptor 🦖 — Hunt Smarter, Not Harder
    """
    print(f"{Fore.CYAN}{banner}{Style.RESET_ALL}")


MODULES = ('curl', 'whatweb', 'nikto', 'waybackurls', 'ffuf', 'katana', 'nuclei', 'testssl', 'sslscan')
TLS_MODULES = {'testssl', 'sslscan'}
AUTH_MODULES = {'testssl', 'curl', 'whatweb', 'nikto', 'ffuf', 'nuclei', 'katana'}
STOP = threading.Event()


def timestamp():
    return datetime.now(timezone.utc).isoformat()


def positive_int(value):
    number = int(value)
    if number < 1:
        raise argparse.ArgumentTypeError('must be a positive integer')
    return number


def positive_float(value):
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        raise argparse.ArgumentTypeError('must be a finite positive number')
    return number


def normalize_target(raw):
    """Return a normalized URL and whether its scheme was explicitly supplied."""
    raw = raw.strip()
    explicit = '://' in raw
    try:
        if not raw or any(ord(c) <= 32 or ord(c) == 127 for c in raw):
            raise ValueError()
        parsed = urlsplit(raw if explicit else 'https://' + raw)
        if (parsed.scheme not in ('http', 'https') or not parsed.hostname
                or parsed.username is not None or parsed.password is not None
                or parsed.fragment or '\\' in raw):
            raise ValueError()
        host = parsed.hostname.encode('idna').decode('ascii').lower().rstrip('.')
        if ':' in host:
            host = '[' + str(ipaddress.IPv6Address(host)) + ']'
        elif not all(re.fullmatch(r'[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?', label)
                     for label in host.split('.')):
            raise ValueError()
        port = parsed.port
        if port == 0:
            raise ValueError()
        if port and (parsed.scheme, port) not in (('http', 80), ('https', 443)):
            host += ':' + str(port)
        return urlunsplit((parsed.scheme, host, parsed.path or '/', parsed.query, '')), explicit
    except (ValueError, UnicodeError):
        raise ValueError('Expected a domain or HTTP(S) URL without credentials, whitespace, or fragments') from None


def target_key(url):
    parsed = urlsplit(url)
    slug = re.sub(r'[^a-zA-Z0-9.-]', '_', parsed.netloc)[:80]
    return slug + '-' + hashlib.sha256(url.encode()).hexdigest()[:12]


class Redactor:
    def __init__(self, headers=()):
        from lib.discovery import SecretMask
        self.masker = SecretMask()
        secrets = set()
        for name, value in headers:
            secrets.add(value)
            if name.lower() in ('authorization', 'proxy-authorization'):
                secrets.add(value.split(' ', 1)[-1])
            if name.lower() == 'cookie':
                secrets.update(part.partition('=')[2].strip() for part in value.split(';'))
        self.secrets = sorted((s for s in secrets if s), key=len, reverse=True)
        variants = set(self.secrets)
        for value in self.secrets:
            variants.update((quote(value, safe=''), html.escape(value),
                             json.dumps(value)[1:-1]))
        self.pattern = re.compile('|'.join(re.escape(s) for s in sorted(variants, key=len, reverse=True))) if variants else None

    def __call__(self, text):
        text = str(text)
        if self.pattern:
            text = self.pattern.sub('[REDACTED]', text)
        # Also redact newly issued cookies and authorization lines in tool output.
        return re.sub(r'(?im)^(\s*(?:authorization|proxy-authorization|cookie|set-cookie)\s*:\s*)[^\r\n]+',
                      r'\1[REDACTED]', text)


def read_headers(args):
    lines = list(args.header)
    if args.headers_file:
        lines.extend(Path(args.headers_file).read_text(encoding='utf-8').splitlines())
    if args.cookie:
        lines.append('Cookie: ' + args.cookie)
    if args.cookie_file:
        lines.append('Cookie: ' + Path(args.cookie_file).read_text(encoding='utf-8').strip())
    headers = {}
    for line in lines:
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        name, separator, value = line.partition(':')
        name, value = name.strip(), value.strip()
        if (not separator or not re.fullmatch(r"[!#$%&'*+.^_`|~0-9A-Za-z-]+", name)
                or not value or any(ord(c) < 32 or ord(c) > 126 for c in value)):
            raise ValueError('Invalid header: use one ASCII Name: value per line')
        if name.lower() in headers:
            raise ValueError('Duplicate header names are not supported')
        headers[name.lower()] = (name, value)
    return list(headers.values())


def parse_args(argv=None):
    parser = argparse.ArgumentParser(
        description='wRaptor — scan web applications and generate evidence-based HTML/JSON reports.',
        allow_abbrev=False, add_help=False,
        formatter_class=lambda prog: argparse.RawDescriptionHelpFormatter(prog, width=96, max_help_position=30),
        epilog="""Examples:
  python wRaptor.py https://example.com
  python wRaptor.py -l targets.txt --threads 4
  python wRaptor.py https://example.com --modules curl,whatweb,nikto
  python wRaptor.py https://example.com --exclude nuclei,ffuf
  python wRaptor.py https://example.com --headers-file headers.txt
  python wRaptor.py --resume results/<target>/<run-id>/data/run.json
  python wRaptor.py --check-tools
""")
    parser.add_argument('-h', '--help', action='help', help='Show this guide and exit without scanning.')
    targets = parser.add_argument_group('Targets and saved scans')
    targets.add_argument('target', nargs='?', metavar='TARGET', help='One domain or HTTP(S) URL, such as example.com or https://example.com/app. Use this OR --targets-file. Bare domains try HTTPS first, then HTTP.')
    targets.add_argument('-l', '--targets-file', metavar='FILE', help='Read domains/URLs from a text file, one per line. Blank lines and lines starting with # are ignored.')
    targets.add_argument('-r', '--resume', metavar='PATH', help='Resume from a previous run folder, its data/ folder, or run.json. Creates a new run and reuses eligible outputs. Supply authentication again; do not combine with a new target.')
    targets.add_argument('-ai', '--ai-review', metavar='MODEL', help='Ask a locally installed Ollama model to summarize Possible Cross-Site Scripting (XSS) evidence during this run.')
    targets.add_argument('--dom-js', action='append', default=[], type=Path, metavar='FILE',
                         help='Review a saved JavaScript file for direct DOM XSS indicators. Repeat for more files.')
    scanners = parser.add_argument_group('Scanner selection and tool checks')
    scanners.add_argument('-ct', '--check-tools', action='store_true', help='Check installed scanner versions and required options, then exit without scanning. Takes no target; respects --modules and --exclude.')
    scanners.add_argument('-m', '--modules', metavar='NAMES', default=','.join(MODULES), help='Run only these comma-separated scanners. Choices: curl, whatweb, nikto, waybackurls, ffuf, katana, nuclei, testssl, sslscan. Default: all nine.')
    scanners.add_argument('-x', '--exclude', metavar='NAMES', action='append', default=[], help='Skip comma-separated scanners from the selected modules. May be repeated. Example: --exclude nuclei,ffuf.')
    scanners.add_argument('-nt', '--nuclei-template', metavar='PATH', help='Use a Nuclei template file or directory. Default: Nuclei chooses from its installed templates.')
    scanners.add_argument('-w', '--wordlist', metavar='FILE', help='Use this list of paths for ffuf. Default: SecLists directory-list-2.3-medium.txt when installed, then Dirb common.txt or SecLists common.txt.')
    pace = parser.add_argument_group('Concurrency, request rates, and time limits')
    pace.add_argument('-t', '--threads', metavar='COUNT', type=positive_int, default=6, help='Maximum scanner processes running at once across all targets. This is separate from ffuf request threads. Default: 6.')
    pace.add_argument('-tc', '--target-concurrency', metavar='COUNT', type=positive_int, default=1, help='Number of targets scanned at the same time. They share the --threads limit. Default: 1.')
    pace.add_argument('-tt', '--tool-timeout', metavar='SECONDS', type=positive_float, default=1800, help='Stop an individual scanner after this many seconds and keep its partial output. Default: 1800 (30 minutes).')
    pace.add_argument('-pt', '--probe-timeout', metavar='SECONDS', type=positive_float, default=8, help='Timeout for HTTP reachability, verification, ffuf requests, and direct TLS probes. Default: 8.')
    pace.add_argument('-nr', '--nuclei-rate', metavar='REQUESTS', type=positive_int, default=20, help='Maximum Nuclei requests per second per scanner process. Default: 20.')
    pace.add_argument('-fr', '--ffuf-rate', metavar='REQUESTS', type=positive_int, default=10, help='Maximum ffuf requests per second per scanner process. Default: 10.')
    pace.add_argument('-ft', '--ffuf-threads', metavar='COUNT', type=positive_int, default=10, help='Concurrent request workers inside each ffuf process. Requests also obey --ffuf-rate. Default: 10.')
    pace.add_argument('-ww', '--whatweb-wait', metavar='SECONDS', type=positive_int, default=1, help='Whole seconds WhatWeb waits between connections. Default: 1.')
    pace.add_argument('-np', '--nikto-pause', metavar='SECONDS', type=positive_float, default=1, help='Seconds Nikto waits between requests; decimals are allowed, such as 0.5. Default: 1.')
    pace.add_argument('-kd', '--katana-depth', metavar='COUNT', type=positive_int, default=3, help='Maximum Katana crawl depth. Default: 3.')
    pace.add_argument('-kr', '--katana-rate', metavar='REQUESTS', type=positive_int, default=10, help='Maximum Katana requests per second. Default: 10.')
    pace.add_argument('-kl', '--katana-limit', metavar='COUNT', type=positive_int, default=100, help='Maximum pages per origin in Katana. Default: 100.')
    pace.add_argument('-kt', '--katana-duration', metavar='SECONDS', type=positive_int, default=120, help='Maximum Katana crawl duration. Default: 120 seconds.')
    connection = parser.add_argument_group('HTTP and HTTPS connections')
    connection.add_argument('-sf', '--allow-scheme-fallback', action='store_true', help='If an explicitly supplied HTTP(S) URL cannot be reached, also try the other scheme. Bare domains already allow this by default.')
    connection.add_argument('-k', '--insecure', action='store_true', help='Skip HTTPS certificate validation in HTTP probes/verification and curl, for example for a self-signed test target. Certificate trust checks remain separate.')
    authentication = parser.add_argument_group('Authentication and custom headers')
    authentication.add_argument('-H', '--header', metavar='HEADER', action='append', default=[], help='Add a quoted HTTP header; may be repeated. Example: -H "Authorization: Bearer TOKEN". Not sent to Waybackurls or sslscan.')
    authentication.add_argument('-hf', '--headers-file', metavar='FILE', help='Read HTTP headers from a file, one Name: value per line. Useful for keeping credentials out of your command history.')
    cookie = authentication.add_mutually_exclusive_group()
    cookie.add_argument('-c', '--cookie', metavar='VALUE', help='Send this quoted Cookie header value, such as "session=VALUE". Cannot be combined with --cookie-file.')
    cookie.add_argument('-cf', '--cookie-file', metavar='FILE', help='Read the Cookie header value from a file. Store only its value, such as session=VALUE; not browser cookie-jar format.')
    output = parser.add_argument_group('Reports and terminal output')
    output.add_argument('-o', '--output-dir', metavar='DIR', default='results', help='Save reports, evidence, logs, and resume metadata under this directory. Default: results. Each scan gets a separate run folder.')
    output.add_argument('-q', '--no-progress', action='store_true', help='Hide the scanner progress panel and status updates. Reports and raw evidence/log files are still saved.')
    parser.add_argument('-vf', '--verify-findings', action='store_true', help=argparse.SUPPRESS)  # Legacy no-op; verification is automatic.
    tokens = list(sys.argv[1:] if argv is None else argv)
    args = parser.parse_args(tokens)
    if args.verify_findings and (args.resume or args.check_tools):
        parser.error('--verify-findings cannot be combined with --resume or --check-tools')
    # Capture supplied destinations rather than spelling, so resume handles long,
    # short, attached-value and combined boolean options consistently.
    supplied = set()
    if args.resume:
        actions = [(action, action.default) for action in parser._actions if action.option_strings]
        try:
            for action, _ in actions:
                action.default = argparse.SUPPRESS
            explicit_args = parser.parse_args(tokens)
            supplied = {'--' + key.replace('_', '-') for key in vars(explicit_args)}
        finally:
            for action, default in actions:
                action.default = default
    args.resume_data = None
    if args.resume:
        if args.target or args.targets_file or args.check_tools:
            parser.error('--resume cannot be combined with targets or --check-tools')
        try:
            args.resume_data = load_resume(args.resume)
        except (OSError, ValueError, TypeError, KeyError, AttributeError):
            parser.error('Invalid or unsupported resume manifest; use a target data/run.json or session run.json')
        for key, value in args.resume_data['settings'].items():
            option = '--' + key.replace('_', '-')
            if option in supplied and key not in ('threads', 'target_concurrency', 'tool_timeout', 'probe_timeout', 'modules'):
                parser.error(option + ' cannot be changed when resuming; start a new scan instead')
            if option not in supplied:
                setattr(args, key, ','.join(value) if key == 'modules' else value)
        if '--output-dir' not in supplied:
            args.output_dir = str(args.resume_data['base'])
    elif not args.check_tools and bool(args.target) == bool(args.targets_file):
        parser.error('Provide either target or --targets-file')
    elif args.check_tools and (args.target or args.targets_file):
        parser.error('--check-tools does not take a target')
    args.modules = list(dict.fromkeys(s.strip() for s in args.modules.split(',')))
    if not args.modules or any(m not in MODULES for m in args.modules):
        parser.error('--modules must contain names from: ' + ','.join(MODULES))
    excluded = {name.strip() for group in args.exclude for name in group.split(',')}
    if any(name not in MODULES for name in excluded):
        parser.error('--exclude must contain names from: ' + ','.join(MODULES))
    args.modules = [name for name in args.modules if name not in excluded]
    if not args.modules:
        parser.error('No modules remain after --exclude')
    try:
        for option in ('nuclei_template', 'wordlist', 'headers_file', 'cookie_file', 'targets_file'):
            value = getattr(args, option)
            if value:
                path = Path(value).expanduser().resolve()
                if not path.exists() or (option != 'nuclei_template' and not path.is_file()):
                    raise ValueError('Invalid --' + option.replace('_', '-') + ' path')
                setattr(args, option, str(path))
        args.headers = read_headers(args)
        if 'ffuf' in args.modules and not args.check_tools:
            args.wordlist = ffuf_wordlist(args)
        lines = Path(args.targets_file).read_text(encoding='utf-8').splitlines() if args.targets_file else ([args.target] if args.target else [])
        targets = {}
        for line in lines:
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            url, explicit = normalize_target(line)
            # Explicit scheme wins if both the bare domain and its HTTPS URL occur.
            targets[url] = targets.get(url, False) or explicit
        if args.resume_data:
            targets = dict(args.resume_data['targets'])
            expected = set(args.resume_data['header_names'])
            if expected != {name.lower() for name, _ in args.headers}:
                raise ValueError('Resume requires the original header names; resupply headers/cookies (values are never saved)')
            if any(m not in args.resume_data['settings']['modules'] for m in args.modules):
                raise ValueError('Resume can only select modules from the original run')
        if not targets and not args.check_tools:
            raise ValueError('Target list is empty')
        args.targets = list(targets.items())
        if args.headers and len({urlsplit(u).netloc for u in targets}) > 1:
            raise ValueError('Use separate runs for authenticated targets on different hosts or ports')
    except (ValueError, OSError, UnicodeError) as exc:
        # Do not echo arguments or file contents that may contain credentials.
        parser.error(str(exc) if isinstance(exc, ValueError) else 'Could not read input file')
    return args


# Scan settings are persisted without authentication values or input-file contents.
SAVED_SETTINGS = ('modules', 'threads', 'target_concurrency', 'tool_timeout', 'probe_timeout',
                  'allow_scheme_fallback', 'insecure', 'nuclei_template', 'wordlist',
                  'nuclei_rate', 'ffuf_rate', 'ffuf_threads', 'whatweb_wait', 'nikto_pause',
                  'katana_depth', 'katana_rate', 'katana_limit', 'katana_duration')


def load_resume(location):
    manifest = Path(location).expanduser().resolve()
    if manifest.is_dir():
        target_manifest = manifest/'data/run.json'
        manifest = target_manifest if target_manifest.is_file() else manifest/'run.json'
    data = json.loads(manifest.read_text(encoding='utf-8'))
    if data.get('schema_version') != 1 or data.get('kind') != 'webraptor-run':
        raise ValueError('Unknown manifest')
    if manifest.name != 'run.json':
        raise ValueError('Unknown manifest filename')
    target_layout = manifest.parent.name == 'data' and manifest.parent.parent.name == data['run_id']
    session_layout = manifest.parent.parent.name == '_runs' and manifest.parent.name == data['run_id']
    if not target_layout and not session_layout:
        raise ValueError('Manifest must remain in its original target or session layout')
    data['settings'].pop('js_advisories', None)  # Ignore the retired JavaScript-advisory setting in older v1 runs.
    if 'dirsearch' in data['settings'].get('modules', []):
        # Preserve other eligible scanner outputs; discovery must run anew.
        data['settings']['modules'] = ['ffuf' if m == 'dirsearch' else m for m in data['settings']['modules']]
        for old, new in (('dirsearch_rate', 'ffuf_rate'), ('dirsearch_threads', 'ffuf_threads')):
            data['settings'][new] = data['settings'].pop(old)
    else:
        # Older runs may have excluded discovery but still saved its settings.
        for old, new in (('dirsearch_rate', 'ffuf_rate'), ('dirsearch_threads', 'ffuf_threads')):
            if old in data['settings'] and new not in data['settings']:
                data['settings'][new] = data['settings'].pop(old)
    for key, default in (('katana_depth', 3), ('katana_rate', 10), ('katana_limit', 100), ('katana_duration', 120)):
        data['settings'].setdefault(key, default)
    if set(data['settings']) != set(SAVED_SETTINGS):
        raise ValueError('Incomplete settings')
    settings = data['settings']
    if (not isinstance(settings['modules'], list) or not settings['modules']
            or any(m not in MODULES for m in settings['modules'])):
        raise ValueError('Invalid modules')
    for key in ('threads', 'target_concurrency', 'nuclei_rate', 'ffuf_rate', 'ffuf_threads', 'whatweb_wait', 'katana_depth', 'katana_rate', 'katana_limit', 'katana_duration'):
        if type(settings[key]) is not int or settings[key] < 1:
            raise ValueError('Invalid numeric settings')
    for key in ('tool_timeout', 'probe_timeout', 'nikto_pause'):
        if type(settings[key]) not in (int, float) or not math.isfinite(settings[key]) or settings[key] <= 0:
            raise ValueError('Invalid timeout settings')
    for key in ('insecure', 'allow_scheme_fallback'):
        if type(settings[key]) is not bool:
            raise ValueError('Invalid boolean setting')
    for key in ('wordlist', 'nuclei_template'):
        if settings[key] is not None and not isinstance(settings[key], str):
            raise ValueError('Invalid path setting')
    if not isinstance(data['header_names'], list) or not all(isinstance(n, str) for n in data['header_names']):
        raise ValueError('Invalid headers')
    if not isinstance(data['targets'], list) or not data['targets']:
        raise ValueError('Invalid targets')
    for target, explicit in data['targets']:
        if '[REDACTED]' in target or normalize_target(target)[0] != target or type(explicit) is not bool:
            raise ValueError('Target unavailable for resume')
    if target_layout:
        target_folder = manifest.parent.parent
        if len(data['targets']) != 1 or target_folder.parent.name != target_key(data['targets'][0][0]):
            raise ValueError('Target manifest does not match its target folder')
        data['base'] = target_folder.parent.parent
    else:
        data['base'] = manifest.parent.parent.parent
    return data


def file_digest(path):
    digest = hashlib.sha256()
    with path.open('rb') as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b''):
            digest.update(block)
    return digest.hexdigest()


def reusable_results(target, args):
    if not args.resume_data:
        return {}
    data = args.resume_data
    folder = data['base'] / target_key(target) / data['run_id']
    try:
        summary_path = folder / 'data' / 'summary.json'
        if not summary_path.exists():
            summary_path = folder / 'summary.json'  # Pre-layout runs remain resumable.
        summary = json.loads(summary_path.read_text(encoding='utf-8'))
        if summary['target'] != target:
            return {}
        reusable = {}
        for result in summary['modules']:
            module = result['module']
            if module not in args.modules or result['status'] not in ('completed', 'not_applicable'):
                continue
            valid = True
            artifacts = result['artifacts']
            if result['status'] == 'completed' and not artifacts:
                continue
            for relative in artifacts:
                if not isinstance(relative, str) or Path(relative).is_absolute() or '..' in Path(relative).parts:
                    valid = False
                    break
                path = (folder / relative).resolve()
                if (not path.is_relative_to(folder.resolve()) or not path.is_file()
                        or result.get('artifact_hashes', {}).get(relative) != file_digest(path)):
                    valid = False
                    break
            if valid:
                reusable[module] = (folder, result)
        return reusable
    except (OSError, ValueError, KeyError, TypeError, AttributeError):
        return {}


class Progress:
    LABELS = {'whatweb': 'WhatWeb', 'nikto': 'Nikto', 'ffuf': 'ffuf', 'katana': 'Katana',
              'nuclei': 'Nuclei', 'waybackurls': 'Waybackurls',
              'verification': 'Finding Verification'}
    OUTCOMES = {'completed': 'Finished', 'incomplete': 'Incomplete', 'failed': 'Failed', 'timed_out': 'Timed Out',
                'cancelled': 'Cancelled', 'skipped': 'Skipped', 'reused': 'Reused',
                'not_applicable': 'Not Applicable', 'queued': 'Queued', 'running': 'Running'}

    def __init__(self, targets, modules, enabled=True, interval=.2):
        self.enabled, self.interval = enabled, interval
        self.lock, self.finished = threading.Lock(), threading.Event()
        self.started = time.monotonic()
        self.states = {(target_key(t), m): ('queued', self.started) for t, _ in targets for m in modules}
        self.labels = {target_key(t): urlsplit(t).netloc for t, _ in targets}
        self.elapsed, self.percentages = {}, {}
        self.scanner_metrics = {}
        self.katana_activity = {}
        self.nikto_activity = {}
        self.tls_activity = {}
        self.whatweb_activity = {}
        self.wayback_activity = {}
        self.curl_activity = {}
        self.stale_after = 30.0
        self.worker = None
        self.tty = sys.stderr.isatty() and os.environ.get('TERM') != 'dumb'
        self.color = self.tty and 'NO_COLOR' not in os.environ
        self.lines = 0
        self.multiple = len(targets) > 1

    def output(self, target, module, text):
        # Raw output is already redacted and saved by run_command. Consume only
        # recognized scanner progress fields, never arbitrary percentages in findings.
        if not self.enabled:
            return
        if module == 'katana':
            try:
                record = json.loads(text)
                if not isinstance(record, dict) or not isinstance(record.get('request'), dict):
                    return
            except ValueError:
                return
            key = (target_key(target), module)
            with self.lock:
                if self.states.get(key, (None,))[0] == 'running':
                    entry = self.katana_activity.setdefault(key, {'responses': 0})
                    entry.update(responses=entry['responses'] + 1, updated=time.monotonic())
            return
        if module == 'curl':
            if not text.strip():
                return
            key = (target_key(target), module)
            with self.lock:
                if self.states.get(key, (None,))[0] != 'running':
                    return
                activity = self.curl_activity.setdefault(key, {})
                activity['output_at'] = time.monotonic()
                response = re.match(r'^HTTP/(\d+(?:\.\d+)?)\s+([1-5]\d{2})(?:\s|$)', text.strip())
                if response:
                    activity.update(protocol=response[1], http_status=response[2], response_at=time.monotonic())
                error = re.match(r'^curl:\s*\((\d+)\)', text.strip())
                if error:
                    activity['error_code'] = error[1]
            return
        if module == 'waybackurls':
            if not text.strip():
                return
            key = (target_key(target), module)
            value = text.strip()
            is_url = False
            if re.fullmatch(r'https?://[^\s]+', value, re.I):
                try:
                    is_url = bool(urlsplit(value).hostname)
                except ValueError:
                    pass
            with self.lock:
                if self.states.get(key, (None,))[0] != 'running':
                    return
                activity = self.wayback_activity.setdefault(key, {'urls': 0})
                activity['output_at'] = time.monotonic()
                if is_url:
                    activity['urls'] += 1
                    activity['url_at'] = time.monotonic()
            return
        if module == 'whatweb':
            if not text.strip():
                return
            key = (target_key(target), module)
            with self.lock:
                if self.states.get(key, (None,))[0] != 'running':
                    return
                activity = self.whatweb_activity.setdefault(key, {})
                activity['output_at'] = time.monotonic()
                value = text.strip()
                stage = None
                if value.startswith('WhatWeb report for '):
                    stage = 'Technology report'
                elif re.fullmatch(r'Detected Plugins:', value):
                    stage = 'Detected plugin details'
                elif re.fullmatch(r'HTTP Headers:', value):
                    stage = 'HTTP response headers'
                elif value.startswith('ERROR Opening:'):
                    stage = 'Connection error reported'
                status = re.match(r'^Status\s*:\s*([1-5]\d{2})(?:\s|$)', value)
                if status:
                    activity['http_status'] = status[1]
                if stage:
                    activity['stage'] = stage
                    activity['stage_at'] = time.monotonic()
            return
        if module in ('testssl', 'sslscan'):
            if not text.strip():
                return
            # Select fixed labels from testssl headings, never echo target data.
            stages = (
                (r'^Testing HTTP header response', 'HTTP headers'),
                (r'^Testing protocols', 'TLS protocols'),
                (r'^Testing cipher categories', 'Cipher categories'),
                (r"^Testing server's cipher preferences", 'Server cipher preferences'),
                (r'^Testing server defaults', 'Server defaults and certificate'),
                (r'^Testing robust forward secrecy', 'Forward secrecy'),
                (r'^Testing ciphers per protocol', 'Ciphers per protocol'),
                (r'^Testing ciphers with', 'Cipher support'),
                (r'^Testing vulnerabilities', 'TLS vulnerabilities'),
                (r'^Testing for ', 'TLS vulnerability checks'),
                (r'^Checking for ', 'Additional TLS checks'),
            )
            if module == 'sslscan':
                stages = (
                    (r'^Testing SSL server\b', 'TLS server checks'),
                    (r'^SSL/TLS Protocols\s*:', 'TLS protocols'),
                    (r'^TLS Fallback SCSV\s*:', 'TLS fallback protection'),
                    (r'^TLS renegotiation\s*:', 'TLS renegotiation'),
                    (r'^TLS Compression\s*:', 'TLS compression'),
                    (r'^Heartbleed\s*:', 'Heartbleed checks'),
                    (r'^Supported Server Cipher', 'Server cipher support'),
                    (r'^Server Key Exchange Group', 'Key exchange groups'),
                    (r'^SSL Certificate\s*:', 'Server certificate'),
                )
            key = (target_key(target), module)
            with self.lock:
                if self.states.get(key, (None,))[0] != 'running':
                    return
                activity = self.tls_activity.setdefault(key, {})
                activity['output_at'] = time.monotonic()
                for pattern, label in stages:
                    if re.search(pattern, text.strip(), re.I):
                        activity['stage'] = label
                        activity['stage_at'] = time.monotonic()
                        break
            return
        if module == 'nikto':
            if not re.match(r'^\s*[-+]\s+(?:STATUS:|Start Time:|Server:|Target |End Time:|[0-9]+ requests:)', text):
                # Findings still establish output activity without exposing their text.
                if not re.match(r'^\s*\+ ', text):
                    return
            key = (target_key(target), module)
            with self.lock:
                if self.states.get(key, (None,))[0] != 'running':
                    return
                activity = self.nikto_activity.setdefault(key, {})
                activity['output_at'] = time.monotonic()
                completed = re.search(r'STATUS: Completed (\d+) requests', text)
                if completed:
                    activity['requests'] = int(completed[1])
                    activity['progress_at'] = time.monotonic()
                    percent = re.search(r'~(\d+(?:\.\d+)?)% complete', text)
                    self.percentages.pop(key, None)
                    if percent and 0 <= float(percent[1]) <= 100:
                        self.percentages[key] = float(percent[1])
                    plugin = re.search(r"currently in plugin '([A-Za-z0-9_ .-]{1,60})'", text)
                    if plugin:
                        activity['plugin'] = plugin[1]
                timing = re.search(r'STATUS:.*?10 requests: (\d+(?:\.\d+)?) sec', text)
                if timing:
                    activity['timing'] = timing[1]
            return
        match = None
        if module == 'ffuf':
            match = re.search(r'Progress: \[(\d+)/(\d+)\].*?([\d.]+) req/sec.*?Errors: (\d+)', text)
            if match:
                done, total, rate = match[1], match[2], match[3]
                percent = 100 * int(done) / int(total) if int(total) else -1
        elif module == 'nuclei':
            if text.lstrip().startswith('{'):
                try:
                    stats = json.loads(text)
                    if not isinstance(stats, dict) or not re.fullmatch(r'\d+:\d+:\d+', str(stats.get('duration', ''))):
                        return
                    if not all(re.fullmatch(r'\d+(?:\.\d+)?', str(stats.get(k, ''))) for k in ('percent', 'requests', 'total')):
                        return
                    text = f"[{stats['duration']}] Requests: {stats['requests']}/{stats['total']} ({stats['percent']}%)"
                    for source, label in (('rps', 'RPS'), ('errors', 'Errors')):
                        value = str(stats.get(source, ''))
                        if re.fullmatch(r'\d+(?:\.\d+)?', value):
                            text += f' | {label}: {value}'
                except (ValueError, TypeError):
                    return
            match = re.search(r'\[\d+:\d+:\d+\].*?Requests:\s*(\d+)/(\d+)\s*\((\d{1,3}(?:\.\d+)?)%\)', text, re.I)
            if match:
                done, total, percent = match[1], match[2], match[3]
                rps = re.search(r'\bRPS:\s*(\d+(?:\.\d+)?)', text, re.I)
                rate = rps[1] if rps else None
        if not match or not 0 <= float(percent) <= 100:
            return
        done, total = int(done), int(total)
        if total <= 0 or done > total:
            return
        errors = re.search(r'\berrors\s*:\s*(\d+)', text, re.I)
        with self.lock:
            key = (target_key(target), module)
            if self.states.get(key, (None,))[0] == 'running':
                if module != 'ffuf':
                    self.percentages[key] = float(percent)
                self.scanner_metrics[key] = {
                    'done': done, 'total': total, 'rate': rate,
                    'errors': errors[1] if errors else None, 'updated': time.monotonic()}


    def update(self, target, module, status):
        if not self.enabled:
            return
        with self.lock:
            key = (target_key(target), module)
            old, since = self.states.get(key, ('queued', time.monotonic()))
            if old == status:
                return
            now = time.monotonic()
            self.states[key] = (status, now)
            self.elapsed[key] = now - since if old == 'running' else 0
            if status == 'running':
                self.percentages.pop(key, None)
                self.scanner_metrics.pop(key, None)
                self.nikto_activity.pop(key, None)
                self.tls_activity.pop(key, None)
                self.whatweb_activity.pop(key, None)
                self.wayback_activity.pop(key, None)
                self.curl_activity.pop(key, None)
            if not self.tty:
                label = self.LABELS.get(module, module)
                if self.multiple:
                    label += ' (' + self.labels.get(key[0], '') + ')'
                message = f'Running {label}' if status == 'running' else f'{label}: {self.OUTCOMES.get(status, status)} ({self.elapsed[key]:.1f}s)'
                print(message, file=sys.stderr, flush=True)

    def render(self):
        if not self.enabled or not self.tty:
            return
        with self.lock:
            width, height = shutil.get_terminal_size((80, 24))
            width = max(1, width - 1)  # Avoid autowrap at the last terminal column.
            now = time.monotonic()
            rows, counts, groups = [], {}, []
            spinner = '|/-\\'[int((now - self.started) * 5) % 4]
            for key, (status, since) in self.states.items():
                group_start = len(rows)
                counts[status] = counts.get(status, 0) + 1
                label = self.LABELS.get(key[1], key[1])
                if self.multiple:
                    label = self.labels.get(key[0], '') + ' / ' + label
                elapsed = now - since if status == 'running' else self.elapsed.get(key, 0)
                state = self.OUTCOMES.get(status, status)
                symbol = spinner if status == 'running' else '+' if status in ('completed', 'reused') else '!' if status in ('failed', 'timed_out') else '-'
                percentage = self.percentages.get(key) if status == 'running' else None
                metrics = self.scanner_metrics.get(key)
                age = now - metrics['updated'] if metrics else now - since
                activity = self.nikto_activity.get(key, {})
                if key[1] == 'nikto':
                    age = now - activity.get('progress_at', since)
                stale = key[1] in ('ffuf', 'nuclei', 'nikto') and status == 'running' and age >= self.stale_after
                if key[1] == 'katana' and status == 'running':
                    katana_activity = self.katana_activity.get(key, {})
                    age = now - katana_activity.get('updated', since)
                    stale = age >= self.stale_after
                tls_activity = self.tls_activity.get(key, {})
                tls_age = now - tls_activity.get('output_at', since)
                if key[1] in ('testssl', 'sslscan') and status == 'running':
                    stale = tls_age >= self.stale_after
                web_activity = self.whatweb_activity.get(key, {})
                web_age = now - web_activity.get('output_at', since)
                if key[1] == 'whatweb' and status == 'running':
                    stale = web_age >= self.stale_after
                wayback = self.wayback_activity.get(key, {})
                archive_age = now - wayback.get('output_at', since)
                if key[1] == 'waybackurls' and status == 'running':
                    stale = archive_age >= self.stale_after
                curl_activity = self.curl_activity.get(key, {})
                curl_age = now - curl_activity.get('output_at', since)
                if key[1] == 'curl' and status == 'running':
                    stale = curl_age >= self.stale_after
                bar = ''
                if percentage is not None:
                    filled = int(percentage / 10)
                    bar = '[' + '#' * filled + '-' * (10 - filled) + f"] {'~' if key[1] == 'nikto' else ''}{percentage:g}% " + ('STALE ' if stale else '')
                rows.append(('stale' if stale else status, f'{label:<22} {symbol} {state:<14} {bar}{elapsed:.0f}s'))
                if key[1] == 'curl':
                    if 'http_status' in curl_activity:
                        rows.append((status, f"  Reported HTTP status: {curl_activity['http_status']} | HTTP/{curl_activity['protocol']}"))
                    elif status == 'running':
                        rows.append((status, '  Awaiting HTTP response headers'))
                    if 'error_code' in curl_activity:
                        rows.append(('failed', '  Reported curl error: ' + curl_activity['error_code']))
                    if status == 'running':
                        if 'response_at' in curl_activity:
                            response_age = now - curl_activity['response_at']
                            rows.append((status, f'  Last response: {response_age:.0f}s ago'))
                        output_text = f'Last output: {curl_age:.0f}s ago' if curl_activity else f'Awaiting output: {curl_age:.0f}s'
                        if stale:
                            output_text += ' | STALE: no output update'
                        rows.append(('stale' if stale else status, '  ' + output_text))
                if key[1] == 'waybackurls' and status in ('running', 'completed', 'failed', 'timed_out', 'cancelled'):
                    rows.append((status, f"  URLs received: {wayback.get('urls', 0)}"))
                    if status == 'running':
                        url_text = f"Last URL: {now - wayback['url_at']:.0f}s ago" if 'url_at' in wayback else 'Awaiting archived URL output'
                        rows.append((status, '  ' + url_text))
                        output_text = f'Last output: {archive_age:.0f}s ago' if wayback else f'Awaiting output: {archive_age:.0f}s'
                        if stale:
                            output_text += ' | STALE: no output update'
                        rows.append(('stale' if stale else status, '  ' + output_text))
                if key[1] == 'whatweb':
                    if status == 'running':
                        if 'stage' in web_activity:
                            stage_age = now - web_activity['stage_at']
                            rows.append((status, f"  Stage: {web_activity['stage']} ({stage_age:.0f}s)"))
                        else:
                            rows.append((status, '  Awaiting response/report output'))
                    if 'http_status' in web_activity and status in ('running', 'completed', 'failed'):
                        rows.append((status, '  Reported HTTP status: ' + web_activity['http_status']))
                    if status == 'running':
                        output_text = f'Last output: {web_age:.0f}s ago' if web_activity else f'Awaiting output: {web_age:.0f}s'
                        if stale:
                            output_text += ' | STALE: no output update'
                        rows.append(('stale' if stale else status, '  ' + output_text))
                if key[1] in ('testssl', 'sslscan') and status == 'running':
                    if 'stage' in tls_activity:
                        stage_age = now - tls_activity['stage_at']
                        rows.append((status, f"  Stage: {tls_activity['stage']} ({stage_age:.0f}s)"))
                    else:
                        rows.append((status, '  Awaiting test stage'))
                    output_text = f'Last output: {tls_age:.0f}s ago' if tls_activity else f'Awaiting output: {tls_age:.0f}s'
                    if stale:
                        output_text += ' | STALE: no output update'
                    rows.append(('stale' if stale else status, '  ' + output_text))
                if key[1] == 'nikto' and status == 'running':
                    details = []
                    if 'requests' in activity:
                        details.append(f"Requests {activity['requests']}")
                    if 'plugin' in activity:
                        details.append('plugin ' + activity['plugin'])
                    if 'timing' in activity:
                        details.append('avg latency (10): ' + activity['timing'] + 's')
                    if details:
                        rows.append(('stale' if stale else status, '  ' + ' | '.join(details)))
                    progress_age = f'Last progress: {age:.0f}s ago' if 'progress_at' in activity else f'Awaiting progress: {age:.0f}s'
                    if stale:
                        progress_age += ' | STALE'
                    rows.append(('stale' if stale else status, '  ' + progress_age))
                    output_age = now - activity.get('output_at', since)
                    output_text = f'Last output: {output_age:.0f}s ago' if activity else f'Awaiting output: {output_age:.0f}s'
                    rows.append((status, '  ' + output_text))
                if key[1] == 'katana' and status == 'running':
                    entry = self.katana_activity.get(key, {})
                    rows.append(('stale' if stale else status, f"  Responses received: {entry.get('responses', 0)} | Last update: {age:.0f}s ago" + (' | STALE' if stale else '')))
                if key[1] in ('ffuf', 'nuclei') and status == 'running':
                    if metrics:
                        rate = metrics['rate'] + '/s' if metrics['rate'] is not None else 'unknown rate'
                        errors = metrics['errors'] if metrics['errors'] is not None else '?'
                        details = f"  Requests {metrics['done']}/{metrics['total']} | {rate} | errors {errors}"
                        rows.append(('stale' if stale else status, details))
                    age_text = f'  Last progress: {age:.0f}s ago' if metrics else f'  Awaiting progress: {age:.0f}s'
                    if stale:
                        age_text += ' | STALE: no progress update'
                    rows.append(('stale' if stale else status, age_text))
                groups.append((status, rows[group_start:]))
            capacity = max(1, height - 6)
            if len(rows) > capacity:
                # Reserve a status row for each tool before spending space on
                # activity, so busy tools cannot push other tool headings away.
                ordered = groups
                if len(groups) > capacity:
                    ordered = sorted(groups, key=lambda group: group[0] != 'running')
                detail_budget = max(0, capacity - len(groups))
                rows = []
                for group_status, group_rows in ordered:
                    rows.append(group_rows[0])
                    if len(group_rows) > 1 and detail_budget:
                        text = ' | '.join(value.strip() for _, value in group_rows[1:])
                        for old, new in (('Reported HTTP status:', 'HTTP'), ('Last output:', 'output'),
                                         ('Last progress:', 'update'), ('Last response:', 'response'),
                                         ('Last URL:', 'URL'), ('URLs received:', 'URLs'),
                                         ('Requests', 'req'), ('Stage:', 'stage'),
                                         ('Awaiting', 'waiting'), (' ago', '')):
                            text = text.replace(old, new)
                        tone = 'stale' if any(tone == 'stale' for tone, _ in group_rows) else group_status
                        rows.append((tone, '  ' + text))
                        detail_budget -= 1
            # Keep active tasks visible when a batch exceeds the terminal height.
            inner = max(0, width - 4)
            def framed(text):
                if width < 8:
                    return text[:width]
                return '│ ' + text[:inner].ljust(inner) + ' │'
            def edge(title, left, right):
                if width < 8:
                    return title[:width]
                return left + ('─ ' + title + ' ').ljust(width - 2, '─')[:width - 2] + right
            visible = [(edge('wRaptor · SCANNER PROGRESS', '┌', '┐'), Fore.LIGHTBLUE_EX)]
            colors = {'running': Fore.LIGHTBLUE_EX, 'completed': Fore.GREEN, 'reused': Fore.GREEN,
                      'incomplete': Fore.YELLOW, 'failed': Fore.RED, 'timed_out': Fore.RED, 'cancelled': Fore.YELLOW,
                      'skipped': Fore.YELLOW, 'not_applicable': Fore.YELLOW, 'stale': Fore.YELLOW}
            visible += [(framed(text), colors.get(status, Style.DIM)) for status, text in rows[:capacity]]
            if len(rows) > capacity:
                visible.append((framed(f'... {len(rows) - capacity} more tasks'), Style.DIM))
            done = counts.get('completed', 0) + counts.get('reused', 0)
            failed = counts.get('failed', 0) + counts.get('timed_out', 0)
            visible.append((framed(f'Finished {done}/{len(self.states)} | Running {counts.get("running", 0)} | Failed {failed} | Incomplete {counts.get("incomplete", 0)} | Queued {counts.get("queued", 0)}'), Fore.LIGHTBLUE_EX))
            visible.append((edge('Hunt Smarter, Not Harder', '└', '┘'), Fore.LIGHTBLUE_EX))
            if self.lines:
                sys.stderr.write(f'\x1b[{self.lines}A')
            for i in range(max(self.lines, len(visible))):
                text, color = visible[i] if i < len(visible) else ('', '')
                styled = color + text + Style.RESET_ALL if self.color else text
                sys.stderr.write('\r\x1b[2K' + styled + '\n')
            extra = max(0, self.lines - len(visible))
            if extra:
                sys.stderr.write(f'\x1b[{extra}A')
            self.lines = len(visible)
            sys.stderr.flush()

    def __enter__(self):
        if self.enabled and self.tty:
            self.render()
            def refresh():
                while not self.finished.wait(self.interval):
                    self.render()
            self.worker = threading.Thread(target=refresh, daemon=True)
            self.worker.start()
        return self

    def __exit__(self, *exc):
        self.finished.set()
        if self.worker:
            self.worker.join()
        self.render()


def print_completion(results, batch_folder, elapsed, cancelled=False, manifest_path=None):
    """Close with outcome and artifact locations, without implying full coverage on failures."""
    color = sys.stdout.isatty() and os.environ.get('TERM') != 'dumb' and 'NO_COLOR' not in os.environ
    complete = sum(result['status'] == 'completed' for result in results)
    if cancelled:
        title, tone = 'Scan cancelled · partial results saved', Fore.YELLOW
    elif complete == len(results):
        title, tone = 'Scan complete · reports ready', Fore.GREEN
    else:
        title, tone = 'Scan incomplete · review scanner errors in the logs', Fore.YELLOW
    width = min(76, max(1, shutil.get_terminal_size((80, 24)).columns - 1))
    def emit(text, shade=''):
        print(shade + text + Style.RESET_ALL if color and shade else text)
    seconds = max(0, int(elapsed))
    hours, remainder = divmod(seconds, 3600)
    minutes, seconds = divmod(remainder, 60)
    duration = (f'{hours}h ' if hours else '') + (f'{minutes}m ' if minutes or hours else '') + f'{seconds}s'
    emit('')
    emit('─' * width, Fore.LIGHTBLUE_EX)
    emit('  wRaptor · ' + title.split(' · ')[0], tone)
    emit(f'  Completed targets  {complete}/{len(results)}    Elapsed  {duration}')
    if complete != len(results) or cancelled:
        emit('  Partial results saved. Review scanner evidence and logs.', Fore.YELLOW)
    emit('─' * width, Fore.LIGHTBLUE_EX)
    manifest = Path(manifest_path) if manifest_path is not None else Path(batch_folder)/'run.json'
    for index, result in enumerate(results, 1):
        folder = Path(result['run_directory'])
        emit('')
        emit('  Output folder' + (f' · Target {index}' if len(results) > 1 else ''), Fore.LIGHTBLUE_EX)
        emit('  ' + str(folder))
        emit('    ├─ Report     report.html', Fore.LIGHTBLUE_EX)
        emit('    ├─ Evidence   evidence/')
        emit('    ├─ Logs       logs/')
        if manifest.is_relative_to(folder):
            emit('    └─ Resume     ' + str(manifest.relative_to(folder)))
        else:
            emit('    └─ Data       data/')
    if len(results) > 1:
        emit('')
        emit('  Session folder', Fore.LIGHTBLUE_EX)
        emit('  ' + str(batch_folder))
        emit('    ├─ Report     report.html')
        emit('    └─ Resume     ' + (str(manifest.relative_to(batch_folder)) if manifest.is_relative_to(batch_folder) else str(manifest)))
    elif not manifest.is_relative_to(Path(results[0]['run_directory'])):
        emit('')
        emit('  Resume manifest', Fore.LIGHTBLUE_EX)
        emit('  ' + str(manifest))
    emit('')
    emit('  Hunt Smarter, Not Harder.', Fore.LIGHTBLUE_EX)
    emit('  wRaptor is exiting.', tone)
    emit('')


def probe_target(url, explicit, args, stop):
    candidates = [url]
    if not explicit or args.allow_scheme_fallback:
        parsed = urlsplit(url)
        candidates.append(urlunsplit(parsed._replace(scheme='http' if parsed.scheme == 'https' else 'https')))
    errors = []
    for candidate in candidates:
        if stop.is_set():
            break
        try:
            with httpx.Client(timeout=args.probe_timeout, verify=not args.insecure,
                              follow_redirects=False, headers=dict(args.headers)) as client:
                # Reading just headers avoids waiting for large/streaming bodies.
                with client.stream('GET', candidate) as response:
                    return candidate, {'status': 'reachable', 'http_status': response.status_code,
                                       'scheme_changed': candidate != url}
        except httpx.RequestError as exc:
            errors.append(type(exc).__name__)
    return None, {'status': 'cancelled' if stop.is_set() else 'unreachable', 'errors': errors}


def terminate_group(proc, grace=1.0):
    """Terminate the whole process group, even if its original leader exited."""
    def signal_group(sig):
        try:
            os.killpg(proc.pid, sig)
        except PermissionError as exc:
            # Darwin may return EPERM for a group whose only member became a
            # zombie after poll(). Reap that leader and retry: an empty group
            # then reports ESRCH. Keep genuine permission failures visible.
            if sys.platform != 'darwin':
                raise
            try:
                proc.wait(timeout=grace)
            except subprocess.TimeoutExpired:
                raise exc
            os.killpg(proc.pid, sig)

    try:
        signal_group(signal.SIGTERM)
    except ProcessLookupError:
        proc.wait()
        return
    deadline = time.monotonic() + grace
    while time.monotonic() < deadline:
        proc.poll()  # Reap leader before checking whether descendants remain.
        try:
            signal_group(0)
        except ProcessLookupError:
            proc.wait()
            return
        time.sleep(0.05)
    try:
        signal_group(signal.SIGKILL)
    except ProcessLookupError:
        pass
    proc.wait()


def copy_redacted(source, destination, redact):
    source.seek(0)
    with destination.open('w', encoding='utf-8') as output:
        for line in source:
            output.write(redact(line.decode('utf-8', errors='replace')))


def run_command(cmd, stdout_path, stderr_path, timeout, stop, redact, on_output=None, tty_stdout=False):
    started = time.monotonic()
    result = {'status': 'cancelled', 'exit_code': None, 'duration_seconds': 0.0}
    if stop.is_set():
        return result
    # Anonymous temporary streams prevent credentials echoed by a scanner from
    # appearing in persistent console logs before redaction.
    with tempfile.TemporaryFile() as out, tempfile.TemporaryFile() as err:
        proc = None
        master = slave = None
        offsets, pending, dropping = [0, 0], [b'', b''], [False, False]
        def emit(data):
            text = data.decode('utf-8', errors='replace')
            text = re.sub(r'\x1b\][^\x07]*(?:\x07|\x1b\\)', '', text)
            text = re.sub(r'\x1b\[[0-?]*[ -/]*[@-~]', '', text)
            text = ''.join(c for c in text if c == '\t' or ord(c) >= 32 and ord(c) != 127)
            if text.strip():
                on_output(redact(text))
        def stream_output(final=False):
            if master is not None:
                while True:
                    try:
                        chunk = os.read(master, 65536)
                    except BlockingIOError:
                        break
                    except OSError as exc:
                        if exc.errno == 5:  # POSIX PTY EOF after the slave closes.
                            break
                        raise
                    if not chunk:
                        break
                    out.write(chunk)
                out.flush()
            if on_output is None:
                return
            for index, source in enumerate((out, err)):
                # Independent offsets avoid disturbing the child's file writes.
                while True:
                    block = os.pread(source.fileno(), 65536, offsets[index])
                    if not block:
                        break
                    offsets[index] += len(block)
                    combined = pending[index] + block
                    if Path(cmd[0]).name == 'ffuf' and index == 1:
                        # Noninteractive ffuf can concatenate progress frames
                        # without CR/LF. Delimit complete frames for the panel;
                        # the evidence stream above remains byte-for-byte raw.
                        combined = re.sub(
                            rb'(:: Progress: \[\d+/\d+\].*?Errors: \d+ ::)',
                            rb'\1\n', combined)
                    parts = re.split(rb'[\r\n]|\x1b\[1K\x1b\[0G', combined)
                    pending[index] = parts.pop()
                    for part in parts:
                        if not dropping[index]:
                            emit(part)
                        dropping[index] = False
                    # Never publish incomplete lines or a fragment of a secret.
                    if len(pending[index]) > 65536:
                        pending[index], dropping[index] = b'', True
                if final and pending[index] and not dropping[index]:
                    emit(pending[index])
                    pending[index] = b''
        try:
            if tty_stdout:
                master, slave = os.openpty()
                # Preserve the scanner's original line endings in evidence logs.
                import termios
                attributes = termios.tcgetattr(slave)
                attributes[1] &= ~termios.OPOST
                termios.tcsetattr(slave, termios.TCSANOW, attributes)
                os.set_blocking(master, False)
            proc = subprocess.Popen(cmd, stdin=subprocess.DEVNULL, stdout=slave if tty_stdout else out,
                                    stderr=err, start_new_session=True)
            if slave is not None:
                os.close(slave)
                slave = None
            while True:
                stream_output()
                if stop.is_set():
                    result['status'] = 'cancelled'
                    terminate_group(proc)
                    break
                if time.monotonic() - started >= timeout:
                    result['status'] = 'timed_out'
                    terminate_group(proc)
                    break
                code = proc.poll()
                if code is not None:
                    result.update(status='completed' if code == 0 else 'failed', exit_code=code)
                    # Clean up any scanner descendants still alive after exit.
                    terminate_group(proc)
                    break
                stop.wait(0.05)
        except OSError as exc:
            result.update(status='failed', error=type(exc).__name__)
        finally:
            if proc is not None and proc.poll() is None:
                terminate_group(proc)
            try:
                stream_output(final=True)
            finally:
                if master is not None:
                    os.close(master)
                if slave is not None:
                    os.close(slave)
            copy_redacted(out, stdout_path, redact)
            copy_redacted(err, stderr_path, redact)
    result['duration_seconds'] = round(time.monotonic() - started, 3)
    return result


def tool_executable(module):
    if module == 'testssl':
        from lib.verification import testssl_executable
        return testssl_executable()
    if module == 'katana':
        managed = Path(__file__).resolve().parent/'.tools/katana/bin/katana'
        return shutil.which(str(managed)) or shutil.which('katana')
    return shutil.which(module)


# Help probes have no targets and never execute scanner tests.
TOOL_CHECKS = {
    'curl': (['--disable', '--version'], ['--disable', '--help', 'all'], ['--head', '--silent', '--show-error', '--url', '--disable', '--styled-output', '--location', '--max-redirs', '--proto-redir']),
    'whatweb': (['--version'], ['--help'], ['--color', '--max-threads', '--wait', '--follow-redirect', '-v']),
    'nikto': (['-Version'], ['-Help'], ['-Cgidirs', '-host', '-Pause', '-ask', '-nointeractive', '-Display']),
    'waybackurls': (None, ['-h'], ['-dates', '-no-subs']),
    'katana': (['-version'], ['-h'], ['-u', '-jc', '-j', '-cs', '-dr', '-rl', '-d', '-ct', '-mdp', '-mrs', '-proxy', '-duc', '-silent', '-nc', '-elog', '-c', '-p', '-retry', '-timeout']),
    'ffuf': (['-V'], ['-h'], ['-u', '-w', '-t', '-rate', '-timeout', '-noninteractive', '-mc', '-of', '-o', '-D', '-e']),
    'nuclei': (['-version'], ['-h'], ['-u', '-jsonl-export', '-no-color', '-disable-redirects', '-stats', '-rate-limit', '-o']),
    'testssl': (['--version'], ['--help'], ['--quiet', '--color', '--warnings']),
    'sslscan': (['--version'], ['--help'], ['--no-colour']),
}


def katana_compatibility(executable, stop):
    """Reject unsupported CLI versions before any target traffic is sent."""
    if not executable:
        return False, ['executable']
    with tempfile.TemporaryDirectory(prefix='webraptor-katana-check-') as temp:
        folder = Path(temp)
        probe = run_command([executable, '-h'], folder/'out', folder/'err',
                            10, stop, Redactor())
        text = ''.join(p.read_text() for p in (folder/'out', folder/'err') if p.is_file())
    missing = [flag for flag in TOOL_CHECKS['katana'][2] + ['-H']
               if not re.search(r'(?<![\w-])' + re.escape(flag) + r'(?![\w-])', text)]
    return probe['exit_code'] in (0, 1, 2) and bool(text) and not missing, missing


def check_tools(args):
    """Inspect local version/help output, not target connectivity."""
    failed = False
    for module in args.modules:
        executable = tool_executable(module)
        if not executable:
            print(f'{module}: MISSING')
            failed = True
            continue
        version_args, help_args, base_flags = TOOL_CHECKS[module]
        flags = list(base_flags)
        if module in AUTH_MODULES:
            flags.append({'nikto': '-Add-header', 'testssl': '--reqheader'}.get(module, '-H'))
        if module == 'curl':
            flags.append('--insecure')
        if module == 'ffuf':
            flags.append('-w')
        if module == 'nuclei':
            flags.append('-t')
        with tempfile.TemporaryDirectory(prefix='webraptor-check-') as temp:
            folder = Path(temp)
            def probe(arguments):
                result = run_command([executable] + arguments, folder / 'out', folder / 'err',
                                     10, threading.Event(), Redactor())
                output = ''.join(p.read_text() for p in (folder / 'out', folder / 'err') if p.exists())
                return result, re.sub(r'\x1b\[[0-9;]*[A-Za-z]', '', output)
            help_result, help_text = probe(help_args)
            missing = [flag for flag in flags if not re.search(r'(?<![\w-])' + re.escape(flag) + r'(?![\w-])', help_text)]
            version = 'not exposed by upstream; executable SHA256 ' + file_digest(Path(executable))[:16]
            version_ok = True
            if version_args:
                version_result, version_text = probe(version_args)
                lines = [line.strip() for line in version_text.splitlines() if line.strip()]
                version = next((line for line in lines if re.search(r'\d+\.\d+', line)), lines[0] if lines else 'unavailable')[:180]
                version_ok = version_result['status'] == 'completed' and bool(lines)
            # Several CLIs return 1 after printing valid help; that alone is not a failure.
            help_ok = help_result['exit_code'] in (0, 1, 2) and bool(help_text) and not missing
            ok = help_ok and version_ok
            failed |= not ok
            print(f'{module}: {"OK" if ok else "INCOMPATIBLE/UNVERIFIED"} | {version} | {executable}')
            if missing:
                print('  Missing required flags: ' + ', '.join(missing))
            if not version_ok or help_result['status'] in ('timed_out', 'cancelled'):
                print('  Version/help probe failed or timed out (10-second limit per command).')
    return 1 if failed else 0


def tls_endpoint(target):
    parsed = urlsplit(target)
    host = parsed.hostname
    if ':' in host:
        host = '[' + host + ']'
    return host + ':' + str(parsed.port or 443)


def ffuf_wordlist(args):
    if args.wordlist:
        return str(Path(args.wordlist).expanduser().resolve())
    for name in ('/usr/share/seclists/Discovery/Web-Content/directory-list-2.3-medium.txt',
                 '/usr/share/dirb/wordlists/common.txt',
                 '/usr/share/seclists/Discovery/Web-Content/common.txt'):
        if Path(name).is_file():
            return name
    raise ValueError('ffuf needs a wordlist: use -w FILE or install dirb')


def scanner_failure(module, paths):
    """Some scanners return zero even when they could not assess the target."""
    for path in paths:
        if not path.exists():
            continue
        with path.open(encoding='utf-8', errors='replace') as source:
            for line in source:
                if module == 'nikto' and re.search(r'^\s*\+?\s*Scan terminated:', line, re.I):
                    return 'Nikto scan terminated; partial results retained. ' + line.strip().lstrip('+').strip()
                if module == 'whatweb' and re.search(r'^\s*ERROR Opening:', line):
                    return 'WhatWeb could not open the target; see scanner evidence for the connection error'
                if module == 'nuclei' and re.search(r'Skipped .+ from target list as found unresponsive permanently', line, re.I):
                    return 'Nuclei skipped an unresponsive target; scan coverage is incomplete'
    return None


def build_command(module, target, folder, args):
    """Tool outputs are relative to the target run, with separate console logs."""
    artifact = folder / (module + '_results.txt')
    if module == 'curl':
        cmd = ['curl', '--disable', '--no-styled-output', '--head', '--silent', '--show-error', '--url', target, '--location', '--max-redirs', '10', '--proto-redir', '=http,https']
        if args.insecure:
            cmd.append('--insecure')
    elif module == 'testssl':
        cmd = [tool_executable('testssl') or 'testssl', '--quiet', '--color', '0', '--warnings', 'batch', '--wide', '--jsonfile', str(folder/'testssl_results.json')]
    elif module == 'sslscan':
        cmd = ['sslscan', '--no-colour', '--xml=' + str(folder/'sslscan_results.xml'), tls_endpoint(target)]
    elif module == 'whatweb':
        cmd = ['whatweb', '-v', '--color=never', '--max-threads=1',
               '--wait=' + str(args.whatweb_wait), '--follow-redirect=never', target]
    elif module == 'nikto':
        cmd = ['nikto', '-C', 'all', '-host', target, '-Pause', str(args.nikto_pause), '-ask', 'no', '-nointeractive', '-Display', 'P']
    elif module == 'waybackurls':
        artifact = folder / 'wayback_results' / 'urls.txt'
        cmd = ['waybackurls', urlsplit(target).hostname]
    elif module == 'katana':
        from lib.discovery import scope_regex
        artifact = folder / 'katana_results.jsonl'
        cmd = [tool_executable('katana') or 'katana', '-u', target, '-jc', '-j', '-cs', scope_regex(target), '-dr',
               '-d', str(args.katana_depth), '-rl', str(args.katana_rate), '-c', '2', '-p', '1',
               '-ct', str(args.katana_duration) + 's', '-mdp', str(args.katana_limit),
               '-mrs', str(2 * 1024 * 1024), '-timeout', str(max(1, int(args.probe_timeout))),
               '-retry', '0', '-duc', '-silent', '-nc', '-elog', os.devnull]
    elif module == 'ffuf':
        artifact = folder / 'ffuf_results.json'
        parsed = urlsplit(target)
        discovery_url = parsed._replace(path=parsed.path.rstrip('/') + '/FUZZ', fragment='').geturl()
        cmd = ['ffuf', '-u', discovery_url, '-w', ffuf_wordlist(args),
               '-D', '-e', 'php,asp,aspx,jsp,html,js,json',
               '-t', str(args.ffuf_threads), '-rate', str(args.ffuf_rate),
               '-timeout', str(max(1, int(args.probe_timeout))),
               '-noninteractive', '-mc', 'all', '-of', 'json', '-o', str(artifact)]
    else:
        artifact = folder / 'nuclei_results.jsonl'
        cmd = ['nuclei', '-u', target, '-no-color',
               '-disable-redirects', '-stats', '-rate-limit', str(args.nuclei_rate),
               '-o', str(folder/'nuclei_results.txt'), '-jsonl-export', str(artifact)]
        if args.nuclei_template:
            cmd += ['-t', args.nuclei_template]
    if module in AUTH_MODULES:
        flag = {'nikto': '-Add-header', 'testssl': '--reqheader'}.get(module, '-H')
        for name, value in args.headers:
            cmd += [flag, name + ': ' + value]
    if module == 'testssl':
        cmd.append(tls_endpoint(target))  # testssl requires the endpoint last.
    artifact.parent.mkdir(parents=True, exist_ok=True)
    return cmd, artifact


def redact_artifact(path, redact):
    """Redact supplied secrets from UTF-8 tool reports; do not follow symlinks."""
    paths = path.rglob('*') if path.is_dir() else [path]
    for item in paths:
        if item.is_symlink() or not item.is_file():
            continue
        try:
            text = item.read_text(encoding='utf-8')
        except UnicodeError:
            continue  # Screenshots/databases are raw evidence, not console logs.
        if item.suffix == '.jsonl':
            from lib.verification import redact_tree
            lines = []
            for line in text.splitlines():
                try:
                    lines.append(json.dumps(redact_tree(json.loads(line), redact), ensure_ascii=False))
                except ValueError:
                    lines.append(redact(line))
            cleaned = '\n'.join(lines) + ('\n' if text.endswith('\n') else '')
        else:
            cleaned = redact(text)
        if cleaned != text:
            item.write_text(cleaned, encoding='utf-8')


def refresh_masked_evidence(folder, summary, redact):
    """Re-mask after workers/verification discover values; refresh cited hashes."""
    from lib.verification import redact_tree, render_report
    for path in folder.rglob('*'):
        if path.is_file() and not path.is_symlink() and path.suffix != '.html':
            redact_artifact(path, redact)
    for module in summary['modules']:
        module['artifact_hashes'] = {relative:file_digest(folder/relative)
                                    for relative in module.get('artifacts', []) if (folder/relative).is_file()}
    summary = redact_tree(summary, redact)
    report = summary.get('verification')
    if report is not None:
        from lib.scanner_report import collect_scanner_results
        report['scanner_results'] = collect_scanner_results(summary['modules'], folder)
        for check in report.get('checks', []):
            for source in check.get('evidence_sources', []):
                relative = source.get('artifact')
                if relative:
                    path = folder/relative
                    if path.is_file() and path.resolve().is_relative_to(folder.resolve()):
                        source['sha256'] = file_digest(path)
                        if source.get('raw_output'):
                            source['raw_output'] = path.read_text(encoding='utf-8', errors='replace')
        summary['verification'] = redact_tree(report, redact)
        write_json(folder/'verification.json', summary['verification'])
        (folder/'report.html').write_text(render_report(summary['verification']), encoding='utf-8')
    return summary


def nuclei_findings(path, status, redact):
    findings, bad_lines = [], 0
    if not path.exists():
        return findings, 'output_missing'
    with path.open(encoding='utf-8', errors='replace') as source:
        for line in source:
            if not line.strip():
                continue
            try:
                item = json.loads(line)
                info = item.get('info', {})
                if not isinstance(info, dict) or not item.get('template-id'):
                    raise ValueError()
                findings.append({key: redact(value) for key, value in {
                    'template_id': item['template-id'], 'name': info.get('name', ''),
                    'severity': info.get('severity', 'unknown'),
                    'matched_at': item.get('matched-at', item.get('host', ''))}.items()})
                from lib.verification import redact_tree
                findings[-1]['evidence'] = redact_tree({key:item[key] for key in ('request','response','extracted-results','matched-line','matcher-name','matcher-status','curl-command','timestamp','ip','type') if key in item}, redact)
            except (ValueError, AttributeError, TypeError):
                bad_lines += 1
    if bad_lines:
        return findings, 'invalid_output'
    return findings, 'complete' if status == 'completed' else 'partial'


def execute_module(module, target, folder, args, slots, stop, redact, progress_target=None):
    result = {'module': module, 'status': 'cancelled', 'duration_seconds': 0,
              'exit_code': None, 'findings': [], 'findings_status': 'not_parsed', 'artifacts': []}
    if module in TLS_MODULES and urlsplit(target).scheme != 'https':
        result.update(status='not_applicable', error='TLS checks require an HTTPS target; HTTP targets are not redirected to a different port')
        return result
    while not stop.is_set():
        if slots.acquire(timeout=0.1):
            break
    else:
        return result
    progress = getattr(args, 'progress', None)
    announced = False
    try:
        if stop.is_set():
            return result
        if progress:
            progress.update(progress_target or target, module, 'running')
            announced = True
        command_target, command_args = target, args
        if module == 'whatweb':
            from lib.verification import collect_http
            resolved = collect_http(target, args, stop)
            redirect_path = folder/'whatweb_redirects.json'
            write_json(redirect_path, json.loads(redact(json.dumps(resolved))))
            if resolved.get('error'):
                result.update(status='incomplete', findings_status='partial',
                              error='WhatWeb redirect resolution failed; HTTP 200 was not established.',
                              artifacts=[redirect_path.name], artifact_hashes={redirect_path.name:file_digest(redirect_path)})
                return result
            command_target = resolved.get('http_url', target)
            result['assessed_url'] = redact(command_target)
            result['redirect_chain'] = json.loads(redact(json.dumps(resolved.get('redirect_chain', []))))
            if resolved.get('cross_origin_redirect'):
                command_args = copy.copy(args)
                command_args.headers = []
        if module == 'katana':
            checked = time.monotonic()
            compatible, missing = katana_compatibility(tool_executable('katana'), stop)
            if not compatible:
                message = ('Installed Katana lacks required options: ' + ', '.join(missing)
                           if missing else 'Katana capability probe failed or timed out')
                message += '. Rerun ./install.sh to install the compatible managed Katana build; the crawl was not started.'
                path = folder/'katana_compatibility.log'
                path.write_text(message + '\n', encoding='utf-8')
                result.update(status='cancelled' if stop.is_set() else 'failed', error=message,
                              duration_seconds=round(time.monotonic()-checked, 3),
                              artifacts=[path.name], artifact_hashes={path.name:file_digest(path)})
                return result
        cmd, artifact = build_command(module, command_target, folder, command_args)
        stdout = artifact if module in ('curl', 'whatweb', 'nikto', 'waybackurls', 'testssl', 'sslscan', 'katana') else folder / (module + '_stdout.log')
        stderr = folder / (module + '_stderr.log')
        result['started_at'] = timestamp()
        result['authentication'] = 'not_applicable' if module in ('waybackurls', 'sslscan') else ('headers_supplied' if command_args.headers else 'none')
        callback = (lambda text: progress.output(progress_target or target, module, text)) if progress and progress.enabled else None
        sidecars = []
        if module == 'katana':
            from lib.discovery import DiscoveryCapture, guarded_proxy
            capture = DiscoveryCapture(command_target, redact)
            with guarded_proxy(command_target, stop, args.probe_timeout, args.insecure) as proxy:
                result.update(run_command(cmd + ['-proxy', proxy], stdout, stderr,
                                          args.tool_timeout, stop, capture, on_output=callback))
            discovery = capture.result()
            report_path = folder/'katana_discovery.json'
            write_json(report_path, discovery)
            sidecars.append(report_path)
            result['discovery'] = discovery
            result['findings_status'] = 'candidates' if result['status'] == 'completed' else 'partial'
            if result['status'] == 'completed' and not discovery['endpoints']:
                result.update(status='incomplete', findings_status='partial', error='No in-scope responses were captured; discovery is inconclusive.')
        else:
            result.update(run_command(cmd, stdout, stderr, args.tool_timeout, stop, redact, on_output=callback, tty_stdout=(module in ('sslscan', 'whatweb', 'curl'))))
        redact_artifact(artifact, redact)
        failure = scanner_failure(module, (stdout, stderr))
        if failure and (result['status'] == 'completed' or module == 'nikto' and result['status'] == 'failed'):
            result.update(status='incomplete' if module == 'nikto' else 'failed', error=failure, findings_status='partial')
        if module == 'whatweb' and result['status'] == 'completed':
            from lib.scanner_report import whatweb_http_200
            if not stdout.is_file() or not whatweb_http_200(stdout.read_text(encoding='utf-8', errors='replace')):
                result.update(status='incomplete', findings_status='partial',
                              error='WhatWeb requires HTTP 200; technology observations are inconclusive. Raw evidence retained.')
        if module == 'nuclei':
            result['findings'], result['findings_status'] = nuclei_findings(artifact, result['status'], redact)
            if result['status'] == 'completed' and result['findings_status'] != 'complete':
                result.update(status='failed', error='Nuclei output missing or invalid; findings may be incomplete')
        elif module == 'ffuf' and result['status'] == 'completed':
            try:
                data = json.loads(artifact.read_text(encoding='utf-8'))
                if not isinstance(data, dict) or not isinstance(data.get('results'), list):
                    raise ValueError('Invalid ffuf results')
                errors = re.findall(r'Errors: (\d+)', stderr.read_text(encoding='utf-8', errors='replace'))
                if errors and int(errors[-1]):
                    result.update(status='incomplete', error='ffuf reported request errors; partial results and raw evidence retained.')
            except (OSError, ValueError, TypeError):
                result.update(status='failed', error='ffuf JSON output missing or invalid; raw evidence retained.')
        sidecars += [folder/'sslscan_results.xml'] if module == 'sslscan' else [folder/'testssl_results.json'] if module == 'testssl' else [folder/'whatweb_redirects.json'] if module == 'whatweb' else [folder/'nuclei_results.txt'] if module == 'nuclei' else []
        for sidecar in sidecars:
            if sidecar.is_file():
                redact_artifact(sidecar, redact)
        result['artifacts'] = list(dict.fromkeys(str(p.relative_to(folder)) for p in (artifact, stdout, stderr, *sidecars) if p.exists()))
        result['artifact_hashes'] = {p: file_digest(folder / p) for p in result['artifacts'] if (folder / p).is_file()}
        return result
    except Exception as exc:
        # Exception messages may embed subprocess arguments; keep only the type.
        result.update(status='failed', error=type(exc).__name__)
        return result
    finally:
        if announced:
            progress.update(progress_target or target, module, result['status'])
            result['_progress_reported'] = True
        slots.release()


def write_json(path, value):
    temporary = path.with_suffix(path.suffix + '.tmp')
    temporary.write_text(json.dumps(value, indent=2, ensure_ascii=True) + '\n', encoding='utf-8')
    temporary.replace(path)


def report_html(summary):
    from lib.report_ui import page
    esc = lambda value: html.escape(str(value), quote=True)
    rows, findings = [], []
    for module in summary['modules']:
        count = str(len(module['findings'])) if module['findings_status'] == 'complete' else module['findings_status'].replace('_', ' ')
        links = ' · '.join('<a href="' + quote(p, safe='/') + '">' + esc(p) + '</a>' for p in module['artifacts'])
        values = (esc(module['module']), esc(module['status']), esc(module['duration_seconds']), esc(count), esc(module.get('error', '')), links)
        labels = ('Module', 'Status', 'Seconds', 'Findings', 'Details', 'Tool evidence')
        rows.append('<tr>' + ''.join('<td data-label="' + label + '">' + value + '</td>' for label, value in zip(labels, values)) + '</tr>')
        for finding in module['findings']:
            findings.append('<tr><td data-label="Tool">Nuclei</td>' + ''.join('<td data-label="' + label + '">' + esc(finding[key]) + '</td>'
                for key, label in (('template_id', 'Template'), ('name', 'Name'), ('matched_at', 'Location'))) + '</tr>')
    verification = summary.get('verification', {})
    verification_html = ('<h2>Finding verification</h2><p>Status: ' + esc(verification.get('status', 'unavailable')) +
                         ' · <a href="report.html">Verified findings and cited evidence</a> · '
                         '<a href="verification.json">JSON</a></p>') if verification else ''
    body = '<p>Status: <strong>' + esc(summary['status']) + '</strong> · Started: ' + esc(summary['started_at']) + '</p>' + verification_html
    body += '<h2>Scanner modules and source artifacts</h2><div class="panel"><table><thead><tr><th>Module</th><th>Status</th><th>Seconds</th><th>Findings</th><th>Details</th><th>Tool evidence</th></tr></thead><tbody>' + ''.join(rows) + '</tbody></table></div>'
    body += '<h2>Nuclei scanner matches</h2><p class="muted">Scanner matches require validation. Tool-provided risk ratings remain in raw source data; this report assigns no risk ratings.</p><div class="panel"><table><thead><tr><th>Tool</th><th>Template</th><th>Name</th><th>Location</th></tr></thead><tbody>' + ''.join(findings) + '</tbody></table></div>'
    body += '<p><a href="summary.json">JSON summary</a> · <a href="scan.log">Scan log</a></p>'
    return page('wRaptor Web Application Security Assessment Report', body, summary['target'],
                {'Server': verification.get('server', 'Not recorded'), 'Started': summary['started_at'],
                 'HTTP response': summary.get('probe', {}).get('http_status'),
                 'Effective URL': summary.get('effective_target')})


def verify_target(target, args, folder, slots, stop, redact, modules=()):
    from lib.verification import assess_target
    # Verification's scanner shares the same global process budget.
    while not stop.is_set():
        if slots.acquire(timeout=0.1):
            try:
                return assess_target(target, args, folder, stop, run_command, redact, modules)
            finally:
                slots.release()
    return assess_target(target, args, folder, stop, run_command, redact, modules)


def scan_target(target, explicit, args, batch_id, slots, stop, redact, run_manifest=None):
    started = time.monotonic()
    folder = Path(args.output_dir).resolve() / target_key(target) / batch_id
    folder.mkdir(parents=True, exist_ok=False, mode=0o700)
    if run_manifest is not None:
        (folder/'data').mkdir(mode=0o700)
        write_json(folder/'data/run.json', run_manifest)
    reusable = reusable_results(target, args)
    summary = {'schema_version': 1, 'target': redact(target), 'started_at': timestamp(),
               'status': 'running', 'modules': [], 'probe': {}, 'run_directory': str(folder)}
    with (folder / 'scan.log').open('w', encoding='utf-8') as log:
        def record(message):
            log.write(timestamp() + ' ' + redact(message) + '\n')
            log.flush()
        record('Target workflow started')
        write_json(folder / 'summary.json', summary)
        try:
            pending = [m for m in args.modules if m not in reusable]
            if not pending or set(pending) <= TLS_MODULES:
                canonical, summary['probe'] = None, {'status': 'not_required'}
            else:
                canonical, summary['probe'] = probe_target(target, explicit, args, stop)
            if canonical:
                summary['effective_target'] = redact(canonical)
                record('Probe succeeded; scheme changed: ' + str(canonical != target))
            else:
                record('Probe ' + summary['probe']['status'])
            # Archive and TLS modules do not require a successful HTTP probe.
            with ThreadPoolExecutor(max_workers=min(args.threads, len(args.modules))) as pool:
                jobs = {}
                for module in args.modules:
                    if module in reusable:
                        old_folder, previous = reusable[module]
                        result = copy.deepcopy(previous)
                        for relative in result['artifacts']:
                            destination = folder / relative
                            destination.parent.mkdir(parents=True, exist_ok=True)
                            shutil.copy2(old_folder / relative, destination)
                        result['reused_from'] = str(old_folder)
                        summary['modules'].append(result)
                        if getattr(args, 'progress', None):
                            args.progress.update(target, module, 'reused')
                        record(module + ': reused completed result')
                        write_json(folder / 'summary.json', summary)
                        continue
                    if (not canonical and module not in TLS_MODULES | {'waybackurls'}) or stop.is_set():
                        summary['modules'].append({'module': module, 'status': 'cancelled' if stop.is_set() else 'skipped',
                            'error': 'Target probe did not complete successfully', 'duration_seconds': 0,
                            'exit_code': None, 'findings': [], 'findings_status': 'not_parsed', 'artifacts': []})
                        if getattr(args, 'progress', None):
                            args.progress.update(target, module, summary['modules'][-1]['status'])
                    else:
                        jobs[pool.submit(execute_module, module, target if module in TLS_MODULES else (canonical or target), folder, args, slots, stop, redact, target)] = module
                for future in as_completed(jobs):
                    result = future.result()
                    summary['modules'].append(result)
                    reported = result.pop('_progress_reported', False)
                    if getattr(args, 'progress', None) and not reported:
                        args.progress.update(target, result['module'], result['status'])
                    record(result['module'] + ': ' + result['status'])
                    write_json(folder / 'summary.json', summary)
            summary['modules'].sort(key=lambda m: args.modules.index(m['module']))
            summary = refresh_masked_evidence(folder, summary, redact)
            record('Finding verification started')
            if getattr(args, 'progress', None):
                args.progress.update(target, 'verification', 'running')
            try:
                summary['verification'] = verify_target(target, args, folder, slots, stop, redact, summary['modules'])
            except Exception as exc:
                from lib.verification import CHECKS, render_report, enrich_finding
                verification = {'target': redact(target), 'status': 'failed',
                                'checks': [enrich_finding(check({'target': target, 'headers': [], 'error': type(exc).__name__})) for check in CHECKS]}
                write_json(folder / 'verification.json', verification)
                (folder / 'report.html').write_text(render_report(verification), encoding='utf-8')
                summary['verification'] = verification
            summary = refresh_masked_evidence(folder, summary, redact)
            record('Finding verification ' + summary['verification']['status'])
            if getattr(args, 'progress', None):
                args.progress.update(target, 'verification', summary['verification']['status'])
            summary['status'] = ('cancelled' if stop.is_set() else
                                 'completed' if (all(m['status'] in ('completed', 'not_applicable') for m in summary['modules'])
                                                 and summary['verification']['status'] == 'completed') else 'incomplete')
        except Exception as exc:
            summary.update(status='failed', error=type(exc).__name__)
            record('Workflow failed: ' + type(exc).__name__)
        summary['duration_seconds'] = round(time.monotonic() - started, 3)
        summary['finished_at'] = timestamp()
        record('Workflow ' + summary['status'])
    write_json(folder / 'summary.json', summary)
    from lib.output_layout import organize_output
    summary = organize_output(folder, summary)
    return summary


def write_batch(folder, batch_id, results):
    folder.mkdir(parents=True, exist_ok=True, mode=0o700)
    summary = {'schema_version': 1, 'run_id': batch_id, 'targets': results}
    write_json(folder / 'summary.json', summary)
    rows = []
    status_labels = {'completed': 'Completed', 'incomplete': 'Incomplete', 'failed': 'Failed',
                     'cancelled': 'Cancelled', 'running': 'Running', 'queued': 'Queued'}
    for number, result in enumerate(results, 1):
        path = os.path.relpath(Path(result['run_directory']) / 'report.html', folder)
        status = result.get('status', 'unknown')
        status_class = status if status in status_labels else 'unknown'
        rows.append('<li><a class="toc-link" href="' + quote(path, safe='/') + '">'
                    '<span class="toc-number" aria-hidden="true">' + f'{number:02d}' + '</span>'
                    '<span class="toc-target">' + html.escape(result['target']) + '</span>'
                    '<span class="toc-leader" aria-hidden="true"></span>'
                    '<span class="toc-status toc-status-' + status_class + '">' +
                    html.escape(status_labels.get(status, 'Unknown')) + '</span>'
                    '<span class="toc-arrow" aria-hidden="true">↗</span></a></li>')
    completed = sum(result.get('status') == 'completed' for result in results)
    body = ('<section class="batch-toc" aria-labelledby="contentsHeading">'
            '<div class="toc-heading"><div><span class="toc-eyebrow">Assessment index</span>'
            '<h2 id="contentsHeading">Table of Contents <span class="finding-count">' + str(len(results)) +
            '</span></h2><p>Open a target report to review its findings and evidence.</p></div>'
            '<div class="toc-total"><strong>' + str(completed) + ' / ' + str(len(results)) +
            '</strong><span>targets completed</span></div></div>'
            '<ol class="toc-list">' + ''.join(rows) + '</ol>' +
            ('' if rows else '<p class="scanner-empty">No target reports are available.</p>') +
            '<div class="toc-footer"><span>Each entry links to its saved report.</span>'
            '<a href="summary.json">Download JSON summary</a></div></section>')
    from lib.report_ui import page
    (folder / 'report.html').write_text(page('wRaptor Web Application Security Assessment Report', body, batch_id), encoding='utf-8')


def main(argv=None):
    args = parse_args(argv)
    if os.name != 'posix':
        print('wRaptor currently requires Linux or macOS.', file=sys.stderr)
        return 1
    if args.check_tools:
        return check_tools(args)
    needed = {m for target, _ in args.targets for m in args.modules if m not in reusable_results(target, args)}
    missing = [m for m in args.modules if m in needed and not tool_executable(m)]
    if missing:
        print('Missing selected tools: ' + ', '.join(missing), file=sys.stderr)
        return 1
    STOP.clear()
    def handle_signal(signum, frame):
        STOP.set()
    previous = {sig: signal.signal(sig, handle_signal) for sig in (signal.SIGINT, signal.SIGTERM)}
    old_umask = os.umask(0o077)
    try:
        print_banner()
        batch_id = datetime.now(timezone.utc).strftime('%Y%m%dT%H%M%S.%fZ') + '-' + uuid.uuid4().hex[:8]
        output_root = Path(args.output_dir).resolve()
        single_target = len(args.targets) == 1
        batch_folder = None if single_target else output_root/'_runs'/batch_id
        manifest_path = (output_root/target_key(args.targets[0][0])/batch_id/'data/run.json'
                         if single_target else batch_folder/'run.json')
        slots = threading.BoundedSemaphore(args.threads)
        redact = Redactor(args.headers)
        results = []
        run_manifest = {
            'kind': 'webraptor-run', 'schema_version': 1, 'run_id': batch_id,
            'targets': [[redact(t), explicit] for t, explicit in args.targets],
            'settings': {key: getattr(args, key) for key in SAVED_SETTINGS},
            'header_names': [name.lower() for name, _ in args.headers],
        }
        if batch_folder is not None:
            batch_folder.mkdir(parents=True, exist_ok=False, mode=0o700)
            write_json(manifest_path, run_manifest)
        print('Resume manifest: ' + str(manifest_path), flush=True)
        with Progress(args.targets, args.modules + ['verification'], not args.no_progress) as progress, ThreadPoolExecutor(max_workers=min(args.target_concurrency, len(args.targets))) as pool:
            args.progress = progress
            futures = [pool.submit(scan_target, target, explicit, args, batch_id, slots, STOP, redact,
                                       run_manifest if single_target else None)
                       for target, explicit in args.targets]
            for future in as_completed(futures):
                results.append(future.result())
                if batch_folder is not None:
                    write_batch(batch_folder, batch_id, results)
        print_completion(results, batch_folder, time.monotonic() - progress.started, STOP.is_set(), manifest_path)
        return 130 if STOP.is_set() else (0 if all(r['status'] == 'completed' for r in results) else 1)
    except OSError as exc:
        print('Output/process error: ' + type(exc).__name__, file=sys.stderr)
        return 1
    finally:
        os.umask(old_umask)
        for sig, handler in previous.items():
            signal.signal(sig, handler)


if __name__ == '__main__':
    sys.exit(main())
