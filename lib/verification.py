"""Evidence-based checks for one HTTP response and its original TLS endpoint.

A confirmed configuration observation is not proof of exploitability.
"""
from collections import Counter
from datetime import datetime, timezone
import html
from html.parser import HTMLParser
import json
from pathlib import Path
import re
import shutil
import socket
import ssl
import time
from urllib.parse import parse_qsl, quote, urlsplit, urljoin, urldefrag

from lib.report_ui import page
import xml.etree.ElementTree as ET

import httpx

MAX_BODY = 2 * 1024 * 1024
SCREENSHOT_FINDINGS = {'Lack of CAPTCHA', 'Publicly Exposed Administrative Interface'}


def testssl_executable():
    """Use the installer-managed, pinned scanner even without venv activation."""
    managed = Path(__file__).resolve().parent / '.tools' / 'testssl' / 'testssl.sh'
    return shutil.which(str(managed)) or shutil.which('testssl') or shutil.which('testssl.sh')


SECURITY_HEADERS = (
    'strict-transport-security', 'content-security-policy',
    'content-security-policy-report-only', 'x-content-type-options',
    'referrer-policy', 'permissions-policy', 'cross-origin-opener-policy',
    'cross-origin-resource-policy', 'cross-origin-embedder-policy',
    'x-frame-options', 'x-xss-protection',
)


def result(name, state, evidence=(), note='', verified=False):
    return dict(check=name, status=state, verified=verified,
                evidence=list(evidence), note=note)


def http_response_issue(snapshot, name):
    if snapshot.get('error'):
        return result(name, 'unknown', note=snapshot['error'])
    status = snapshot.get('http_status')
    if status != 200:
        return result(name, 'unknown', [dict(http_status=status)],
                      'HTTP 200 is required for HTTP header/content verification; this response is inconclusive.', False)
    return None


def header_check(snapshot, header, name):
    issue = http_response_issue(snapshot, name)
    if issue is not None:
        return issue
    values = [v for k, v in snapshot['headers'] if k.lower() == header]
    present = any(v.strip() for v in values)
    return result(name, 'not_found' if present else 'found',
                  [dict(header=header, values=values, http_status=snapshot['http_status'], url=snapshot.get('http_url', snapshot['target']))],
                  'Presence check for this response only; policy correctness is separate.', True)


def check_hsts(s):
    if urlsplit(s.get('http_url', s['target'])).scheme != 'https':
        return result('Strict Transport Security Not Implemented', 'not_applicable',
                      note='HSTS is only accepted over HTTPS; no HTTPS endpoint was inferred.')
    r = header_check(s, 'strict-transport-security', 'Strict Transport Security Not Implemented')
    if r['status'] == 'not_found':
        values = r['evidence'][0]['values']
        ages = [re.search(r'(?:^|;)\s*max-age\s*=\s*"?(\d+)"?\s*(?:;|$)', v, re.I) for v in values]
        if len(values) != 1 or not all(ages):
            r.update(status='potential', verified=False, note='Malformed or repeated HSTS; browser acceptance was not established.')
        elif not ages[0].group(1).strip('0'):
            r.update(status='found', note='max-age=0 disables HSTS for this host.')
    return r


def check_csp_missing(s):
    r = header_check(s, 'content-security-policy', 'Content Security Policy Not Implemented')
    if r['status'] == 'found' and s.get('meta_csp'):
        return result(r['check'], 'not_found', s['meta_csp'],
                      'A CSP meta policy was observed; it has narrower capabilities than an HTTP policy.', True)
    if r['status'] == 'found' and s.get('truncated'):
        return result(r['check'], 'unknown', note='Body truncated; a CSP meta policy may be outside the captured body.')
    return r


def check_x_content_type_options(s):
    return token_header_check(s, 'x-content-type-options', 'X-Content-Type-Options Not Implemented', {'nosniff'})


def check_referrer_policy(s):
    return token_header_check(s, 'referrer-policy', 'Referrer Policy Not Implemented',
                              {'no-referrer', 'no-referrer-when-downgrade', 'origin', 'origin-when-cross-origin',
                               'same-origin', 'strict-origin', 'strict-origin-when-cross-origin', 'unsafe-url'}, fallback=True)


def check_permissions_policy(s):
    return header_check(s, 'permissions-policy', 'Permissions Policy Not Implemented')


def check_coop(s):
    return token_header_check(s, 'cross-origin-opener-policy', 'Cross-Origin-Opener-Policy (COOP) Not Implemented',
                              {'unsafe-none', 'same-origin', 'same-origin-allow-popups', 'noopener-allow-popups'})


def check_corp(s):
    return token_header_check(s, 'cross-origin-resource-policy', 'Cross-Origin-Resource-Policy (CORP) Not Implemented',
                              {'same-site', 'same-origin', 'cross-origin'})


def check_coep(s):
    return token_header_check(s, 'cross-origin-embedder-policy', 'Cross-Origin-Embedder-Policy (COEP) Not Implemented',
                              {'unsafe-none', 'require-corp', 'credentialless'})


def token_header_check(s, header, name, allowed, fallback=False):
    r = header_check(s, header, name)
    if r['status'] != 'not_found':
        return r
    values = r['evidence'][0]['values']
    if fallback:
        tokens = [value.strip() for v in values for value in v.split(',')]
    else:
        tokens = [(v.split(';')[0] if header.startswith('cross-origin-') else v).strip() for v in values]
    valid = any(t in allowed for t in tokens) if fallback else len(tokens) == 1 and tokens[0] in allowed
    if not valid:
        r.update(status='potential', verified=False, note='Header exists but its value is invalid or ambiguous; implementation is not verified.')
    elif tokens[-1] == 'unsafe-none':
        r.update(status='potential', verified=False, note='Explicit unsafe-none uses default behavior; isolation is not established.')
    return r


def check_insecure_csp(s):
    name = 'Insecure Content Security Policy (CSP)'
    issue = http_response_issue(s, name)
    if issue is not None:
        return issue
    policies = [v for k, v in s['headers'] if k.lower() == 'content-security-policy'] + s.get('meta_csp', [])
    if not policies:
        return result(name, 'not_applicable', note='No enforcing policy captured; see the missing-CSP check.')
    problems = []
    for policy in policies:
        directives = {}
        for clause in policy.split(';'):
            tokens = clause.strip().split()
            if tokens:
                directives.setdefault(tokens[0].lower(), tokens[1:])  # First duplicate directive wins.
        sources = directives.get('script-src', directives.get('default-src'))
        risks = []
        if sources is None:
            risks.append('Script sources unrestricted (no script-src/default-src).')
        else:
            nonce_hash = any(re.fullmatch(r"'(?:nonce|sha256|sha384|sha512)-[^']+'", t) for t in sources)
            if "'unsafe-eval'" in sources:
                risks.append('unsafe-eval permits string evaluation.')
            if "'unsafe-inline'" in sources and not nonce_hash and "'strict-dynamic'" not in sources:
                risks.append('unsafe-inline without nonce/hash permits inline script.')
            if not (nonce_hash and "'strict-dynamic'" in sources) and any(t in ('*', 'http:', 'https:', 'data:') for t in sources):
                risks.append('Broad script source allowlist.')
        if risks:
            problems.append(dict(policy=policy, reasons=risks))
    return result(name, 'potential' if problems else 'not_found', problems,
                  'Static policy review only; multiple policies intersect. No browser bypass or XSS was demonstrated.', False)


def cipher_reasons(label, bits=''):
    """Classify observed suites, without treating SHA256/384 or AEAD as weak."""
    reasons = []
    if re.search(r'NULL|RC4|RC2|3DES|DES-CBC|EXPORT|(?:^|[_-])MD5(?:$|[_-])|(?:^|[_-])anon|^(?:ADH|AECDH|EXP)-', label, re.I):
        reasons.append('Weak encryption, authentication or export suite')
    if str(bits).isdigit() and int(bits) < 128:
        reasons.append('Encryption strength below 128 bits')
    if 'CBC' in label.upper() or re.search(r'^(?:ECDHE|DHE|RSA|AES|CAMELLIA|SEED|DES).*-(?:SHA|SHA256|SHA384)$', label, re.I) and not re.search(r'GCM|CCM|CHACHA', label, re.I):
        reasons.append('Deprecated CBC mode')
    if label.startswith('TLS_RSA_WITH_') or re.match(r'^(?:AES|CAMELLIA|SEED|DES|RC4|NULL)[0-9-]', label):
        reasons.append('Static RSA key exchange lacks forward secrecy')
    return reasons


def check_weak_tls_ciphers(s):
    name = 'Weak SSL/TLS Ciphers'
    if s.get('tls_not_applicable'):
        return result(name, 'not_applicable')
    accepted = s.get('ciphers', [])
    weak = []
    for cipher in accepted + s.get('testssl_ciphers', []):
        reasons = cipher_reasons(cipher.get('cipher', ''), cipher.get('bits', ''))
        if reasons:
            weak.append(dict(cipher, reasons=reasons, source=cipher.get('source', 'sslscan')))
    if weak:
        return result(name, 'found', weak,
                      'Endpoint accepted weak or deprecated suites. CBC and static RSA are configuration observations, not proof of an exploitable attack.', True)
    return result(name, 'not_found' if s.get('cipher_scan_complete') and accepted else 'unknown',
                  note=s.get('cipher_error', 'No weak suite observed; probe coverage is not exhaustive.'))


def scanner_artifact(folder, modules, tool, suffix):
    """Only consume registered artifacts inside this target run; validate saved digests."""
    from hashlib import sha256
    module = next((item for item in modules if item.get('module') == tool), None)
    if module is None:
        return None, None
    for relative in module.get('artifacts', []):
        if not isinstance(relative, str) or Path(relative).is_absolute() or '..' in Path(relative).parts:
            continue
        path = folder/relative
        if not relative.endswith(suffix) or path.is_symlink() or not path.is_file() or not path.resolve().is_relative_to(folder.resolve()):
            continue
        digest = module.get('artifact_hashes', {}).get(relative)
        if digest and sha256(path.read_bytes()).hexdigest() != digest:
            continue
        return path, module
    return None, module


def collect_testssl_ciphers(s, args, folder, stop, run_command, redact, modules=None):
    """Consume endpoint-scoped structured evidence; never infer acceptance from prose."""
    if s.get('tls_not_applicable') or stop.is_set():
        return
    p = urlsplit(s['target'])
    host, port = p.hostname, p.port or 443
    if modules is not None:
        path, module = scanner_artifact(folder, modules, 'testssl', '.json')
        if path is None:
            return
        run = module
        s['testssl_cipher_artifact'] = str(path.relative_to(folder))
    else:
        executable = testssl_executable()
        if not executable:
            return
        endpoint = ('[' + host + ']' if ':' in host else host) + ':' + str(port)
        path = folder / 'verification_testssl.json'
        run = run_command([executable, '--quiet', '--color', '0', '--warnings', 'batch',
                           '--nodns', 'none', '--each-cipher', '--wide', '--jsonfile', str(path), endpoint],
                          folder / 'verification_testssl_stdout.log', folder / 'verification_testssl_stderr.log',
                          args.tool_timeout, stop, redact)
    try:
        rows = json.loads(path.read_text())
        if not isinstance(rows, list):
            return
        accepted = []
        protocol_rows = []
        for row in rows:
            if not isinstance(row, dict) or str(row.get('port')) != str(port):
                continue
            # testssl records NODE/NODEIP; exact original host must match.
            if str(row.get('ip', '')).split('/')[0].strip('[]').lower() != host.lower():
                continue
            if row.get('id') in ('SSLv2', 'SSLv3', 'TLS1', 'TLS1_1', 'TLS1_2', 'TLS1_3'):
                protocol_rows.append(dict(row))
            if not re.fullmatch(r'cipher(?:-(?:ssl2|ssl3|tls1|tls1_1|tls1_2|tls1_3))?_[0-9a-fA-Fx]+', row.get('id', '')):
                continue
            finding = row.get('finding', '')
            if 'not a/v' in finding or 'not available' in finding.lower():
                continue
            # Only positive per-suite rows from --each-cipher are emitted by default.
            match = re.search(r'(?<![A-Za-z0-9_])(?:TLS_[A-Z0-9_]+|(?:ECDHE|DHE|ADH|AECDH|AES|CAMELLIA|SEED|DES|RC4|RC2|NULL|EXP)[A-Za-z0-9_-]+)', finding)
            if match:
                accepted.append(dict(cipher=match.group(), source='testssl', observation=finding, probe_id=row['id']))
        s['testssl_protocols'] = protocol_rows
        s['testssl_ciphers'] = accepted
        s['testssl_cipher_valid'] = bool(accepted)
        s['testssl_cipher_complete'] = run['status'] == 'completed'
    except (OSError, ValueError, TypeError):
        pass


def protocol_observations(s, protocol, version):
    """Combine endpoint-validated structured probes; failed negatives prove nothing."""
    observations = []
    if (protocol, version) == ('tls', '1.3') and s.get('tls13') in ('enabled', 'rejected'):
        observations.append(dict(source='Python ssl', state=s['tls13'], observations=s.get('tls13_evidence', [])))
    label = ('SSLv' if protocol == 'ssl' else 'TLSv') + version
    accepted = [c for c in s.get('ciphers', []) if
                ('TLSv1.0' if c.get('sslversion') == 'TLSv1' else c.get('sslversion')) == label]
    if accepted:
        observations.append(dict(source='sslscan', state='enabled', accepted_ciphers=accepted))
    protocols = s.get('protocols', [])
    reachable = bool(s.get('ciphers')) or any(row.get('enabled') == '1' for row in protocols)
    for row in protocols:
        row_version = '1.0' if row.get('type') == 'tls' and str(row.get('version')) == '1' else str(row.get('version'))
        if row.get('type') != protocol or row_version != version:
            continue
        if row.get('enabled') == '1':
            observations.append(dict(source='sslscan', state='enabled', observation=row))
        elif row.get('enabled') == '0' and s.get('cipher_scan_complete') and reachable:
            observations.append(dict(source='sslscan', state='rejected', observation=row))
    testssl_id = {('ssl','2'):'SSLv2', ('ssl','3'):'SSLv3', ('tls','1.0'):'TLS1',
                  ('tls','1.1'):'TLS1_1', ('tls','1.2'):'TLS1_2', ('tls','1.3'):'TLS1_3'}[(protocol, version)]
    rows = s.get('testssl_protocols', [])
    def offered(row):
        finding = str(row.get('finding', '')).strip()
        # testssl's socket probe reports a positive SSLv2 ServerHello using
        # this cipher-count wording instead of the usual "offered" string.
        return (re.match(r'^offered(?:\b|$)', finding, re.I) or
                (row.get('id') == 'SSLv2' and
                 re.match(r'^vulnerable with [1-9]\d* ciphers?\b', finding, re.I)))
    reachable = any(offered(row) for row in rows if row.get('id') != testssl_id)
    for row in rows:
        if row.get('id') != testssl_id:
            continue
        if offered(row):
            observations.append(dict(source='testssl', state='enabled', observation=row))
        elif s.get('testssl_cipher_complete') and reachable and re.match(r'^not offered(?:\b|$)', str(row.get('finding', '')), re.I):
            observations.append(dict(source='testssl', state='rejected', observation=row))
    return observations


def protocol_result(s, protocol, version, name, finding_state):
    if s.get('tls_not_applicable'):
        return result(name, 'not_applicable')
    observations = protocol_observations(s, protocol, version)
    states = {item['state'] for item in observations}
    if len(states) > 1:
        return result(name, 'unknown', observations,
                      'TLS/SSL probes disagree; validate endpoint/IP consistency before confirming protocol support.')
    if not states:
        evidence = s.get('tls13_evidence', []) if (protocol, version) == ('tls', '1.3') else []
        return result(name, 'unknown', evidence,
                      'No conclusive protocol evidence. Failed or incomplete connection tests do not confirm disabled support.')
    return result(name, 'found' if finding_state in states else 'not_found', observations,
                  'Endpoint-matched protocol evidence. Negative scanner results require a completed scan with a working protocol; connection failures alone are inconclusive.', True)


def check_tls13_disabled(s):
    return protocol_result(s, 'tls', '1.3', 'TLSv1.3 Disabled', 'rejected')


def legacy_protocol(s, protocol, version, name):
    return protocol_result(s, protocol, version, name, 'enabled')


def check_sslv2_enabled(s):
    return legacy_protocol(s, 'ssl', '2', 'SSLv2 Enabled')


def check_sslv3_enabled(s):
    return legacy_protocol(s, 'ssl', '3', 'SSLv3 Enabled')


def check_tls10_enabled(s):
    return legacy_protocol(s, 'tls', '1.0', 'TLSv1.0 Enabled')


def check_tls11_enabled(s):
    return legacy_protocol(s, 'tls', '1.1', 'TLSv1.1 Enabled')


def check_weak_certificate_hash(s):
    name = 'SSL Certificate Using Weak Hashing Algorithm'
    if s.get('tls_not_applicable'):
        return result(name, 'not_applicable')
    algorithm = s.get('certificate_signature', '')
    compact = re.sub(r'[^a-z0-9]', '', algorithm.lower())
    evidence = [dict(signature_algorithm=algorithm, source='sslscan leaf certificate', chain_validated=False)] if algorithm else []
    if re.search(r'md[245]|sha1(?![0-9])', compact):
        return result(name, 'found', evidence, 'Weak leaf-certificate signature digest observed; chain trust is a separate check.', True)
    if any(token in compact for token in ('sha256', 'sha384', 'sha512', 'sha3', 'ed25519', 'ed448')):
        return result(name, 'not_found', evidence, 'No listed weak digest observed in the leaf signature.', True)
    return result(name, 'unknown', evidence, 'Missing, unknown or ambiguous leaf signature digest.')


def check_expired_certificate(s):
    name = 'Expired SSL Certificate'
    if s.get('tls_not_applicable'):
        return result(name, 'not_applicable')
    value = s.get('certificate_not_after')
    try:
        expiry = datetime.fromtimestamp(ssl.cert_time_to_seconds(value), timezone.utc)
    except (TypeError, ValueError, OverflowError):
        return result(name, 'unknown', note='No parseable leaf certificate expiry captured.')
    now = datetime.now(timezone.utc)
    return result(name, 'found' if expiry <= now else 'not_found',
                  [dict(not_after=expiry.isoformat(), checked_at=now.isoformat(),
                        source='leaf certificate', chain_validated=s.get('certificate_chain_validated', False))],
                  'UTC leaf-certificate expiry compared with the local clock; chain and hostname trust are separate.', True)


def check_breach(s):
    name = 'HTTP Compression Enabled (BREACH Vulnerability)'
    issue = http_response_issue(s, name)
    if issue is not None:
        return issue
    encodings = [v for k, v in s['headers'] if k.lower() == 'content-encoding']
    compressed = any(t.strip().lower() not in ('', 'identity') for v in encodings for t in v.split(','))
    return result(name, 'potential' if compressed else 'not_found', [dict(content_encoding=encodings)],
                  'Compression alone does not verify BREACH. Secret-bearing responses, attacker-controlled reflection and a usable length oracle must also be established.', False)


def check_wildcard_certificate(s):
    name = 'Wildcard SSL Certificates in Use'
    if s.get('tls_not_applicable'):
        return result(name, 'not_applicable')
    if 'certificate_names' not in s:
        return result(name, 'unknown', note=s.get('certificate_error', 'No verified peer certificate obtained.'))
    names = [n for n in s['certificate_names'] if '*' in n]
    return result(name, 'found' if names else 'not_found', names,
                  'Certificate configuration observation; wildcard use alone is not a vulnerability.', True)


def deprecated_header(s, header, name):
    r = header_check(s, header, name)
    if r['status'] == 'unknown':
        return r
    if r['status'] in ('found', 'not_found'):
        r['status'] = 'not_found' if r['status'] == 'found' else 'found'
    r['note'] = ('Header presence observed. X-Frame-Options remains useful for legacy clients; prefer CSP frame-ancestors.'
                 if header == 'x-frame-options' else 'Legacy header observed; presence alone does not establish an exploitable vulnerability.')
    return r


def check_x_frame_options(s):
    return deprecated_header(s, 'x-frame-options', 'X-Frame-Options Found (Deprecated)')


def check_x_xss_protection(s):
    return deprecated_header(s, 'x-xss-protection', 'X-XSS-Protection Found (Deprecated)')


def check_duplicate_security_headers(s):
    name = 'Duplicate HTTP Security Headers Found'
    issue = http_response_issue(s, name)
    if issue is not None:
        return issue
    counts = Counter(k.lower() for k, _ in s['headers'] if k.lower() in SECURITY_HEADERS)
    duplicates = [dict(header=k, count=n, values=[v for h, v in s['headers'] if h.lower() == k])
                  for k, n in counts.items() if n > 1]
    return result(name, 'found' if duplicates else 'not_found', duplicates,
                  'Repeated fields are observed, not automatically invalid: multiple CSP policies can be intentional.', True)


CHECKS = (check_hsts, check_csp_missing, check_x_content_type_options, check_referrer_policy,
          check_permissions_policy, check_coop, check_corp, check_coep, check_insecure_csp,
          check_weak_tls_ciphers, check_tls13_disabled,
          check_breach, check_wildcard_certificate, check_x_frame_options,
          check_x_xss_protection, check_duplicate_security_headers,
          check_sslv2_enabled, check_sslv3_enabled, check_tls10_enabled, check_tls11_enabled,
          check_weak_certificate_hash, check_expired_certificate)


class Page(HTMLParser):
    def __init__(self):
        super().__init__()
        self.meta_csp = []
        self.canonical_urls = []
        self.in_form = False
        self.has_password_form = False
        self.forms = {}
        self.form_records = []
        self.current_form_record = None
        self.file_inputs = []
        self.form_attributes = None
        self.base_href = None
        self.in_head = False

    def handle_starttag(self, tag, attributes):
        attrs = dict(attributes)
        if tag == 'head':
            self.in_head = True
        if tag == 'base' and self.base_href is None and attrs.get('href') is not None:
            self.base_href = attrs['href']
        if tag == 'form':
            self.in_form = True
            self.form_attributes = attrs
            self.current_form_record = {'attributes': attrs, 'fields': []}
            self.form_records.append(self.current_form_record)
            if attrs.get('id'):
                self.forms.setdefault(attrs['id'], attrs)
        if tag == 'input' and (attrs.get('type') or '').lower() == 'file' and 'disabled' not in attrs:
            self.file_inputs.append((attrs, self.form_attributes))
        if tag in {'input', 'select', 'textarea', 'button'} and self.in_form and self.current_form_record is not None:
            name = (attrs.get('name') or '').strip()
            if name:
                self.current_form_record['fields'].append({
                    'name': name[:128],
                    'type': (attrs.get('type') or tag).strip().lower()[:32],
                })
        if tag == 'input' and self.in_form and (attrs.get('type') or '').lower() == 'password':
            self.has_password_form = True
        if tag == 'meta' and self.in_head and attrs.get('http-equiv', '').lower() == 'content-security-policy' and attrs.get('content'):
            self.meta_csp.append(attrs['content'])
        if tag == 'link' and self.in_head and 'canonical' in (attrs.get('rel') or '').lower().split():
            if attrs.get('href'):
                self.canonical_urls.append(attrs['href'])


    def handle_endtag(self, tag):
        if tag == 'head':
            self.in_head = False
        if tag == 'form':
            self.in_form = False
            self.form_attributes = None
            self.current_form_record = None


    def upload_fields(self, url):
        """Describe observed file controls without retaining values or action query strings."""
        page_url = str(url.copy_with(query=None, fragment=None))
        fields = []
        for control, parent in self.file_inputs:
            form = self.forms.get(control['form']) if 'form' in control else parent
            endpoint = 'Unavailable'
            if form is not None:
                action = (form.get('action') or '').strip()
                try:
                    destination = urlsplit(urljoin(urljoin(str(url), self.base_href or ''), action) if action else page_url)
                    if destination.scheme in ('http', 'https') and destination.hostname and '@' not in destination.netloc:
                        endpoint = destination._replace(query='', fragment='').geturl()
                except ValueError:
                    pass
            types = [token for value in (control.get('accept') or '').split(',')
                     if re.fullmatch(r'\.[a-zA-Z0-9][a-zA-Z0-9.+_-]*|[a-zA-Z0-9!#$&^_.+-]+/(?:[a-zA-Z0-9!#$&^_.+-]+|\*)',
                                     token := value.strip()) and len(token) <= 128]
            fields.append({'Form endpoint': endpoint, 'File parameter': (control.get('name') or 'Not declared')[:128],
                           'Declared file types': list(dict.fromkeys(types))})
        return fields

    def form_descriptions(self, url):
        """Describe forms for passive workflow review without retaining field values."""
        page_url = str(url.copy_with(query=None, fragment=None))
        descriptions = []
        for record in self.form_records:
            attrs = record.get('attributes', {})
            action = (attrs.get('action') or '').strip()
            endpoint = page_url
            try:
                destination = urlsplit(urljoin(urljoin(str(url), self.base_href or ''), action) if action else page_url)
                if destination.scheme in ('http', 'https') and destination.hostname and '@' not in destination.netloc:
                    endpoint = destination._replace(query='', fragment='').geturl()
            except ValueError:
                pass
            descriptions.append({
                'Form endpoint': endpoint,
                'Method': (attrs.get('method') or 'GET').strip().upper()[:12],
                'Field names': list(dict.fromkeys(field['name'] for field in record.get('fields', []))),
            })
        return descriptions


class ReflectionContexts(HTMLParser):
    """Locate existing query values in HTML without retaining response snippets."""

    def __init__(self, parameters):
        super().__init__()
        self.parameters = parameters
        self.locations = []
        self.in_script = False
        self.in_pre = False
        self.pre_text = []
        self.pre_position = None
        self.text_segments = []
        self._seen = set()

    @staticmethod
    def representations(value):
        """Return safe representations that indicate how a value was rendered."""
        representations = [(value, 'raw')]
        escaped = html.escape(value, quote=True)
        if escaped != value:
            representations.append((escaped, 'HTML escaped'))
        encoded = quote(value, safe='')
        if encoded != value:
            representations.append((encoded, 'URL encoded'))
        return representations

    def record(self, context, content, position=None):
        if len(self.locations) >= 20 or not content:
            return
        matches = []
        for name, value in self.parameters:
            for representation, encoding in self.representations(value):
                if representation and representation in content:
                    matches.append((name, encoding))
                    break
        names = sorted({name for name, _ in matches})
        if names:
            line, column = position or self.getpos()
            encoding = tuple(sorted({encoding for _, encoding in matches}))
            identity = (context, tuple(names), line, column + 1)
            if identity in self._seen:
                return
            self._seen.add(identity)
            self.locations.append({'Context': context, 'Parameters': names, 'Line': line,
                                   'Column': column + 1, 'Encoding': list(encoding)})

    def flush_pre_text(self):
        if self.pre_text:
            self.record('Text inside <pre>', ''.join(self.pre_text), self.pre_position)
            self.pre_text.clear()
            self.pre_position = None

    def close(self):
        super().close()
        self.flush_pre_text()
        # A value can be split by harmless markup (for example, text nodes
        # separated by an inline element). Joining only parser data nodes lets
        # us report that reflection without treating tags or attributes as code.
        if self.text_segments and len(self.locations) < 20:
            joined = ''.join(segment[0] for segment in self.text_segments)
            covered = {name for location in self.locations for name in location.get('Parameters', [])}
            remaining = [(name, value) for name, value in self.parameters if name not in covered]
            if remaining:
                original = self.parameters
                self.parameters = remaining
                self.record('Text across HTML nodes', joined, self.text_segments[0][1])
                self.parameters = original

    def annotate_source(self, document):
        """Annotate parser locations with the representation present in raw HTML."""
        for name, value in self.parameters:
            encodings = {encoding for representation, encoding in self.representations(value)
                         if encoding != 'raw' and representation in document}
            if not encodings:
                continue
            for location in self.locations:
                if name in location.get('Parameters', []):
                    location['Encoding'] = sorted(set(location.get('Encoding', [])) | encodings)

    def handle_starttag(self, tag, attrs):
        self.flush_pre_text()
        if tag == 'script':
            self.in_script = True
        if tag == 'pre':
            self.in_pre = True
        for name, value in attrs:
            if name.startswith('on') or name in {'href', 'src', 'srcdoc', 'action', 'formaction'}:
                self.record(f'{name} attribute on <{tag}>', value)

    def handle_endtag(self, tag):
        self.flush_pre_text()
        if tag == 'script':
            self.in_script = False
        if tag == 'pre':
            self.in_pre = False

    def handle_comment(self, data):
        self.flush_pre_text()

    def handle_decl(self, decl):
        self.flush_pre_text()

    def handle_pi(self, data):
        self.flush_pre_text()

    def handle_data(self, data):
        if data:
            context = 'Inline script block' if self.in_script else 'Text inside <pre>' if self.in_pre else 'Text node'
            self.text_segments.append((data, self.getpos(), context))
        if self.in_script:
            self.record('Inline script block', data)
        elif self.in_pre:
            if self.pre_position is None:
                self.pre_position = self.getpos()
            self.pre_text.append(data)
        else:
            self.record('Text node', data)


def fetch(client, url, stop, timeout, headers=None):
    deadline = time.monotonic() + timeout
    with client.stream('GET', url, headers=headers) as response:
        body = bytearray()
        truncated = False
        for chunk in response.iter_bytes():
            if stop.is_set() or time.monotonic() >= deadline:
                raise httpx.ReadTimeout('Verification request interrupted or exceeded its time budget')
            body.extend(chunk[:MAX_BODY + 1 - len(body)])
            if len(body) > MAX_BODY:
                truncated = True
                break
        return response, bytes(body[:MAX_BODY]), truncated


def collect_http(target, args, stop):
    s = dict(target=target, headers=[])
    if stop.is_set():
        s['error'] = 'Cancelled'
        return s
    try:
        with httpx.Client(timeout=args.probe_timeout,
                          verify=not args.insecure, follow_redirects=False,
                          trust_env=False) as client:
            current, seen, chain = target, set(), []
            request_headers = dict(args.headers)
            s['redirect_chain'] = chain
            for hop in range(11):
                current = urldefrag(current)[0]
                if current in seen:
                    raise ValueError('Redirect loop')
                seen.add(current)
                response, body, truncated = fetch(client, current, stop, args.probe_timeout, request_headers)
                s['http_url'] = str(response.url)
                if response.status_code not in (301, 302, 303, 307, 308) or not response.headers.get('location'):
                    break
                if hop == 10:
                    raise ValueError('Too many redirects')
                following = urljoin(str(response.url), response.headers['location'])
                parsed = urlsplit(following)
                if parsed.scheme not in ('http', 'https') or not parsed.hostname or parsed.username or parsed.password:
                    raise ValueError('Unsupported redirect destination')
                chain.append(dict(url=str(response.url), http_status=response.status_code, location=following))
                old = urlsplit(current)
                if (parsed.scheme, parsed.hostname, parsed.port or (443 if parsed.scheme == 'https' else 80)) != (old.scheme, old.hostname, old.port or (443 if old.scheme == 'https' else 80)):
                    request_headers = {}
                    client.cookies.clear()
                    s['cross_origin_redirect'] = True
                current = following
            s.update(headers=list(response.headers.multi_items()), http_status=response.status_code,
                     truncated=truncated, certificate_validation=not args.insecure,
                     server=response.headers.get('server') or 'Not disclosed')
            page = Page()
            if 'html' in response.headers.get('content-type', '').lower():
                document = body.decode(response.encoding or 'utf-8', errors='replace')
                page.feed(document)
            s['meta_csp'] = page.meta_csp
            if not s.get('cross_origin_redirect'):
                s['passive_observations'] = passive_http_observations(
                    response, body, page=page, truncated=truncated,
                    anonymous=not args.headers and not response.request.headers.get('cookie'))
                if (not truncated
                        and any(item['title'] in SCREENSHOT_FINDINGS for item in s['passive_observations'])):
                    s['screenshot_html'] = document
    except (httpx.HTTPError, ValueError, UnicodeError) as exc:
        s['error'] = type(exc).__name__
    return s


SESSION_COOKIE_NAME = re.compile(
    r'(?:__Host-|__Secure-)?(?:PHPSESSID|JSESSIONID|ASP\.NET_SessionId|connect\.sid|'
    r'laravel_session|session(?:id|[._-](?:id|token))?|sid)', re.IGNORECASE
)
STACK_TRACE_MARKERS = {
    'Python traceback': re.compile(r'Traceback \(most recent call last\):', re.I),
    'PHP exception stack trace': re.compile(r'Stack trace:\s*(?:<[^>]+>\s*)*#0', re.I),
    'Java exception stack trace': re.compile(
        r'(?:Exception|Error):[^\r\n<]*(?:\s|<[^>]+>)+at [\w.$]+\([^)]*\.java:\d+\)', re.I),
}
DEBUG_PAGE_MARKER = re.compile(r'Werkzeug Debugger|Django technical 500 response', re.I)
CAPTCHA_MARKER = re.compile(r'captcha|turnstile|cf-challenge|arkose|funcaptcha', re.I)

# These are review heuristics, not proof of authorization flaws. Values are
# deliberately classified rather than copied into evidence.
OBJECT_PARAMETER = re.compile(
    r'^(?:id|uid|user[_-]?id|account[_-]?id|profile[_-]?id|order[_-]?id|invoice[_-]?id|'
    r'document[_-]?id|file[_-]?id|record[_-]?id|message[_-]?id|resource[_-]?id)$', re.I)
OBJECT_PATH = re.compile(
    r'/(?:users?|accounts?|profiles?|orders?|invoices?|documents?|files?|records?|messages?|resources?)/'
    r'(?P<value>[0-9]{1,18}|[0-9a-f]{8}-[0-9a-f-]{27,36})(?:/|$)', re.I)
BUSINESS_FIELD = re.compile(
    r'^(?:amount|balance|coupon|discount|is[_-]?admin|limit|permission|price|quantity|qty|'
    r'role|state|status|step|total|transfer|approval|approve|confirm|return[_-]?url|redirect|next)$', re.I)
BUSINESS_MARKER = re.compile(
    r'\b(?:checkout|confirm(?:ation)?|finali[sz]e|payment|review order|step\s+[1-9]|submit order|'
    r'approve|transfer|refund|shipping|billing)\b', re.I)
CSRF_FIELD = re.compile(r'(?:csrf|xsrf|authenticity|requestverification|__requestverificationtoken|_token)', re.I)
REDIRECT_PARAMETER = re.compile(
    r'^(?:redirect(?:[_-]?(?:to|uri|url))?|return(?:[_-]?url)?|next|continue|dest(?:ination)?|'
    r'target|goto|go|callback|checkout[_-]?url)$', re.I)
PATH_PARAMETER = re.compile(
    r'^(?:file|filename|filepath|path|template|include|page|document|resource|view|lang|language|'
    r'dir|directory|folder|download|attachment)$', re.I)
PATH_INPUT_MARKER = re.compile(
    r'(?:\.\.(?:/|\\)|%2e%2e(?:%2f|%5c)|(?:^|[?&])(?:file|path)=[^&]*\.\.(?:/|\\)|'
    r'^(?:/etc/|/var/|/proc/|/home/|[A-Za-z]:[\\/])|^(?:php|file|zip|data|jar|classpath)://)', re.I)
GRAPHQL_ROUTE = re.compile(r'/(?:api/)?graphql(?:/|$)', re.I)
API_ROUTE = re.compile(r'/(?:api|rest)(?:/|$)', re.I)
API_DOC_ROUTE = re.compile(r'/(?:api/)?(?:openapi(?:\.json|\.ya?ml)?|swagger(?:\.json|\.ya?ml)?|api-docs|swagger-ui|redoc)(?:/|$)', re.I)
GRAPHQL_SOURCE = re.compile(r'(?i)(?:/|https?://)[^\s"\'<>]{0,160}graphql(?:/|\b)')


def classify_object_reference(value):
    value = str(value)
    if re.fullmatch(r'[0-9]{1,18}', value):
        return 'numeric object identifier'
    if re.fullmatch(r'[0-9a-f]{8}-[0-9a-f-]{27,36}', value, re.I):
        return 'UUID object identifier'
    return 'opaque object identifier'

HTTP_VERSION_HEADER = re.compile(
    r'\b(?P<product>Microsoft-IIS|Apache|nginx|LiteSpeed|Caddy|PHP|ASP\.NET(?: MVC)?|'
    r'Express|OpenResty|Werkzeug|Python|Kestrel|Tomcat|Jetty|Cowboy)'
    r'/(?P<version>\d+(?:\.\d+){1,4}(?:[-+][A-Za-z0-9.-]+)?)\b', re.IGNORECASE
)


# Curated upstream rules. A banner match is a review lead, including on backported builds.
SOFTWARE_REFERENCES = {
    'PHP upstream support': 'https://www.php.net/eol.php',
    'Apache httpd 2.2 upstream support': 'https://httpd.apache.org/security/vulnerabilities_22.html',
    'CVE-2024-4577': 'https://github.com/php/php-src/security/advisories/GHSA-3qgc-jrrr-25jv',
}
SOFTWARE_PRODUCTS = {'php': 'PHP', 'apache': 'Apache httpd'}


def software_review(snapshot, scanner_results):
    """Match only version evidence already collected for the successful HTTP endpoint."""
    from lib.scanner_report import whatweb_http_200

    if snapshot.get('http_status') != 200 or snapshot.get('cross_origin_redirect') or snapshot.get('error'):
        return {}
    detected = {}
    for item in snapshot.get('passive_observations', []):
        for banner in item['evidence'].get('Reported versions', []):
            product = SOFTWARE_PRODUCTS.get(banner['Product'].lower())
            if product:
                detected.setdefault((product, banner['Version']), set()).add('HTTP ' + banner['Header'])

    for item in scanner_results:
        if item.get('module') != 'whatweb' or item.get('status') != 'completed' or item.get('truncated'):
            continue
        output = item['output'].split('\nHTTP Headers:', 1)[0]
        urls = re.findall(r'^WhatWeb report for (\S+)[ \t]*\r?$', output, re.M)
        if urls != [snapshot.get('http_url')] or not whatweb_http_200(output):
            continue
        blocks = re.split(r'^\[ ([^\n]+?) \][ \t]*\r?$', output, flags=re.M)
        for name, details in zip(blocks[1::2], blocks[2::2]):
            product = SOFTWARE_PRODUCTS.get(name.lower())
            if product:
                for version in re.findall(
                        r'^[ \t]*Version[ \t]*:[ \t]*(\d{1,4}(?:\.\d{1,4}){2})(?:[ \t]+\(from [^\r\n]+\))?[ \t]*\r?$',
                        details, re.M):
                    detected.setdefault((product, version), set()).add('WhatWeb ' + product + ' plugin')

    matches = []
    php_unsupported = {(5, 6), *((7, minor) for minor in range(5)), (8, 0), (8, 1)}
    php_fixed_patch = {(8, 1): 29, (8, 2): 20, (8, 3): 8}
    for (product, version), sources in sorted(detected.items()):
        if not re.fullmatch(r'\d{1,4}(?:\.\d{1,4}){2}', version):
            continue
        major, minor, patch = map(int, version.split('.'))
        branch = (major, minor)
        details = {'Product': product, 'Observed version': version, 'Sources': sorted(sources)}
        if product == 'Apache httpd' and branch == (2, 2):
            matches.append(dict(details, Match='Upstream support ended', Reference='Apache httpd 2.2 upstream support'))
        if product != 'PHP':
            continue
        if branch in php_unsupported:
            matches.append(dict(details, Match='Upstream support ended', Reference='PHP upstream support'))
        fixed_patch = php_fixed_patch.get(branch)
        if fixed_patch is not None and patch < fixed_patch:
            matches.append(dict(details, Match='Advisory version match', Reference='CVE-2024-4577',
                                **{'Affected range': f'{major}.{minor}.0 through {major}.{minor}.{fixed_patch - 1}',
                                   'Conditions': 'Check for PHP-CGI on Windows and the affected code-page configuration.'}))
    if not matches:
        return {}

    mismatches = []
    for product in sorted({match['Product'] for match in matches}):
        by_version = {version: sorted(sources) for (name, version), sources in sorted(detected.items())
                      if name == product}
        whatweb = {version for version, sources in by_version.items()
                   if any(source.startswith('WhatWeb ') for source in sources)}
        headers = {version for version, sources in by_version.items()
                   if any(source.startswith('HTTP ') for source in sources)}
        if whatweb and headers and whatweb != headers:
            mismatches.append({'Product': product, 'Observed versions': [
                {'Version': version, 'Sources': sources} for version, sources in by_version.items()
            ]})
    evidence = {'Software matches': matches}
    if mismatches:
        evidence['Version mismatches'] = mismatches
    return evidence


def session_cookie_observations(headers):
    """Record flags from session-like cookies without retaining values."""
    observations = []
    for header in headers.get_list('set-cookie'):
        pair, *attributes = header.split(';')
        name, separator, _ = pair.partition('=')
        name = name.strip()
        if not separator or not SESSION_COOKIE_NAME.fullmatch(name):
            continue
        flags = {key.strip().lower(): value.strip().lower()
                 for attribute in attributes for key, _, value in [attribute.partition('=')]}
        missing = []
        same_site = flags.get('samesite')
        if 'secure' not in flags:
            missing.append('SameSite=None without Secure' if same_site == 'none' else 'Secure')
        if 'httponly' not in flags:
            missing.append('HttpOnly')
        if same_site not in ('lax', 'strict', 'none'):
            missing.append('SameSite' if same_site is None else 'Valid SameSite')
        cookie = {'Cookie name': name, 'Flags to review': missing}
        if missing and cookie not in observations:
            observations.append(cookie)
    return observations


def passive_http_observations(response, body, *, page=None, anonymous=False, truncated=False):
    observations = []

    def record(title, evidence, note):
        observations.append(dict(title=title, evidence=evidence, note=note,
                                 http_status=response.status_code,
                                 observed_url=str(response.url.copy_with(query=None, fragment=None))))

    origin = response.headers.get('access-control-allow-origin', '').strip()
    credentials = response.headers.get('access-control-allow-credentials', '').strip()
    if origin in ('*', 'null'):
        record('Broad CORS origin policy',
               {'Access-Control-Allow-Origin': origin,
                'Access-Control-Allow-Credentials': credentials == 'true'},
               'Review which origins need access. Browsers reject credentialed reads when the allowed origin is *.')

    cookies = session_cookie_observations(response.headers)
    if cookies:
        record('Session cookie flags need review', {'Cookies': cookies},
               'Review session cookie settings against the application’s HTTPS deployment and cross-site requirements.')

    versions = []
    for header in ('server', 'x-powered-by', 'x-aspnet-version', 'x-aspnetmvc-version'):
        for value in response.headers.get_list(header):
            versions.extend({'Header': header, 'Product': match['product'], 'Version': match['version']}
                            for match in HTTP_VERSION_HEADER.finditer(value))
            if header in ('x-aspnet-version', 'x-aspnetmvc-version') and re.fullmatch(r'\d+(?:\.\d+){1,4}', value.strip()):
                versions.append({'Header': header, 'Product': 'ASP.NET MVC' if header == 'x-aspnetmvc-version'
                                 else 'ASP.NET', 'Version': value.strip()})
    if versions:
        record('Version Disclosure', {'Reported versions': versions},
               'Review whether response headers need to advertise product versions. These values are server-reported.')

    media_type = response.headers.get('content-type', '').split(';', 1)[0].strip().lower()
    if not (media_type.startswith('text/') or media_type in ('application/javascript', 'application/x-javascript')
            or media_type == 'application/json' or media_type.endswith('+json')):
        return observations
    text = body.decode(response.encoding or 'utf-8', errors='replace')
    json_document = None
    if not truncated and (media_type == 'application/json' or media_type.endswith('+json')):
        try:
            candidate = json.loads(text)
            if isinstance(candidate, dict):
                json_document = candidate
        except (TypeError, ValueError, RecursionError):
            json_document = None
    if not truncated and (media_type == 'application/json' or media_type.endswith('+json')):
        from lib.discovery import sensitive_json_paths
        if fields := sensitive_json_paths(text):
            record('Sensitive Data in API Responses',
                   {'Endpoint': str(response.url.copy_with(query=None, fragment=None)), 'Field paths': fields},
                   'Review whether the caller needs these fields. The evidence records field paths only.')
    normalized_text = text.lower()
    try:
        response_path = urlsplit(str(response.url)).path or '/'
    except ValueError:
        response_path = '/'
    endpoint = str(response.url.copy_with(query=None, fragment=None))
    request_context = 'anonymous GET' if anonymous else 'GET with supplied request headers'

    # GraphQL and API checks are intentionally passive. They only classify
    # what the captured response already reveals; no introspection query,
    # endpoint enumeration, mutation, or authorization test is performed.
    graphql_markers = []
    if GRAPHQL_ROUTE.search(response_path):
        graphql_markers.append('GraphQL route')
    if isinstance(json_document, dict) and any(key in json_document for key in ('extensions', '__schema', '__type', '__typename')):
        graphql_markers.append('GraphQL response fields')
    if media_type in ('text/html', 'application/javascript', 'application/x-javascript') and GRAPHQL_SOURCE.search(text):
        graphql_markers.append('GraphQL path in response source')
    graphql_detected = bool(graphql_markers)
    if response.status_code == 200 and graphql_detected:
        record('GraphQL Endpoint Observed — Schema Exposure Review', {
            'Endpoint': endpoint,
            'Content type': media_type,
            'Matched markers': graphql_markers,
            'Request context': request_context,
        }, 'A GraphQL endpoint or response was observed. Review authentication, authorization, query limits, and schema exposure; this passive check did not issue a GraphQL query.')

        introspection_markers = [marker for marker in ('__schema', '__type')
                                if re.search(r'(?<![A-Za-z0-9_])' + re.escape(marker) + r'(?![A-Za-z0-9_])', text)]
        if introspection_markers:
            record('GraphQL Schema Exposure Observed', {
                'Endpoint': endpoint,
                'Schema markers': introspection_markers,
                'Request context': request_context,
            }, 'Schema or introspection markers were present in the captured response. Confirm whether this exposure is intended for the requesting audience.')

        graphql_error_markers = []
        if re.search(r'Traceback \(most recent call last\):|Stack trace:|(?:Exception|Error):', text, re.I):
            graphql_error_markers.append('Stack trace or exception marker')
        if re.search(r'SQLSTATE\[|PDOException|sqlite3\.OperationalError|ORA-\d+|PSQLException|database error', text, re.I):
            graphql_error_markers.append('Database error marker')
        if graphql_error_markers:
            record('GraphQL Error Details Exposed', {
                'Endpoint': endpoint,
                'Error markers': graphql_error_markers,
                'Request context': request_context,
            }, 'GraphQL error details may disclose implementation or database information. The report records marker categories only; raw error text remains in the saved evidence artifact.')

    api_doc_markers = []
    if API_DOC_ROUTE.search(response_path):
        api_doc_markers.append('API documentation route')
    if isinstance(json_document, dict) and any(key in json_document for key in ('openapi', 'swagger', 'paths')):
        api_doc_markers.append('OpenAPI or Swagger document fields')
    if media_type == 'text/html' and re.search(r'\b(?:swagger\s*ui|redoc)\b', normalized_text):
        api_doc_markers.append('Swagger UI or Redoc marker')
    if response.status_code == 200 and api_doc_markers:
        formats = []
        if any('OpenAPI' in marker for marker in api_doc_markers):
            formats.append('OpenAPI/Swagger')
        if any('Swagger UI' in marker for marker in api_doc_markers):
            formats.append('Swagger UI/Redoc')
        record('API Documentation Observed — Authorization Review', {
            'Endpoint': endpoint,
            'Format': formats or ['API documentation'],
            'Matched markers': api_doc_markers,
            'Request context': request_context,
        }, 'API documentation was reachable in the captured response. Review whether it should be public and whether documented operations enforce authorization.')

    api_route = bool(API_ROUTE.search(response_path))
    if response.status_code == 200 and api_route and not graphql_detected and not api_doc_markers:
        record('API Endpoint Observed — Authorization Review', {
            'Endpoint': endpoint,
            'Content type': media_type,
            'Matched markers': ['API or REST route', 'JSON response' if json_document is not None else 'Captured API response'],
            'Request context': request_context,
        }, 'An API or REST endpoint was observed in a successful response. Review authentication, authorization, and whether the returned fields are appropriate for this caller.')

    if response.status_code == 200:
        status_html = media_type == 'text/html' and re.search(
            r'<(?:title|h1)\b[^>]*>\s*Apache Server Status\b', text, re.I
        ) and ('server uptime:' in normalized_text or 'scoreboard key:' in normalized_text)
        status_text = media_type == 'text/plain' and re.search(
            r'^Total Accesses:\s*\d+\s*$', text, re.M
        ) and re.search(r'^Scoreboard:\s*\S+\s*$', text, re.M)
        if status_html or status_text:
            record('Apache Server-Status Available',
                   {'Matched markers': 'Apache status page' if status_html else 'Apache status counters and scoreboard'},
                   'Review whether the Apache status handler requires authorization. Operational details were omitted.')
    if media_type == 'text/html' and response.status_code == 200:
        if re.search(r'<(?:title|h1)\b[^>]*>\s*(?:index of|directory listing for)\s', text, re.I) and (
                'parent directory' in normalized_text or 'last modified' in normalized_text):
            record('Directory Listing', {'Matched markers': ['Directory index heading', 'Directory index navigation or columns']},
                   'Review whether directory browsing is intended and which files are exposed.')
        if re.search(r'<title\b[^>]*>\s*iis(?: windows server)?\s*</title>', text, re.I) and 'iisstart.png' in normalized_text:
            record('Default IIS Page', {'Matched markers': ['IIS welcome title', 'IIS welcome image']},
                   'Review whether the default IIS site or welcome page should be exposed.')
        if re.search(r'<title\b[^>]*>\s*(?:phpinfo\(\)|php version\b[^<]*)\s*</title>', text, re.I) and (
                'configuration file (php.ini) path' in normalized_text or 'php credits' in normalized_text):
            record('phpinfo() Page Found', {'Matched markers': ['PHP information title', 'PHP configuration or credits marker']},
                   'Restrict diagnostic pages to authorized users. Configuration values were omitted from this evidence.')
        if anonymous and re.search(
                r'<h1\b[^>]*>\s*(?:admin(?:istration)? dashboard|administration panel)\s*</h1>', text, re.I
        ) and re.search(
                r'<(?:a|button)\b[^>]*>\s*(?:manage users|user management|system settings)\s*</(?:a|button)>',
                text, re.I):
            record('Publicly Exposed Administrative Interface',
                   {'Matched markers': ['Administrative heading', 'Administration control'],
                    'Request': 'GET without custom headers or session cookies'},
                   'Review whether anonymous visitors should see this interface and whether its actions enforce authorization.')
        if (anonymous and page is not None and page.has_password_form
                and re.search(r'<(?:title|h1)\b[^>]*>\s*(?:log\s*in|sign\s*in)\b', text, re.I)
                and not truncated and not CAPTCHA_MARKER.search(text)):
            record('Lack of CAPTCHA',
                   {'Observed': 'Login form with a password input and no recognizable CAPTCHA markers'},
                   'Review whether this login needs additional abuse protection. A CAPTCHA can appear after failed attempts, and other controls may apply.')
        if page is not None and (uploads := page.upload_fields(response.url)):
            record('File Upload Functionality Detected',
                   {'Page URL': str(response.url.copy_with(query=None, fragment=None)), 'File fields': uploads},
                   'Review server-side file validation, storage, and access controls. Declared types are browser hints.')
        if page is not None and len(page.canonical_urls) == 1:
            try:
                canonical = urlsplit(page.canonical_urls[0])
                mismatched_host = (canonical.scheme in ('http', 'https') and canonical.hostname
                                   and canonical.hostname.rstrip('.').lower()
                                   != (response.url.host or '').rstrip('.').lower())
            except ValueError:
                mismatched_host = False
            if mismatched_host:
                record('Possible Host Header Poisoning',
                       {'Matched marker': 'Absolute canonical URL uses a different hostname from the request'},
                       'Check whether the alternate hostname is intentional. This observation does not establish that the Host header controls the URL.')
    try:
        query_parameters = parse_qsl(urlsplit(str(response.url)).query,
                                     keep_blank_values=True, max_num_fields=128)
    except ValueError:
        query_parameters = []
    # Keep names for SQL error attribution, while requiring a non-trivial
    # value for reflection checks to avoid matching common one-character IDs.
    parameter_names = sorted({name for name, _ in query_parameters if name.strip()})[:32]
    parameters = [(name, value) for name, value in query_parameters if len(value.strip()) >= 4]

    object_references = []
    object_parameters = []
    for name, value in query_parameters:
        if OBJECT_PARAMETER.fullmatch(name.strip()) and re.fullmatch(r'[0-9]{1,18}|[0-9a-f]{8}-[0-9a-f-]{27,36}', value, re.I):
            object_parameters.append(name.strip())
            object_references.append(classify_object_reference(value))
    try:
        path = urlsplit(str(response.url)).path
        object_references.extend(classify_object_reference(match.group('value'))
                                 for match in OBJECT_PATH.finditer(path))
    except ValueError:
        pass
    if response.status_code == 200 and object_references:
        record('Object Reference Observed — Authorization Review', {
            'Endpoint': str(response.url.copy_with(query=None, fragment=None)),
            'Object references': sorted(set(object_references)),
            'Parameters': sorted(set(object_parameters)),
            'Request context': 'anonymous GET' if anonymous else 'GET with supplied request headers',
        }, 'An object reference was observed in a successful response. Compare authorized and unauthorized sessions before treating this as an access-control flaw; no replay or authorization bypass was attempted.')

    business_parameters = sorted({name.strip() for name, _ in query_parameters
                                  if BUSINESS_FIELD.fullmatch(name.strip())})
    form_reviews = []
    if page is not None and media_type == 'text/html' and response.status_code == 200:
        for form in page.form_descriptions(response.url):
            fields = [name for name in form['Field names'] if BUSINESS_FIELD.fullmatch(name)]
            if fields:
                form_reviews.append(dict(form, **{'Review fields': fields}))
    workflow_markers = sorted(set(match.group(0).lower() for match in BUSINESS_MARKER.finditer(text)))
    if response.status_code == 200 and (business_parameters or form_reviews):
        record('Workflow Controls Observed — Business Logic Review', {
            'Endpoint': str(response.url.copy_with(query=None, fragment=None)),
            'Parameters': business_parameters,
            'Forms': form_reviews,
            'Workflow markers': workflow_markers,
        }, 'Review server-side authorization, recalculation, state transitions, replay protection, and ordering. This passive signal does not demonstrate a business-logic bypass.')

    if response.status_code == 200 and media_type == 'text/html' and page is not None:
        csrf_reviews = []
        for form in page.form_descriptions(response.url):
            method = form.get('Method', 'GET').upper()
            if method not in {'POST', 'PUT', 'PATCH', 'DELETE'}:
                continue
            fields = form.get('Field names', [])
            token_fields = [field for field in fields if CSRF_FIELD.search(field)]
            if not token_fields:
                csrf_reviews.append({
                    'Form endpoint': form.get('Form endpoint', str(response.url.copy_with(query=None, fragment=None))),
                    'Method': method,
                    'Field names': fields,
                    'CSRF token observed': False,
                })
        if csrf_reviews:
            record('CSRF Protection Not Observed', {
                'Endpoint': endpoint,
                'Forms': csrf_reviews,
                'Request context': request_context,
            }, 'A state-changing form did not contain a recognizable CSRF token. SameSite cookies, Origin/Referer validation, framework middleware, or other protections may still apply; no form was submitted.')

    redirect_candidates = []
    for name, value in query_parameters:
        if not REDIRECT_PARAMETER.fullmatch(name.strip()) or not value.strip():
            continue
        candidate = value.strip()
        if candidate.startswith('//'):
            destination = urlsplit('http:' + candidate)
        else:
            destination = urlsplit(candidate)
        if destination.scheme not in {'http', 'https'} or not destination.hostname:
            continue
        target_host = (response.url.host or '').rstrip('.').lower()
        destination_host = destination.hostname.rstrip('.').lower()
        if destination_host == target_host:
            continue
        redirect_candidates.append({
            'Parameter': name.strip(),
            'Destination': 'external absolute URL',
            'Destination host': destination_host[:253],
        })
    if response.status_code == 200 and redirect_candidates:
        record('Open Redirect Candidate', {
            'Endpoint': endpoint,
            'Parameters': redirect_candidates,
            'Request context': request_context,
        }, 'A redirect-like parameter contained an external destination. This is a candidate only; the application did not receive a redirect request from this passive check.')

    path_candidates = []
    for name, value in query_parameters:
        if not PATH_PARAMETER.fullmatch(name.strip()) or not value.strip():
            continue
        candidate = value.strip()
        if not PATH_INPUT_MARKER.search(candidate):
            continue
        if re.search(r'\.\.(?:/|\\)|%2e%2e(?:%2f|%5c)', candidate, re.I):
            marker = 'relative traversal sequence'
        elif re.match(r'^(?:php|file|zip|data|jar|classpath)://', candidate, re.I):
            marker = 'filesystem or interpreter wrapper scheme'
        else:
            marker = 'absolute filesystem path'
        path_candidates.append({'Parameter': name.strip(), 'Input marker': marker})
    if response.status_code == 200 and path_candidates:
        response_markers = []
        for signature, label in (
            ('failed to open stream:', 'PHP file-open error'),
            ('java.io.FileNotFoundException:', 'Java file-not-found error'),
            ('FileNotFoundError: [Errno 2]', 'Python file-not-found error'),
            ('PermissionError: [Errno 13]', 'Python permission error'),
        ):
            if signature.lower() in normalized_text:
                response_markers.append(label)
        evidence = {
            'Endpoint': endpoint,
            'Parameters': path_candidates,
            'Request context': request_context,
        }
        if response_markers:
            evidence['Response indicators'] = response_markers
        record('Path Traversal/LFI Candidate', evidence,
               'A file-like parameter contained a traversal, absolute-path, or wrapper marker. This passive check did not read a file or submit a modified request; validate authorization and path canonicalization in an approved test environment.')

    contexts = ReflectionContexts(parameters)
    if response.status_code == 200 and media_type == 'text/html' and parameters:
        contexts.feed(text)
        contexts.close()
        contexts.annotate_source(text)
    reflected = sum(any(representation in text
                        for representation, _ in ReflectionContexts.representations(value))
                    for _, value in parameters)
    if response.status_code == 200 and contexts.locations:
        record('Possible Cross-Site Scripting (XSS)', {'HTML locations': contexts.locations, 'Content type': media_type},
               'Review context-specific output encoding. The check only found an existing query value in the response; it did not send a script or execute JavaScript.')
        observations[-1]['endpoint'] = str(response.url.copy_with(query=None, fragment=None))
    elif response.status_code == 200 and reflected:
        record('Query input reflected in response', {'Exact value matches': reflected, 'Content type': media_type},
               'Review the rendering context and escaping. The evidence records exact matches without retaining parameter values.')

    database_signatures = (
        ('SQLSTATE[', 'SQLSTATE database error'),
        ('Unclosed quotation mark after the character string', 'Microsoft SQL Server quoted-string error'),
        ('You have an error in your SQL syntax', 'MySQL syntax error'),
        ('mysql_fetch', 'MySQL driver error'),
        ('PDOException', 'PHP PDO database exception'),
        ('sqlite3.OperationalError:', 'SQLite operational error'),
        ('unterminated quoted string at or near', 'PostgreSQL unterminated quoted string'),
        ('org.postgresql.util.PSQLException:', 'PostgreSQL JDBC exception'),
        ('ORA-00933: SQL command not properly ended', 'Oracle ORA-00933'),
        ('ORA-01756: quoted string not properly terminated', 'Oracle ORA-01756'),
        ('Microsoft OLE DB Provider for SQL Server', 'Microsoft SQL Server provider error'),
    )
    database_matches = [label for signature, label in database_signatures
                        if signature.lower() in normalized_text]
    if response.status_code == 200 and database_matches:
        endpoint = str(response.url.copy_with(query=None, fragment=None))
        evidence = {'Endpoint': endpoint, 'Matched response markers': database_matches}
        if parameter_names:
            evidence['Parameters'] = parameter_names
        title = 'Possible SQL Injection' if parameter_names else 'Database error exposed'
        note = ('A database error marker appeared in a successful response after a request with query parameters. '
                'This is a passive indicator only; no injection payload was sent and exploitability was not tested.') if parameter_names else (
                'Review application error handling. Diagnostic database text can also appear in ordinary page content; '
                'this response alone does not establish SQL injection.')
        record(title, evidence, note)

    filesystem_signatures = ('FileNotFoundError: [Errno 2]', 'PermissionError: [Errno 13]',
                              'failed to open stream:', 'java.io.FileNotFoundException:')
    filesystem_matches = [signature for signature in filesystem_signatures if signature.lower() in normalized_text]
    if response.status_code == 200 and filesystem_matches:
        record('Filesystem error exposed', {'Matched response markers': filesystem_matches},
               'Review application error handling. Diagnostic text can also appear in ordinary page content.')
    traces = [name for name, pattern in STACK_TRACE_MARKERS.items() if pattern.search(text)]
    if traces:
        record('Stack Trace Error Information Disclosure', {'Matched stack trace types': traces},
               'Return a generic error to clients and keep stack traces in server logs.')
    if DEBUG_PAGE_MARKER.search(text):
        record('Application diagnostics exposed', {'Diagnostic types': ['Framework debug page']},
               'Disable public debug pages and keep diagnostics in server logs.')
    return observations


def collect_tls(s, args, folder, stop, run_command, redact, modules=None):
    p = urlsplit(s['target'])
    if p.scheme != 'https':
        s['tls_not_applicable'] = True
        return
    host, port = p.hostname, p.port or 443
    if stop.is_set():
        return
    # Certificate validation remains enabled here even with --insecure. An
    # untrusted certificate must not be reported as verified endpoint identity.
    try:
        with socket.create_connection((host, port), timeout=args.probe_timeout) as raw:
            with ssl.create_default_context().wrap_socket(raw, server_hostname=host) as peer:
                cert = peer.getpeercert()
                s['certificate_chain_validated'] = True
                if cert.get('notAfter'):
                    s['certificate_not_after'] = cert['notAfter']
                s['certificate_names'] = [v for k, v in cert.get('subjectAltName', []) if k == 'DNS']
                if not s['certificate_names']:
                    s['certificate_names'] = [v for part in cert.get('subject', []) for k, v in part if k == 'commonName']
    except (OSError, ssl.SSLError) as exc:
        s['certificate_error'] = type(exc).__name__
    try:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        context.minimum_version = context.maximum_version = ssl.TLSVersion.TLSv1_3
        with socket.create_connection((host, port), timeout=args.probe_timeout) as raw:
            with context.wrap_socket(raw, server_hostname=host) as peer:
                s['tls13'] = 'enabled' if peer.version() == 'TLSv1.3' else 'unknown'
                s['tls13_evidence'] = [dict(protocol=peer.version(), certificate_validated=False)]
    except ssl.SSLError as exc:
        s['tls13'] = 'rejected' if exc.reason == 'TLSV1_ALERT_PROTOCOL_VERSION' else 'unknown'
        s['tls13_evidence'] = [dict(error=exc.reason)]
    except (OSError, ValueError, AttributeError) as exc:
        s['tls13_evidence'] = [dict(error=type(exc).__name__)]
    if modules is not None:
        path, run = scanner_artifact(folder, modules, 'sslscan', '.xml')
        if path is None:
            s['cipher_error'] = 'No usable registered sslscan XML; no duplicate scan was launched.'
            return
        s['cipher_artifact'] = str(path.relative_to(folder))
    else:
        executable = shutil.which('sslscan')
        if not executable or stop.is_set():
            s['cipher_error'] = 'sslscan is unavailable or the run was cancelled.'
            return
        endpoint = ('[' + host + ']' if ':' in host else host) + ':' + str(port)
        path = folder / 'verification_tls.xml'
        run = run_command([executable, '--no-colour', '--xml=' + str(path), endpoint],
                          folder / 'verification_tls_stdout.log', folder / 'verification_tls_stderr.log',
                          args.tool_timeout, stop, redact)
    if path:
        s['cipher_scan_complete'] = run['status'] == 'completed'
        try:
            root = ET.parse(path).getroot()
            tests = root.findall('.//ssltest')
            if len(tests) != 1 or tests[0].get('host') != host or tests[0].get('port') != str(port):
                raise ValueError('Endpoint mismatch')
            s['tls_xml_valid'] = True
            s['ciphers'] = [dict(c.attrib) for c in tests[0].findall('cipher') if c.get('status', '').lower() in ('accepted', 'preferred')]
            s['protocols'] = [dict(p.attrib) for p in tests[0].findall('protocol')]
            # The default short certificate is the endpoint's leaf, not a CA
            # certificate taken from an arbitrary chain position.
            cert = tests[0].find("./certificates/certificate[@type='short']")
            if cert is None:
                cert = tests[0].find("./certificate[@type='short']")  # sslscan 1.x layout
            if cert is not None:
                s['certificate_signature'] = (cert.findtext('signature-algorithm') or '').strip()
                if not s.get('certificate_not_after'):
                    s['certificate_not_after'] = (cert.findtext('not-valid-after') or '').strip()
        except (OSError, ET.ParseError, ValueError):
            s['cipher_scan_complete'] = False
            s['cipher_error'] = 'Missing, invalid or mismatched sslscan XML.'


# Per-check context; risk ratings and remediation are intentionally omitted.
GUIDANCE = {'Strict Transport Security Not Implemented': 'HTTPS downgrade protection is absent or disabled.',
 'Content Security Policy Not Implemented': 'An enforcing content policy can reduce script-injection impact.',
 'X-Content-Type-Options Not Implemented': 'Missing or ambiguous MIME-sniffing protection.',
 'Referrer Policy Not Implemented': 'Referrer information may be disclosed more broadly than intended.',
 'Permissions Policy Not Implemented': 'Browser capabilities lack an explicit application policy.',
 'Cross-Origin-Opener-Policy (COOP) Not Implemented': 'Browsing-context isolation depends on application '
                                                      'requirements.',
 'Cross-Origin-Resource-Policy (CORP) Not Implemented': 'Resource embedding policy is not explicitly '
                                                        'constrained.',
 'Cross-Origin-Embedder-Policy (COEP) Not Implemented': 'Cross-origin isolation is contextual rather than '
                                                        'universally required.',
 'Insecure Content Security Policy (CSP)': 'Broad script permissions can weaken injection defenses; a bypass '
                                           'has not been demonstrated.',
 'Weak SSL/TLS Ciphers': 'Accepted anonymous or weak cryptographic suites can undermine TLS confidentiality '
                         'or authentication.',
 'TLSv1.3 Disabled': 'Modern protocol support is desirable; secure TLS 1.2 can remain acceptable.',
 'HTTP Compression Enabled (BREACH Vulnerability)': 'Compression alone is not proof of a secret-recovery '
                                                    'vulnerability.',
 'Wildcard SSL Certificates in Use': 'Wildcard use alone is not a vulnerability.',
 'X-Frame-Options Found (Deprecated)': 'This legacy header can still protect older clients.',
 'X-XSS-Protection Found (Deprecated)': 'Presence alone does not prove exploitability; value 0 disables the '
                                        'legacy filter.',
 'Duplicate HTTP Security Headers Found': 'Conflicting singleton headers may be ignored; repeated CSP '
                                          'policies can be intentional.',
 'SSLv2 Enabled': 'SSLv2 is obsolete and cryptographically unsafe.',
 'SSLv3 Enabled': 'SSLv3 is obsolete and susceptible to known protocol weaknesses.',
 'TLSv1.0 Enabled': 'TLS 1.0 is obsolete and lacks modern protocol protections.',
 'TLSv1.1 Enabled': 'TLS 1.1 is obsolete and lacks modern protocol protections.',
 'SSL Certificate Using Weak Hashing Algorithm': 'Weak certificate signature digests lack modern collision '
                                                 'resistance.',
 'Expired SSL Certificate': 'Expired certificates break normal authenticated TLS access.'}

GROUPS = (
    ('verified', 'Verified findings', 'The stated observation was evidenced; this does not prove exploitability.'),
    ('potential', 'Potential findings', 'Risk indicators require context or additional validation.'),
    ('unknown', 'Unknown results', 'Insufficient evidence. These results are not clean assessments.'),
    ('not_found', 'Not found', 'The specific condition was not observed within the tested scope.'),
    ('not_applicable', 'Not applicable', 'The check did not apply to the captured response or endpoint.'),
)
def enrich_finding(finding):
    finding = dict(finding)
    finding.pop('severity', None)
    finding.pop('severity_rationale', None)
    finding.pop('remediation', None)
    context = GUIDANCE.get(finding['check'], 'Review the evidence and application context.')
    status = finding['status']
    group = ('verified' if finding.get('verified') else 'potential') if status == 'found' else status
    if group not in {g[0] for g in GROUPS}:
        group = 'unknown'
    if group == 'unknown':
        context = 'Evidence is insufficient to assess this condition.'
    finding.update(group=group, context=context)
    return finding


def render_raw_link(source):
    artifact = source.get('artifact')
    if isinstance(artifact, str) and not Path(artifact).is_absolute() and '..' not in Path(artifact).parts:
        return '<a href="' + html.escape(quote(artifact, safe='/'), quote=True) + '">Open raw file</a>'
    return ''


def render_sources(sources, compact=False):
    blocks = []
    for source in sources:
        tool = html.escape(str(source.get('tool', 'Unrecorded source')).replace('WebRaptor ', 'wRaptor ', 1))
        artifact = source.get('artifact')
        link = ''
        if isinstance(artifact, str) and not Path(artifact).is_absolute() and '..' not in Path(artifact).parts:
            link = '<a href="' + html.escape(quote(artifact, safe='/'), quote=True) + '">' + html.escape(artifact) + '</a>'
        blocks.append('<div class="tool-source"><strong>' + tool + '</strong><small>' +
                      html.escape(str(source.get('role', 'primary'))) + ' · ' +
                      html.escape(str(source.get('status', 'unavailable'))) + '</small>' + link +
                      '<small>' + html.escape(str(source.get('method', ''))) + '</small>' +
                      ('<small>Reused scanner artifact from a previous run.</small>' if source.get('reused') else '') +
                      ('<pre class="raw-evidence">' + html.escape(source['raw_output']) + '</pre>'
                       if source.get('raw_output') else '') + '</div>')
    if compact:
        candidates = [source for source in sources if source.get('raw_output', '').strip() and source.get('tool') != 'curl']
        # One viewer per tool. Prefer full testssl scanner output, then dedicated probes.
        candidates.sort(key=lambda source: (0 if source.get('tool') == 'testssl' and source.get('role') == 'supplementary scanner output' else 1 if source.get('role') == 'raw scanner output' else 2))
        selected = {}
        for source in candidates:
            selected.setdefault(source.get('tool'), source)
        raw = sorted(selected.values(), key=lambda source: (source.get('tool') != 'testssl', source.get('tool') != 'sslscan'))
        viewers = []
        for index, source in enumerate(raw):
            tool = html.escape(str(source.get('tool', 'Scanner')).replace('WebRaptor ', 'wRaptor ', 1))
            viewers.append('<details class="evidence-viewer"' + (' open' if index == 0 else '') +
                           '><summary>' + tool + ' · Raw evidence</summary><div class="evidence-body">' +
                           '<div class="evidence-toolbar"><span>' + html.escape(str(source.get('status', 'captured'))) +
                           (' · Supplementary scanner output' if source.get('role') == 'supplementary scanner output' else '') +
                           '</span>' + render_raw_link(source) + '</div><p class="evidence-method">' + html.escape(str(source.get('method', ''))) + '</p><pre class="raw-evidence">' +
                           html.escape(source['raw_output']) + '</pre></div></details>')
        supporting = [dict(source, raw_output=source.get('raw_output', '') if source.get('tool') == 'curl' else '', method='HEAD · Redirects followed' if source.get('tool') == 'curl' else source.get('method', '')) for source in sources if not any(source is chosen for chosen in raw)]
        if supporting:
            viewers.append('<details class="evidence-viewer supporting-files"><summary>Supporting files</summary>' +
                           '<div class="evidence-body">' + render_sources(supporting) + '</div></details>')
        return ''.join(viewers)
    return ''.join(blocks) or '<span class="muted">No source recorded; evidence provenance is unavailable.</span>'


def review_reflection(item, model):
    locations = item['evidence']['HTML locations']
    contexts = sorted({
        {'Inline script block': 'inline script text', 'Text inside <pre>': 'preformatted HTML text'}
        .get(location['Context'], 'HTML attribute')
        for location in locations
    })
    prompt = (
        'Write a short defensive review note for an unconfirmed reflected XSS observation. '
        f'An existing query value appeared at {len(locations)} HTML locations. '
        f'Contexts: {", ".join(contexts)}. '
        'Explain what this evidence supports, its limits, and what output encoding to review. '
        'Do not propose payloads or test instructions. Return plain text in at most three sentences.'
    )
    try:
        with httpx.Client(trust_env=False, timeout=15) as client:
            response = client.post('http://127.0.0.1:11434/api/generate',
                                   json={'model': model, 'prompt': prompt, 'stream': False,
                                         'options': {'num_predict': 180}})
            response.raise_for_status()
            note = response.json()['response'].strip()
        if note:
            return note[:2000]
    except (httpx.HTTPError, KeyError, ValueError, TypeError, AttributeError):
        pass
    return 'Local model review unavailable. The recorded evidence is still available for review.'


DOM_SOURCE = r'(?:(?:window|document)\.)?location\.(?:hash|search|href)|document\.referrer'
JS_IDENTIFIER = r'[A-Za-z_$][\w$]*'
DOM_VALUE = rf'(?:{DOM_SOURCE}|{JS_IDENTIFIER})'
DOM_FORWARDER = re.compile(
    rf'\bfunction\s+(?P<name>{JS_IDENTIFIER})\s*\(\s*(?P<arg>{JS_IDENTIFIER})\s*\)'
    rf'\s*\{{\s*return[ \t]+(?:(?P<callee>{JS_IDENTIFIER})\s*\(\s*(?P=arg)\s*\)|(?P=arg))\s*;?\s*\}}'
)
DOM_CALL = re.compile(rf'(?P<name>{JS_IDENTIFIER})\s*\(\s*(?P<arg>{DOM_VALUE})\s*\)')
DOM_ASSIGNMENT = re.compile(
    rf'(?<![\w$.])(?:(?:{JS_IDENTIFIER}\.)*(?P<sink>innerHTML|outerHTML)|'
    rf'(?:(?:const|let|var)\s+)?(?P<variable>{JS_IDENTIFIER}))\s*=\s*'
    rf'(?P<value>{JS_IDENTIFIER}\s*\(\s*{DOM_VALUE}\s*\)|{DOM_VALUE})[ \t]*(?=[;,}}\n]|$)'
)


def dom_assignment_flows(script):
    """Track simple copies and forwarding calls across adjacent statements."""
    declarations = Counter(re.findall(rf'\bfunction\s+({JS_IDENTIFIER})\s*\(', script))
    forwarders = {match['name']: match['callee'] for match in DOM_FORWARDER.finditer(script)
                  if declarations[match['name']] == 1}
    variables = {}
    previous_end = 0
    for match in DOM_ASSIGNMENT.finditer(script):
        if script[previous_end:match.start()].strip(' \t\r\n;'):
            variables.clear()
        previous_end = match.end()
        value = match['value']
        call = DOM_CALL.fullmatch(value)
        calls = []
        if call:
            name = call['name']
            while name in forwarders and name not in calls and len(calls) < 32:
                calls.append(name)
                name = forwarders[name]
            if name is None:
                value = call['arg']
        flow = (value, []) if re.fullmatch(DOM_SOURCE, value) else variables.get(value)
        if call and flow:
            source, chain = flow
            flow = (source, [*chain, *(f'{name}()' for name in calls)])
        variable = match['variable']
        if variable:
            forwarders.pop(variable, None)
            if flow:
                source, chain = flow
                variables[variable] = (source, [*chain, variable])
            else:
                variables.pop(variable, None)
        elif flow:
            source, chain = flow
            yield match.start(), source, match['sink'], chain


def saved_dom_observations(paths, folder, redact):
    observations = []
    coverage = []
    for index, path in enumerate(paths, 1):
        artifact = f'verification_dom_{index}.txt'
        try:
            with path.open('rb') as source_file:
                script = source_file.read(MAX_BODY + 1)
        except OSError as exc:
            (folder / artifact).write_text(redact(f'{path.name}: {type(exc).__name__}\n'), encoding='utf-8')
            coverage.append(dict(file=path.name, status='Unreadable', artifact=artifact))
            continue
        truncated = len(script) > MAX_BODY
        script = script[:MAX_BODY].decode('utf-8', errors='replace')
        matches = []
        for start, source, sink, chain in dom_assignment_flows(script):
            matches.append(dict(file=path.name, source=source, sink=sink, via=chain,
                                line=script.count('\n', 0, start) + 1,
                                column=start - script.rfind('\n', 0, start)))
            if len(matches) == 20:
                break
        evidence = dict(file=path.name, truncated=truncated, matches=matches)
        (folder / artifact).write_text(json.dumps(redact_tree(evidence, redact), indent=2), encoding='utf-8')
        status = f'{len(matches)} candidate(s)'
        if truncated:
            status += ' · first 2 MiB reviewed'
        coverage.append(dict(file=path.name, status=status, artifact=artifact))
        for match in matches:
            observations.append(dict(title='Possible DOM-Based Cross-Site Scripting (XSS)',
                                     dom_location=match, artifact=artifact, note=(
                                         'An assignment pattern matched in saved JavaScript. Review whether '
                                         'the code is reachable and how the value is handled at runtime.')))
    return observations, coverage


def render_reflection_locations(locations, response_url):
    try:
        parameters = parse_qsl(urlsplit(response_url).query, max_num_fields=128)
    except ValueError:
        parameters = []
    entries = []
    for location in locations:
        where = html.escape(location['Context'])
        line = html.escape(str(location['Line']))
        column = html.escape(str(location['Column']))
        for name in location.get('Parameters') or [None]:
            values = {value for key, value in parameters if key == name}
            value = next(iter(values)) if len(values) == 1 else ''
            shown = html.escape(value[:120] + ('…' if len(value) > 120 else ''))
            reflected = f'<br><strong>Reflected input</strong> <code>{shown}</code>' if shown else ''
            parameter = f'<code>{html.escape(name)}</code>' if name is not None else 'Unavailable'
            encoding = ', '.join(location.get('Encoding') or [])
            encoding_html = f'<br><strong>Encoding observed</strong> {html.escape(encoding)}' if encoding else ''
            entries.append(
                f'<li><strong>Location</strong> {where} · line {line}, column {column}'
                f'<br><strong>Parameter</strong> {parameter}{reflected}{encoding_html}</li>'
            )
    return '<ul>' + ''.join(entries) + '</ul>'


OWASP_2025 = {
    'A01': 'Broken Access Control',
    'A02': 'Security Misconfiguration',
    'A03': 'Software Supply Chain Failures',
    'A04': 'Cryptographic Failures',
    'A05': 'Injection',
    'A06': 'Insecure Design',
    'A07': 'Authentication Failures',
    'A08': 'Software or Data Integrity Failures',
    'A09': 'Security Logging and Alerting Failures',
    'A10': 'Mishandling of Exceptional Conditions',
}
OWASP_CRYPTO_CHECKS = {
    'Weak SSL/TLS Ciphers', 'TLSv1.3 Disabled', 'SSLv2 Enabled', 'SSLv3 Enabled',
    'TLSv1.0 Enabled', 'TLSv1.1 Enabled', 'SSL Certificate Using Weak Hashing Algorithm',
    'Expired SSL Certificate', 'Wildcard SSL Certificates in Use',
    'HTTP Compression Enabled (BREACH Vulnerability)',
}
OWASP_OBSERVATIONS = {
    'Broad CORS origin policy': 'A02',
    'Possible Cross-Site Scripting (XSS)': 'A05',
    'Possible DOM-Based Cross-Site Scripting (XSS)': 'A05',
    'Query input reflected in response': 'A05',
    'Possible SQL Injection': 'A05',
    'Database error exposed': 'A10',
    'Object Reference Observed — Authorization Review': 'A01',
    'Workflow Controls Observed — Business Logic Review': 'A06',
    'GraphQL Endpoint Observed — Schema Exposure Review': 'A02',
    'GraphQL Schema Exposure Observed': 'A02',
    'GraphQL Error Details Exposed': 'A10',
    'API Documentation Observed — Authorization Review': 'A02',
    'API Endpoint Observed — Authorization Review': 'A01',
    'CSRF Protection Not Observed': 'A01',
    'Open Redirect Candidate': 'A01',
    'Path Traversal/LFI Candidate': 'A05',
    'SQL Injection': 'A05',
    'Stored Cross-Site Scripting (XSS)': 'A05',
    'Filesystem error exposed': 'A10',
    'Application diagnostics exposed': 'A10',
    'Stack Trace Error Information Disclosure': 'A10',
    'Lack of CAPTCHA': 'A07',
    'Session cookie flags need review': 'A07',
    'Directory Listing': 'A02',
    'Default IIS Page': 'A02',
    'phpinfo() Page Found': 'A02',
    'Version Disclosure': 'A02',
    'Outdated and Vulnerable Software': 'A03',
    'Apache Server-Status Available': 'A02',
    'Publicly Exposed Administrative Interface': 'A01',
    'Possible Host Header Poisoning': 'A05',
}


def owasp_check_category(name):
    if name in OWASP_CRYPTO_CHECKS:
        return 'A04'
    if name in GUIDANCE:
        return 'A02'
    return None


DIRECT_HTTP_OBSERVATIONS = {
    'Apache Server-Status Available',
    'Default IIS Page',
    'Directory Listing',
    'File Upload Functionality Detected',
    'phpinfo() Page Found',
    'Session cookie flags need review',
    'Version Disclosure',
}


def render_owasp_coverage(report):
    coverage = {category: Counter() for category in OWASP_2025}
    for check in report['checks']:
        category = owasp_check_category(check['check'])
        status = check.get('status')
        if category and status != 'not_applicable':
            coverage[category]['inconclusive' if status == 'unknown' else 'checked'] += 1
    for item in report.get('passive_observations', []):
        if category := OWASP_OBSERVATIONS.get(item['title']):
            status = 'observed' if item['title'] in DIRECT_HTTP_OBSERVATIONS else 'needs review'
            coverage[category][status] += 1
    rows = []
    for category, name in OWASP_2025.items():
        counts = coverage[category]
        status = ' · '.join(f'{counts[key]} {key}' for key in ('checked', 'inconclusive', 'observed', 'needs review')
                            if counts[key]) or 'Not assessed'
        rows.append(f'<li><strong>{category} {name}</strong> · {status}</li>')
    return ('<details class="evidence-viewer" id="owasp-coverage"><summary>OWASP Top 10:2025 coverage</summary>'
            '<div class="evidence-body"><p>Counts apply to individual wRaptor checks and observations. '
            'Each category covers risks beyond the checks shown here.</p><ul>' + ''.join(rows) +
            '</ul></div></details>')


FINDING_DISPLAY_TITLES = {
    'Strict Transport Security Not Implemented': 'Strict Transport Security Header Not Implemented',
    'Content Security Policy Not Implemented': 'Content Security Policy Header Not Implemented',
    'X-Content-Type-Options Not Implemented': 'X-Content-Type-Options Header Not Implemented',
    'Referrer Policy Not Implemented': 'Referrer Policy Header Not Implemented',
    'Permissions Policy Not Implemented': 'Permissions Policy Header Not Implemented',
    'Cross-Origin-Opener-Policy (COOP) Not Implemented': 'Cross-Origin-Opener-Policy (COOP) Header Not Implemented',
    'Cross-Origin-Resource-Policy (CORP) Not Implemented': 'Cross-Origin-Resource-Policy (CORP) Header Not Implemented',
    'Cross-Origin-Embedder-Policy (COEP) Not Implemented': 'Cross-Origin-Embedder-Policy (COEP) Header Not Implemented',
    'X-Frame-Options Found (Deprecated)': 'X-Frame-Options Header Found (Deprecated)',
    'X-XSS-Protection Found (Deprecated)': 'X-XSS-Protection Header Found (Deprecated)',
    'Session cookie flags need review': 'Cookie Missing Security Flags (Secure, HttpOnly, SameSite)',
    'Broad CORS origin policy': 'Cross-Origin Resource Sharing (CORS) Misconfiguration',
}


def capitalize_finding_title(title):
    """Capitalize display words while preserving acronyms and function names."""
    title = FINDING_DISPLAY_TITLES.get(title, title).removeprefix('Possible ')
    return re.sub(r"\b[^\W\d_][\w]*(?:\(\))?",
                  lambda match: match[0] if match[0].endswith('()') else match[0][0].upper() + match[0][1:],
                  title)


def finding_page_url(value):
    """Return a browser-safe page URL without credentials or query data."""
    try:
        url = urlsplit(value)
        if url.scheme in ('http', 'https') and url.hostname and url.username is None:
            return url._replace(query='', fragment='').geturl()
    except ValueError:
        pass
    return ''


def render_report(report):
    esc = lambda value: html.escape(str(value))
    checks = [enrich_finding(finding) for finding in report['checks']
              if finding.get('status') == 'found' and finding.get('verified') is True]
    rows = []
    http_page = report.get('http_url') or report['target']
    for f in sorted(checks, key=lambda finding: finding['check']):
        observed_url = next((entry['url'] for entry in f['evidence']
                             if isinstance(entry, dict) and entry.get('url')), '')
        if not observed_url and any(source.get('tool') == 'WebRaptor HTTP collector (httpx)'
                                    for source in f.get('evidence_sources', [])):
            observed_url = http_page
        rows.append((f['check'], observed_url, '<details class="finding" data-group="' + esc(f['group']) + '"><summary><span>' + esc(capitalize_finding_title(f['check'])) +
            '</span>' +
            '</summary><div class="finding-content"><div data-field="sources"><h3>Tool / probe evidence</h3>' +
            render_sources(f.get('evidence_sources', []), compact=True) + '</div><div data-field="evidence"><h3>Evidence / limits</h3>' +
            ('' if any(source.get('raw_output') for source in f.get('evidence_sources', [])) and not any(source.get('tool') == 'WebRaptor HTTP collector (httpx)' for source in f.get('evidence_sources', [])) else
             '<pre>' + esc(json.dumps(f['evidence'], ensure_ascii=False, indent=2)) + '</pre>') + '<p>' + esc(f['note']) +
            '</p><p class="muted">' + esc(f['context']) + '</p></div></div></details>'))
    observations = [item for item in report.get('passive_observations', [])
                    if 'dependency' not in item and not item.get('browser_cookie')
                    and item['title'] != 'Advertised HTTP Methods']
    count = len(checks) + len(observations)
    observed = sum(item['title'] in DIRECT_HTTP_OBSERVATIONS for item in observations)
    count_label = f'{len(checks)} verified, {observed} observed, {len(observations) - observed} need review'
    body = '<section class="finding-group scanner-section" id="findings-summary"><div class="findings-header"><h2>Findings Summary <span class="finding-count" aria-label="' + count_label + '">' + str(count) + '</span></h2>'
    if count:
        body += '<div class="finding-controls" role="group" aria-label="Finding controls"><button type="button" id="expandAll" aria-controls="findings-summary" aria-label="Expand all findings" title="Expand all findings"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m7 8 5-5 5 5M7 16l5 5 5-5M5 12h14"/></svg></button><button type="button" id="collapseAll" aria-controls="findings-summary" aria-label="Collapse all findings" title="Collapse all findings"><svg viewBox="0 0 24 24" aria-hidden="true"><path d="m7 3 5 5 5-5M7 21l5-5 5 5M5 12h14"/></svg></button></div>'
    body += '</div><p class="group-intro">Review the evidence for each finding. Automated results may include false positives.</p>'
    for item in observations:
        title = esc(capitalize_finding_title(item['title']))
        review_badge = (
            '' if item['title'] in DIRECT_HTTP_OBSERVATIONS else ' <span class="chip">Needs Review</span>'
        )
        review = item.get('ai_review')
        review_html = '<h3>AI Review</h3><p>' + esc(review) + '</p>' if review else ''
        if source_review := item.get('source_review'):
            details = ''.join(
                '<dt>' + label + '</dt><dd><code>' + esc(source_review[key]) + '</code></dd>'
                for key, label in (('endpoint', 'Endpoint'), ('parameter', 'Parameter'), ('location', 'Source Location'))
                if source_review.get(key)
            )
            excerpts = ''.join(
                '<h3>' + esc(excerpt['file']) + '</h3><pre class="source-excerpt"><code>' +
                '\n'.join(
                    '<mark>' + esc(f"{line['number']:>4}  {line['text']}") + '</mark>'
                    if line.get('highlight') else esc(f"{line['number']:>4}  {line['text']}")
                    for line in excerpt['lines']
                ) + '</code></pre>'
                for excerpt in source_review.get('excerpts', [])
            )
            rows.append((item['title'], source_review.get('endpoint', ''),
                         '<details class="finding"><summary><span>' + title + review_badge +
                         '</span></summary><div class="finding-content"><div><dl>' + details +
                         '</dl>' + excerpts + '<p>' + esc(item['note']) + '</p><a href="' + esc(item['artifact']) +
                         '">Open redacted source evidence</a></div></div></details>'))
            continue
        if location := item.get('dom_location'):
            dom_details = ''.join(
                '<li><strong>' + label + '</strong> <code>' + esc(location[key]) + '</code></li>'
                for key, label in (('file', 'File'), ('line', 'Line'), ('column', 'Column'),
                                   ('source', 'Source'), ('sink', 'Sink'))
            )
            if location.get('via'):
                dom_details += '<li><strong>Via</strong> <code>' + esc(' → '.join(location['via'])) + '</code></li>'
            rows.append((item['title'], '',
                         '<details class="finding"><summary><span>' + title +
                         review_badge + '</span></summary><div class="finding-content"><div><ul>' +
                         dom_details + '</ul><p>' + esc(item['note']) + '</p><a href="' +
                         esc(item['artifact']) + '">Open JavaScript evidence</a></div></div></details>'))
            continue
        observed_url = (item.get('observed_url') or item.get('endpoint')
                        or item['evidence'].get('Page URL') or item['evidence'].get('Endpoint') or http_page)
        screenshot_html = ''
        if screenshot := item.get('screenshot'):
            artifact = screenshot.get('artifact')
            if artifact in ('verification_page.png', 'evidence/verification/verification_page.png'):
                screenshot_html = (
                    '<figure class="finding-screenshot"><a href="' + esc(artifact) +
                    '" target="_blank" rel="noopener noreferrer"><img src="' + esc(artifact) +
                    '" width="1280" height="900" loading="lazy" decoding="async" alt="' +
                    title + ' webpage screenshot (opens full size)"></a><figcaption><a href="' + esc(artifact) +
                    '" target="_blank" rel="noopener noreferrer">Open webpage screenshot (full size)</a>'
                    ' · Offline capture of the observed response</figcaption></figure>'
                )
            elif screenshot.get('note'):
                screenshot_html = '<p class="muted">' + esc(screenshot['note']) + '</p>'
        locations = item['evidence'].get('HTML locations')
        cookies = item['evidence'].get('Cookies')
        if software := item['evidence'].get('Software matches'):
            evidence_html = '<ul>' + ''.join(
                '<li><strong>' + esc(match['Product']) + ' ' + esc(match['Observed version']) + '</strong> · ' +
                esc(match['Match']) + '<ul>' +
                '<li>Observed by ' + esc(', '.join(match['Sources'])) + '</li>' +
                ''.join('<li>' + esc(match[key]) + '</li>' for key in ('Affected range', 'Conditions') if key in match) +
                ('<li><a href="' + esc(SOFTWARE_REFERENCES[match['Reference']]) +
                 '" target="_blank" rel="noopener noreferrer">' + esc(match['Reference']) + '</a></li>'
                 if match['Reference'] in SOFTWARE_REFERENCES else '') + '</ul></li>'
                for match in software
            ) + '</ul>'
            for mismatch in item['evidence'].get('Version mismatches', []):
                evidence_html += (
                    '<p><strong>Version mismatch</strong> · WhatWeb and HTTP headers reported different versions of ' +
                    esc(mismatch['Product']) + '.</p><ul>' +
                    ''.join('<li>' + esc(version['Version']) + ' · ' + esc(', '.join(version['Sources'])) + '</li>'
                            for version in mismatch['Observed versions']) + '</ul>'
                )
        elif locations:
            response_url = report.get('http_url') or report['target']
            evidence_html = (
                '<p><strong>Observed request URL</strong> <code>' + esc(response_url) + '</code></p>'
                + render_reflection_locations(locations, response_url)
            )
        elif fields := item['evidence'].get('Field paths'):
            evidence_html = (
                '<p><strong>Endpoint</strong> <code>' + esc(item['evidence']['Endpoint']) + '</code></p>'
                '<p><strong>Sensitive field paths</strong></p><ul>' +
                ''.join('<li><code>' + esc(field) + '</code></li>' for field in fields) + '</ul>'
            )
        elif uploads := item['evidence'].get('File fields'):
            evidence_html = '<p><strong>Page URL</strong> <code>' + esc(item['evidence']['Page URL']) + '</code></p>'
            for field in uploads:
                evidence_html += '<ul>' + ''.join(
                    '<li><strong>' + label + '</strong> <code>' + esc(value) + '</code></li>'
                    for label, value in (
                        ('Form Endpoint', field['Form endpoint']),
                        ('File Parameter', field['File parameter']),
                        ('Declared File Types', ', '.join(field['Declared file types']) or 'Not declared'),
                    )
                ) + '</ul>'
        elif item['title'] == 'Object Reference Observed — Authorization Review':
            evidence = item['evidence']
            evidence_html = '<p><strong>Endpoint</strong> <code>' + esc(evidence.get('Endpoint', observed_url)) + '</code></p>'
            evidence_html += '<p><strong>Object references</strong></p><ul>' + ''.join(
                '<li><code>' + esc(reference) + '</code></li>'
                for reference in evidence.get('Object references', [])
            ) + '</ul>'
            if evidence.get('Parameters'):
                evidence_html += '<p><strong>Parameters</strong></p><ul>' + ''.join(
                    '<li><code>' + esc(parameter) + '</code></li>'
                    for parameter in evidence['Parameters']
                ) + '</ul>'
            evidence_html += '<p><strong>Request context</strong> ' + esc(evidence.get('Request context', 'Unavailable')) + '</p>'
        elif item['title'] == 'Workflow Controls Observed — Business Logic Review':
            evidence = item['evidence']
            evidence_html = '<p><strong>Endpoint</strong> <code>' + esc(evidence.get('Endpoint', observed_url)) + '</code></p>'
            if evidence.get('Parameters'):
                evidence_html += '<p><strong>Review parameters</strong></p><ul>' + ''.join(
                    '<li><code>' + esc(parameter) + '</code></li>'
                    for parameter in evidence['Parameters']
                ) + '</ul>'
            for form in evidence.get('Forms', []):
                evidence_html += '<p><strong>Form</strong> <code>' + esc(form.get('Form endpoint', 'Unavailable')) + '</code> · ' + esc(form.get('Method', 'GET')) + '</p><ul>'
                evidence_html += ''.join('<li><code>' + esc(field) + '</code></li>' for field in form.get('Review fields', [])) + '</ul>'
            if evidence.get('Workflow markers'):
                evidence_html += '<p><strong>Workflow markers</strong> ' + esc(', '.join(evidence['Workflow markers'])) + '</p>'
        elif item['title'] in {
            'GraphQL Endpoint Observed — Schema Exposure Review',
            'GraphQL Schema Exposure Observed',
            'GraphQL Error Details Exposed',
            'API Documentation Observed — Authorization Review',
            'API Endpoint Observed — Authorization Review',
        }:
            evidence = item['evidence']
            evidence_html = '<p><strong>Endpoint</strong> <code>' + esc(evidence.get('Endpoint', observed_url)) + '</code></p>'
            if evidence.get('Format'):
                evidence_html += '<p><strong>Format</strong> ' + esc(', '.join(evidence['Format'])) + '</p>'
            if evidence.get('Content type'):
                evidence_html += '<p><strong>Content type</strong> <code>' + esc(evidence['Content type']) + '</code></p>'
            markers = evidence.get('Matched markers') or evidence.get('Schema markers') or evidence.get('Error markers')
            if markers:
                evidence_html += '<p><strong>Observed markers</strong></p><ul>' + ''.join(
                    '<li><code>' + esc(marker) + '</code></li>' for marker in markers
                ) + '</ul>'
            if evidence.get('Request context'):
                evidence_html += '<p><strong>Request context</strong> ' + esc(evidence['Request context']) + '</p>'
        elif item['title'] == 'CSRF Protection Not Observed':
            evidence = item['evidence']
            evidence_html = '<p><strong>Endpoint</strong> <code>' + esc(evidence.get('Endpoint', observed_url)) + '</code></p>'
            evidence_html += '<p><strong>State-changing forms without a recognized token</strong></p><ul>'
            evidence_html += ''.join(
                '<li><strong>' + esc(form.get('Method', 'POST')) + '</strong> <code>' +
                esc(form.get('Form endpoint', 'Unavailable')) + '</code><ul>' +
                '<li>Fields: ' + esc(', '.join(form.get('Field names', [])) or 'none observed') + '</li>' +
                '<li>CSRF token observed: no</li></ul></li>'
                for form in evidence.get('Forms', [])
            ) + '</ul>'
            if evidence.get('Request context'):
                evidence_html += '<p><strong>Request context</strong> ' + esc(evidence['Request context']) + '</p>'
        elif item['title'] == 'Open Redirect Candidate':
            evidence = item['evidence']
            evidence_html = '<p><strong>Endpoint</strong> <code>' + esc(evidence.get('Endpoint', observed_url)) + '</code></p>'
            evidence_html += '<p><strong>Redirect-like parameters</strong></p><ul>' + ''.join(
                '<li><code>' + esc(candidate.get('Parameter', 'Unavailable')) + '</code> · ' +
                esc(candidate.get('Destination', 'external destination')) + ' · host <code>' +
                esc(candidate.get('Destination host', 'Unavailable')) + '</code></li>'
                for candidate in evidence.get('Parameters', [])
            ) + '</ul>'
            if evidence.get('Request context'):
                evidence_html += '<p><strong>Request context</strong> ' + esc(evidence['Request context']) + '</p>'
        elif item['title'] == 'Path Traversal/LFI Candidate':
            evidence = item['evidence']
            evidence_html = '<p><strong>Endpoint</strong> <code>' + esc(evidence.get('Endpoint', observed_url)) + '</code></p>'
            evidence_html += '<p><strong>Path-like parameters</strong></p><ul>' + ''.join(
                '<li><code>' + esc(candidate.get('Parameter', 'Unavailable')) + '</code> · ' +
                esc(candidate.get('Input marker', 'path marker')) + '</li>'
                for candidate in evidence.get('Parameters', [])
            ) + '</ul>'
            if evidence.get('Response indicators'):
                evidence_html += '<p><strong>Response indicators</strong></p><ul>' + ''.join(
                    '<li><code>' + esc(marker) + '</code></li>'
                    for marker in evidence['Response indicators']
                ) + '</ul>'
            if evidence.get('Request context'):
                evidence_html += '<p><strong>Request context</strong> ' + esc(evidence['Request context']) + '</p>'
        elif item['title'] in {'Database error exposed', 'Possible SQL Injection'}:
            evidence = item['evidence']
            evidence_html = ('<p><strong>Endpoint</strong> <code>' + esc(evidence.get('Endpoint', observed_url)) + '</code></p>'
                + ('<p><strong>Parameter(s)</strong></p><ul>' + ''.join(
                    '<li><code>' + esc(parameter) + '</code></li>'
                    for parameter in evidence.get('Parameters', [])) + '</ul>'
                   if evidence.get('Parameters') else '')
                + '<p><strong>Matched database error indicators</strong></p><ul>' + ''.join(
                '<li><code>' + esc(marker) + '</code></li>'
                for marker in evidence.get('Matched response markers', [])
            ) + '</ul>' + ('' if evidence.get('Parameters') else '<p>Parameter attribution is unavailable from the response alone.</p>'))
        elif cookies:
            flag_labels = {
                'Secure': 'Secure missing',
                'HttpOnly': 'HttpOnly missing',
                'SameSite': 'SameSite missing',
                'Valid SameSite': 'SameSite has an unrecognized value',
            }
            evidence_html = '<ul>' + ''.join(
                '<li><code>' + esc(cookie['Cookie name']) + '</code><ul>' +
                ''.join('<li>' + esc(flag_labels.get(flag, flag)) + '</li>' for flag in cookie['Flags to review']) +
                '</ul></li>' for cookie in cookies
            ) + '</ul>'
        else:
            evidence_html = '<pre>' + esc(json.dumps(item['evidence'], ensure_ascii=False, indent=2)) + '</pre>'
        rows.append((
                item['title'], observed_url,
                '<details class="finding"><summary><span>' + title +
                review_badge + '</span></summary><div class="finding-content"><div>' +
                '<p>GET response · HTTP ' + esc(item['http_status']) + '</p>' + evidence_html +
                '<p>' + esc(item['note']) + '</p><a href="' +
                esc(item['artifact']) + '">' + ('Open redacted software evidence' if software else 'Open HTTP evidence') +
                '</a>' + screenshot_html + review_html + '</div></div></details>'
        ))
    anchors = Counter()
    for name, observed_url, markup in sorted(rows, key=lambda row: row[0].casefold()):
        slug = 'finding-' + re.sub(r'[^a-z0-9]+', '-', name.lower()).strip('-')
        anchors[slug] += 1
        anchor = f'{slug}-{anchors[slug]}'
        markup = markup.replace('<details ', f'<details id="{anchor}" ', 1)
        if url := finding_page_url(observed_url):
            markup = markup.replace(
                '<div class="finding-content">',
                '<div class="finding-content"><p><a href="' + esc(url) +
                '" target="_blank" rel="noopener noreferrer">Open location in web app</a></p>', 1)
        body += markup
    if not rows:
        body += '<p class="muted">No findings or observations were recorded. Review the complete check record for coverage and incomplete checks.</p>'
    body += '</section>'
    from lib.scanner_report import detected_platforms, render_scanner_results, render_secret_exposures, robots_txt_url
    scanner_results = report.get('scanner_results', [])
    body = render_scanner_results(scanner_results) + body + render_owasp_coverage(report) + render_secret_exposures(scanner_results)
    if coverage := report.get('dom_js_coverage'):
        body += (
            '<details class="evidence-viewer supporting-files" id="supporting-files">'
            '<summary>Supporting files</summary><div class="evidence-body">'
            '<h3>Saved JavaScript review coverage</h3><ul>'
        )
        body += ''.join('<li><a href="' + esc(entry['artifact']) + '">' + esc(entry['file']) +
                        '</a> · ' + esc(entry['status']) + '</li>' for entry in coverage)
        body += '</ul></div></details>'
    return page('wRaptor Web Application Security Assessment Report', body, report['target'],
                {'Server': report.get('server', 'Not recorded'), 'HTTP response': report.get('http_status'),
                 'CMS / Framework': detected_platforms(scanner_results),
                 'HTTP URL': report.get('http_url') if report.get('http_url') != report['target'] else None,
                 'Robots.txt': robots_txt_url(report['target'], scanner_results),
                 'Checked': report.get('checked_at', 'not recorded'), 'Scope': report.get('scope')})



def redact_tree(value, redact):
    if isinstance(value, str):
        return redact(value)
    if isinstance(value, list):
        return [redact_tree(item, redact) for item in value]
    if isinstance(value, dict):
        return {redact(str(key)): redact_tree(item, redact) for key, item in value.items()}
    return value


def capture_sources(snapshot, folder, redact):
    """Persist the actual collector/probe evidence, excluding unrelated headers."""
    selected = set(SECURITY_HEADERS) | {'content-type', 'content-encoding', 'server',
                                       'access-control-allow-origin', 'access-control-allow-credentials'}
    http = dict(target=snapshot['target'], url=snapshot.get('http_url', snapshot['target']), method='GET',
                redirects_followed=bool(snapshot.get('redirect_chain')), redirect_chain=snapshot.get('redirect_chain', []),
                http_status=snapshot.get('http_status'), server=snapshot.get('server'), error=snapshot.get('error'),
                certificate_validation=snapshot.get('certificate_validation'),
                headers=[(k, v) for k, v in snapshot['headers'] if k.lower() in selected],
                meta_csp=snapshot.get('meta_csp', []), truncated=snapshot.get('truncated'),
                passive_observations=snapshot.get('passive_observations', []))
    tls = {key: snapshot[key] for key in ('target', 'tls13', 'tls13_evidence', 'certificate_names',
           'certificate_not_after', 'certificate_error', 'certificate_chain_validated', 'tls_not_applicable') if key in snapshot}
    for name, data in (('verification_http.json', http), ('verification_tls_probes.json', tls)):
        (folder / name).write_text(json.dumps(redact_tree(data, redact), indent=2), encoding='utf-8')


def attach_sources(finding, snapshot, folder, modules):
    from hashlib import sha256
    finding = dict(finding)
    name = finding['check']
    tls_checks = {'Weak SSL/TLS Ciphers', 'TLSv1.3 Disabled', 'Wildcard SSL Certificates in Use',
                  'SSLv2 Enabled', 'SSLv3 Enabled', 'TLSv1.0 Enabled', 'TLSv1.1 Enabled',
                  'SSL Certificate Using Weak Hashing Algorithm', 'Expired SSL Certificate'}
    is_tls = name in tls_checks
    direct_tls = name in {'TLSv1.3 Disabled', 'Wildcard SSL Certificates in Use'} or (
        name == 'Expired SSL Certificate' and snapshot.get('certificate_chain_validated'))
    if not is_tls:
        primary = dict(tool='WebRaptor HTTP collector (httpx)', artifact='verification_http.json',
                       method='GET of ' + str(snapshot.get('http_url', snapshot['target'])) + '; final HTTP 200 required; duplicate fields preserved. Redirects followed: ' + str(len(snapshot.get('redirect_chain', []))) + '.',
                       status='unavailable' if snapshot.get('error') else 'captured', role='primary')
    elif direct_tls:
        primary = dict(tool='WebRaptor TLS probe (Python ssl)', artifact='verification_tls_probes.json',
                       method='Version-restricted handshake or validated peer-certificate inspection.',
                       status='not applicable' if snapshot.get('tls_not_applicable') else
                       'captured' if (snapshot.get('tls13_evidence') if name == 'TLSv1.3 Disabled' else snapshot.get('certificate_chain_validated')) else 'unavailable', role='primary')
    else:
        primary = dict(tool='sslscan', method='Endpoint-matched protocol, accepted-cipher or leaf-certificate XML.',
                       status='not applicable' if snapshot.get('tls_not_applicable') else
                       'captured' if snapshot.get('tls_xml_valid') else 'unavailable', role='primary')
        if snapshot.get('tls_xml_valid'):
            primary['artifact'] = snapshot.get('cipher_artifact', 'verification_tls.xml')
            if not snapshot.get('cipher_scan_complete'):
                primary['status'] = 'partial'
    sources = [primary]
    if name in {'TLSv1.3 Disabled', 'SSLv2 Enabled', 'SSLv3 Enabled', 'TLSv1.0 Enabled', 'TLSv1.1 Enabled'}:
        if snapshot.get('tls_xml_valid') and primary.get('tool') != 'sslscan':
            sources.append(dict(tool='sslscan', artifact=snapshot.get('cipher_artifact', 'verification_tls.xml'),
                                role='primary', status='captured' if snapshot.get('cipher_scan_complete') else 'partial',
                                method='Endpoint-matched TLS protocol XML; negative results require completed probes.'))
        if snapshot.get('testssl_protocols'):
            sources.append(dict(tool='testssl', artifact=snapshot.get('testssl_cipher_artifact', 'verification_testssl.json'),
                                role='primary', status='captured' if snapshot.get('testssl_cipher_complete') else 'partial',
                                method='Endpoint-matched TLS protocol JSON; negative results require completed probes.'))
    if name == 'Weak SSL/TLS Ciphers' and snapshot.get('testssl_cipher_valid'):
        sources.append(dict(tool='testssl', artifact=snapshot.get('testssl_cipher_artifact', 'verification_testssl.json'), role='primary',
                            status='captured' if snapshot.get('testssl_cipher_complete') else 'partial',
                            method='Endpoint-matched accepted per-suite JSON observations.'))
    for module in modules:
        if module.get('module') not in ({'sslscan', 'testssl'} if is_tls else {'curl'}):
            continue
        for relative in module.get('artifacts', []):
            path = folder / relative
            if (not isinstance(relative, str) or Path(relative).is_absolute() or '..' in Path(relative).parts
                    or not path.is_file() or not path.resolve().is_relative_to(folder.resolve())):
                continue
            if not relative.endswith('_results.txt'):
                continue
            sources.append(dict(tool=module['module'], artifact=relative, status=module['status'],
                role='supplementary scanner output', reused=bool(module.get('reused_from')),
                method=('HEAD · Redirects followed'
                        if module['module'] == 'curl' else 'Scanner output; not independently correlated with this check.'),
                sha256=sha256(path.read_bytes()).hexdigest(),
                raw_output=path.read_text(encoding='utf-8', errors='replace') if is_tls or module['module'] == 'curl' else ''))
    # Embed saved, already-redacted scanner output verbatim, never reconstructed rows.
    raw_sources = []
    for tool in (('sslscan', 'testssl') if name == 'Weak SSL/TLS Ciphers' else ('sslscan',)) if is_tls else ():
        filename = 'verification_tls_stdout.log' if tool == 'sslscan' else 'verification_testssl_stdout.log'
        path = folder / filename
        if path.is_file() and path.resolve().is_relative_to(folder.resolve()):
            output = path.read_text(encoding='utf-8', errors='replace')
            if output.strip():
                raw_sources.append(dict(tool=tool, artifact=filename, role='raw scanner output',
                                        status='captured', method='Saved probe stdout, with configured secrets redacted.',
                                        raw_output=output))
    sources.extend(raw_sources)
    for source in sources:
        artifact = source.get('artifact')
        if artifact and (folder / artifact).is_file():
            source['sha256'] = sha256((folder / artifact).read_bytes()).hexdigest()
    finding['evidence_sources'] = sources
    return finding



def capture_page_screenshot(document, folder):
    """Render the captured HTML without page scripts or network access."""
    try:
        from playwright.sync_api import Error, sync_playwright
    except ImportError:
        return None, 'Install Playwright and Chromium to capture page screenshots.'

    filename = 'verification_page.png'
    try:
        with sync_playwright() as playwright:
            browser = playwright.chromium.launch(timeout=15000)
            try:
                context = browser.new_context(offline=True, java_script_enabled=False,
                                              service_workers='block', viewport={'width': 1280, 'height': 900})
                context.route('**/*', lambda route: route.abort())
                tab = context.new_page()
                policy = "default-src 'none'; style-src 'unsafe-inline'; img-src data:"
                meta = '<meta http-equiv="Content-Security-Policy" content="' + html.escape(policy) + '">'
                tab.set_content(meta + document, wait_until='domcontentloaded', timeout=5000)
                if tab.url != 'about:blank':
                    return None, 'The captured document attempted to navigate.'
                image = tab.screenshot(timeout=5000)
            finally:
                browser.close()
        (folder / filename).write_bytes(image)
    except (Error, OSError):
        return None, 'The offline screenshot could not be captured. Check the Playwright Chromium installation.'
    return filename, ''


def assess_target(target, args, folder, stop, run_command, redact, modules=()):
    """Run fresh verification inside a normal target workflow, including resume."""
    snapshot = collect_http(target, args, stop)
    collect_tls(snapshot, args, folder, stop, run_command, redact, modules)
    collect_testssl_ciphers(snapshot, args, folder, stop, run_command, redact, modules)
    for path in list(folder.glob('verification_tls*')) + list(folder.glob('verification_testssl*')):
        if path.is_file():
            path.write_text(redact(path.read_text(encoding='utf-8', errors='replace')), encoding='utf-8')
    capture_sources(snapshot, folder, redact)
    report = dict(target=target, checked_at=datetime.now(timezone.utc).isoformat(),
                  scope='HTTP findings apply to the final GET URL after at most 10 redirects; TLS findings apply to the original host/port.',
                  http_url=snapshot.get('http_url', target), redirect_chain=snapshot.get('redirect_chain', []),
                  checks=[attach_sources(enrich_finding(check(snapshot)), snapshot, folder, modules) for check in CHECKS],
                  http_status=snapshot.get('http_status'),
                  server=snapshot.get('server', 'Unavailable' if snapshot.get('error') else 'Not recorded'),
                  http_certificate_validation=snapshot.get('certificate_validation'))
    from lib.scanner_report import collect_scanner_results
    if 'passive_observations' in snapshot:
        report['passive_observations'] = [
            dict(item, artifact='verification_http.json') for item in snapshot['passive_observations']
        ]
        if (document := snapshot.get('screenshot_html')) and not stop.is_set():
            artifact, note = capture_page_screenshot(redact(document), folder)
            for item in report['passive_observations']:
                if item['title'] in SCREENSHOT_FINDINGS:
                    item['screenshot'] = {'artifact': artifact, 'note': note}
        model = getattr(args, 'ai_review', None)
        if model and not stop.is_set():
            for item in report['passive_observations']:
                if item['title'] == 'Possible Cross-Site Scripting (XSS)':
                    item['ai_review'] = review_reflection(item, model)
    if getattr(args, 'dom_js', None) and not stop.is_set():
        dom_observations, report['dom_js_coverage'] = saved_dom_observations(args.dom_js, folder, redact)
        report.setdefault('passive_observations', []).extend(dom_observations)
    report['scanner_results'] = collect_scanner_results(modules, folder)
    if evidence := software_review(snapshot, report['scanner_results']):
        artifact = 'verification_software.json'
        (folder / artifact).write_text(json.dumps(redact_tree(evidence, redact), indent=2), encoding='utf-8')
        report.setdefault('passive_observations', []).append(dict(
            title='Outdated and Vulnerable Software', http_status=200, artifact=artifact, evidence=evidence,
            observed_url=finding_page_url(snapshot['http_url']),
            note='Confirm the installed build, vendor backports, and advisory conditions before treating a match as a vulnerability.'))
    report['status'] = ('cancelled' if stop.is_set() else
                        'incomplete' if any(c['status'] == 'unknown' for c in report['checks']) else 'completed')
    report = redact_tree(report, redact)
    (folder / 'verification.json').write_text(json.dumps(report, indent=2), encoding='utf-8')
    (folder / 'report.html').write_text(render_report(report), encoding='utf-8')
    return report
