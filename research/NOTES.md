# Source review notes

Repositories were shallow-cloned into `research/` (except where noted) and read
directly.  This file records what was actually inspected and which technique was
re-implemented in KaizerScan.  Payloads and heuristics are reimplemented, not
copied wholesale; licence and attribution stay with the originals.

## Legend

- **reviewed** = source files opened and read
- **sampled** = structural read of multiple files, not every line
- **docs only** = no usable source in the repository

## Core engines

### sqlmap (`research/sqlmap`) - reviewed
- `data/xml/payloads/{boolean_blind,error_based,time_blind,union_query,stacked_queries}.xml`
- `data/xml/errors.xml` (DBMS error regexes: `SQL syntax.*?MySQL`,
  `Unclosed quotation mark`, `\bORA-\d{5}`, `SQLSTATE`, SQLite `sql syntax error:.*?\(at pos \d+\)`)
- `tamper/space2comment.py`, `charencode.py`, `apostrophemask.py`, `base64encode.py`
- Techniques adopted: boolean true/false pair comparison, DBMS-specific time
  delays (`SLEEP`, `WAITFOR DELAY`, `pg_sleep`, `randomblob`), error signatures
  per DBMS, SQL comment/case/encoder tampers.

### nikto (`research/nikto`) - sampled
- `program/databases/db_tests` (test tuple format: id, refs, tuning, path,
  method, match rule such as `CODE:200&&BODY:admin`)
- `program/plugins/nikto_headers.plugin`, `nikto_cookies.plugin`,
  `nikto_auth.plugin`, `nikto_paths.plugin`, `nikto_put_del_test.plugin`,
  `nikto_favicon.plugin`, `nikto_outdated.plugin`
- Techniques adopted: match rules combining status + body, HSTS `max-age=0`
  check, BREACH via Content-Encoding, ETag inode leak, TRACE/PUT/DELETE tests,
  admin/default path database, cookie flag analysis.

### nuclei (`research/nuclei`) - sampled
- `pkg/operators/matchers/matchers.go`: matcher types `status`, `size`,
  `word`, `regex`, `binary`, `dsl`; `part` (body/header/raw), `negative`,
  `condition: and|or`.
- `pkg/operators/extractors/*`: regex/kval/json/xpath extraction.
- `pkg/protocols/http/*`: raw requests, redirect handling, payload/attack modes.
- DSL core (`research/dsl`): expression functions for status/body/header,
  contains, regex, base64, md5, rand, length, compare_versions.
- Techniques adopted: typed matcher model, `and/or` conditions, negative
  matching, status+size+word+regex combination, built-in DSL-style predicates.

### wafw00f (`research/wafw00f`) - reviewed
- `wafw00f/main.py` matcher API: `matchHeader`, `matchCookie`, `matchStatus`,
  `matchReason`, `matchContent`; `attack=True` compares the attack response.
- Plugins read: `cloudflare.py`, `awswaf.py`, `sucuri.py`, `wordfence.py`,
  `modsecurity.py` (+ plugin inventory of 173 fingerprints)
- Techniques adopted: pre-scan passive fingerprint, active probe comparison,
  403/406/429 + reason-phrase checks, body signatures, cookie names.
  Signature table includes Cloudflare, AWS ELB/WAF, Sucuri, Wordfence,
  ModSecurity, Imperva, F5, Akamai, Fastly, CloudFront, Barracuda, FortiWeb,
  Citrix, Wallarm, Radware, Azure Front Door.

### XSStrike (`research/xsstrike`) - reviewed
- `core/generator.py`, `core/htmlParser.py`, `core/jsContexter.py`,
  `core/filterChecker.py`, `core/dom.py`, `plugins/retireJs.py`
- Techniques adopted: reflection context classification
  (HTML/attribute/script/comment), character-filter probe, context-specific
  payload selection, DOM sink/source static scan (`innerHTML`,
  `document.write`, `eval`, `location.hash`), retired-JS version checks.

### dalfox (`research/dalfox`) - sampled
- `src/` payload/canary and DOM analysis code; Go build, not a Python package.
- Techniques adopted: unique canary token per injection, verification request
  that removes the payload (reflection must disappear), DOM verification.

### tplmap (`research/tplmap`) - reviewed
- `plugins/engines/{jinja2,mako,twig,freemarker,smarty,erb,velocity,nunjucks,
  tornado,ejs,pug,dust,marko,dot,slim}.py`
- Techniques adopted: per-engine arithmetic render test with expected product,
  engine-specific wrappers (`{{ }}`, `${ }`, `<%= %>`, `{ }`, `#{ }`), multiple
  closure levels for attribute/script contexts, blind time-based fallback.

### SSRFmap (`research/ssrfmap`) - reviewed
- `core/utils.py` wrappers: `http://ip:port/data`, `https://`, `file://`,
  `gopher://ip:port/_data`, `dict://`, UNC `\\ip\data`.
- `modules/aws.py` metadata paths, `modules/docker.py` (`/containers/json` on
  2375), plus consul, digitalocean, gce, kubernetes modules.
- Techniques adopted: wrapper generation, cloud metadata path table, service
  discovery through the injected parameter, differential response comparison.

### commix (`research/commix`) - sampled
- `src/core/controller/checks.py`, `proof.py`, `injector.py`,
  `src/utils/settings.py` payload tables.
- Techniques adopted: separator matrix (`;`, `|`, `||`, `&`, `&&`, `$()`,
  backticks, `%0a`), Unix `sleep` / Windows `ping -n` time proof, output
  marker (`echo`/`printf`) proof, OS detection.

### testssl.sh (`research/testssl`) - sampled
- `testssl.sh`: `run_protocols`, `run_server_defaults`, `tls_sockets`,
  `run_heartbleed`, `run_ccs_injection`, `run_ticketbleed`, `run_poodle`,
  `run_freak`, `run_logjam`, `run_drown`, `run_beast`, `run_robot`
- Techniques adopted: protocol enablement matrix (SSLv3/TLS1.0/1.1 rejected),
  certificate expiry/SAN/hostname checks, weak-cipher detection (RC4/3DES/
  EXPORT/NULL), HSTS check.  Heartbleed/CCS/etc. are flagged as manual.

### hydra (`research/hydra`) - sampled
- `hydra-http.c`, `hydra-http-form.c`, `hydra-ftp.c`, `hydra-ssh.c`,
  `hydra-mysql.c`, `hydra-postgres.c`, `hydra-redis.c`, `hydra-mongodb.c`,
  `hydra-smb.c`, `hydra-rdp.c` (+ 50 modules)
- Techniques adopted: bounded credential attempts, per-protocol success
  predicate, HTTP form success by redirect/deny-string, service default creds.
  Rate-limited, small built-in list, stop on first hit.

### Arjun (`research/arjun`) - reviewed
- `arjun/core/anomaly.py`: factor model comparing code, headers, redirect,
  body, line count, plaintext, param/value reflection.
- Techniques adopted: parameter discovery by comparing baseline vs. added
  parameter across status, headers, redirect, body length, line count.

### Corsy (`research/corsy`) - reviewed
- `corsy.py`: origin reflection tests and `Access-Control-Allow-Credentials`.
- Techniques adopted: reflected-origin + credentials = high; wildcard with
  credentials impossible; null origin; subdomain-prefix bypass.

### jwt_tool (`research/jwt_tool`) - sampled
- `jwt_tool.py`: `alg:none`, `kid` injection, `jku`/`x5u` JWKS injection,
  weak-key cracking.
- Techniques adopted: decode JWT, detect `alg:none` acceptance, weak HS256
  secret list, `kid` path traversal probe (manual confirmation required).

## Topic-index projects (GitHub `vulnerability-scanner`)

| Repo | What it is | Review depth | What was taken |
|---|---|---|---|
| projectdiscovery/nuclei | Go template scanner | source sampled (matcher/DSL) | matcher model |
| future-architect/vuls | host/package CVE scanner | docs only | scope: not a web scanner |
| chaitin/xray | closed binary + POC YAML | docs only | passive/active split idea |
| google/osv-scanner | dependency/SBOM scanner | docs only | out of scope (no web target) |
| OWASP/Nettacker | Python framework | docs only | module registry design |
| commix | command injection | source sampled | time/output proof |
| zan8in/afrog | Go POC scanner | docs only | POC metadata (id/info/rule) |
| Raccoon | recon suite | docs only | phase ordering |
| nmap-vulners | NSE + Vulners API | docs only | CPE -> CVE idea (needs API) |
| fuxploider | upload scanner | docs only | upload check marked manual |
| crawlergo | headless crawler | docs only | JS endpoint extraction |
| rapidscan | multi-tool wrapper | docs only | avoided: wrapper-only design |
| DH-HackBar | Android pentest app | **repo has no source** (README + APK release) | documented feature list: DIOS SQLi queries, encoders, admin finder, header tamper |

## Explicit non-goals / manual-only

No automated DoS, no exploit chain execution without operator approval, no
credential spraying beyond a tiny bounded list, no destructive writes.  The
coverage matrix in `kaizerscan/core/coverage.py` marks these as `manual`.
