# CTF recon playbook (category-wise) + when to fall back + how to keep going

Recon is the highest-leverage skill in CTF: most "stuck" states are missing
information, not missing cleverness. This is the map of what to enumerate per
category, WHEN to drop back into recon instead of parking, and HOW to keep
escalating so you never give up on a shallow attempt.

## THE WHEN: a wall is a recon problem until proven otherwise
Fall back to recon (do NOT park, do NOT ask for a hint) whenever:
- A gate needs a value you do not have (a URL, a host, a filename, a param, a
  username, a port). An UNKNOWN STRING is almost always discoverable, not secret.
- You have tried the "obvious" solve and it failed. The obvious path failing usually
  means you have not yet found the real entry point.
- Brute force over a SMALL space came up empty. Widen the space (better wordlist,
  new naming scheme) before concluding it is unguessable.
- The challenge says "not disclosed" / "not found" / "access denied". That is a
  prompt to enumerate harder, not a dead end.
- You are about to ask for a PAID hint whose payload would be an arbitrary value
  (a hostname, a path, a token name). If a hint would just hand you a string, that
  string is a recon target; exhaust recon first. Example: an SSRF allowlist host
  usually follows `{theme}-core.internal` naming, findable by
  `python3 scripts/recon-gen.py internal-hosts --theme chimera` without spending the hint.

## THE HOW: the escalation ladder (climb it before you park)
For any category, iterate through rungs; each rung is a NEW thing to try:
1. **Passive**: read everything you already have: challenge text, every file,
   response headers, HTML comments, JS, cookies, error messages, metadata.
2. **Active-shallow**: the standard enumeration for the category (below).
3. **Active-deep**: bigger wordlists, more permutations, second-order inputs,
   chained endpoints, alternate encodings/schemes.
4. **Lateral**: question an assumption: different protocol, different port, a param
   you have not fuzzed, a version bump (`/v1` to `/v2`), a scheme swap (`http` to
   `gopher` to `file`), an auth context you have not tried.
5. **Creative**: parser differentials, race conditions, unicode/normalization tricks,
   timing/oracle side channels, out-of-band (DNS) exfil.
Only after climbing all five for the relevant category is "park with next_idea" honest.
Record the rung you reached so the next run resumes higher.

## Wordlist selection guide
| Task                  | Wordlist                                                         |
|-----------------------|------------------------------------------------------------------|
| Directory/file brute  | `/opt/SecLists/Discovery/Web-Content/raft-medium-directories.txt`|
| Smaller dir brute     | `/opt/SecLists/Discovery/Web-Content/common.txt`                 |
| File extensions       | `/opt/SecLists/Discovery/Web-Content/raft-medium-files.txt`      |
| API endpoint brute    | `/opt/SecLists/Discovery/Web-Content/api/api-endpoints.txt`      |
| Parameter names       | `/opt/SecLists/Discovery/Web-Content/burp-parameter-names.txt`   |
| Subdomain / vhost     | `/opt/SecLists/Discovery/DNS/subdomains-top1million-5000.txt`    |
| Bigger subdomain list | `/opt/SecLists/Discovery/DNS/subdomains-top1million-20000.txt`   |
| Usernames             | `/opt/SecLists/Usernames/Names/names.txt`                        |
| Passwords (online)    | `/opt/SecLists/Passwords/Common-Credentials/10k-most-common.txt` |
| LFI paths             | `/opt/SecLists/Fuzzing/LFI/LFI-Jhaddix.txt`                     |
When no SecLists wordlist fits, generate one with `recon-gen.py` (see reference below).

## Category checklists (Active-shallow to Active-deep)
Pull category prior art:
`prior-art-query.py --corpus ~/.parvsec/prior-art/ctf-writeups --category <cat> --keyword "<idea>"`

### web
```bash
# --- Passive (read first) ---
curl -sSD - http://TARGET/ -o /dev/null | grep -iE 'set-cookie|server|x-powered|x-flag|location'
curl -s http://TARGET/robots.txt; curl -s http://TARGET/sitemap.xml
curl -s http://TARGET/ | grep -oP '<!--.*?-->'   # HTML comments hide paths/creds
# --- Directory/file brute ---
# Gotcha: ffuf default hides 403s. Always -mc all -fc 404. Add -fs <size> to filter error pages.
ffuf -u http://TARGET/FUZZ -w /opt/SecLists/Discovery/Web-Content/raft-medium-directories.txt -mc all -fc 404 -t 50
ffuf -u http://TARGET/FUZZ -w /opt/SecLists/Discovery/Web-Content/common.txt -mc all -fc 404  # faster
ffuf -u http://TARGET/FUZZ -w /opt/SecLists/Discovery/Web-Content/raft-medium-files.txt -mc all -fc 404 -e .php,.bak,.txt,.old,.zip,.sql
# --- Source disclosure via recon-gen ---
python3 scripts/recon-gen.py source-paths --lang any > /tmp/source-paths.txt
ffuf -u http://TARGET/FUZZ -w /tmp/source-paths.txt -mc all -fc 404
# --- Git dump (if /.git/config returns 200) ---
curl -s http://TARGET/.git/config && git-dumper http://TARGET/.git/ /tmp/git-dump
# --- Vhost discovery ---
# Gotcha: filter by response size (-fs), not status code. Measure default page first.
DEFAULT_SIZE=$(curl -s http://TARGET/ | wc -c | tr -d ' ')
ffuf -u http://TARGET -H "Host: FUZZ.TARGET" -w /opt/SecLists/Discovery/DNS/subdomains-top1million-5000.txt -fs "$DEFAULT_SIZE"
# --- Parameter mining ---
DEFAULT_SIZE=$(curl -s "http://TARGET/endpoint" | wc -c | tr -d ' ')
ffuf -u "http://TARGET/endpoint?FUZZ=test" -w /opt/SecLists/Discovery/Web-Content/burp-parameter-names.txt -fs "$DEFAULT_SIZE"
# Or use recon-gen's param list:
python3 scripts/recon-gen.py params > /tmp/params.txt
ffuf -u "http://TARGET/endpoint?FUZZ=test" -w /tmp/params.txt -fs "$DEFAULT_SIZE"
# --- Web paths (recon-gen built-in common endpoints) ---
python3 scripts/recon-gen.py web-paths > /tmp/web-paths.txt
ffuf -u http://TARGET/FUZZ -w /tmp/web-paths.txt -mc all -fc 404
# --- API version sweep (bypass authz via older/internal version) ---
python3 scripts/recon-gen.py api-versions --base /api > /tmp/api-vers.txt
ffuf -u "http://TARGET/FUZZ" -w /tmp/api-vers.txt -mc all -fc 404
# --- JS endpoint extraction ---
curl -s http://TARGET/ | grep -oP 'src="[^"]*\.js"' | sed 's/src="//;s/"//' | while read js; do
  curl -s "http://TARGET$js"; done > /tmp/all-js.txt
python3 scripts/recon-gen.py js-endpoints --file /tmp/all-js.txt
# --- GraphQL introspection ---
curl -s -X POST http://TARGET/graphql -H "Content-Type: application/json" \
  -d '{"query":"{ __schema { types { name fields { name } } } }"}' | jq '.data.__schema.types[] | select(.name | startswith("__") | not)'
curl -s "http://TARGET/graphql?query={__schema{types{name}}}" | jq .  # try GET if POST blocked
# --- SSRF internal host guessing ---
python3 scripts/recon-gen.py internal-hosts --theme chimera > /tmp/ssrf-targets.txt
while read url; do
  resp=$(curl -s "http://TARGET/fetch?url=$url" -o /dev/null -w '%{http_code}:%{size_download}')
  echo "[$resp] $url"
done < /tmp/ssrf-targets.txt
python3 scripts/recon-gen.py internal-hosts --theme chimera --schemes http,gopher > /tmp/ssrf-all.txt
# --- Swagger / OpenAPI ---
for p in openapi.json swagger.json api-docs swagger-ui swagger-ui.html docs/api; do
  code=$(curl -s -o /dev/null -w '%{http_code}' "http://TARGET/$p"); [ "$code" != "404" ] && echo "[${code}] /$p"
done
# --- JWT inspection ---
echo "$JWT" | cut -d. -f1 | base64 -d 2>/dev/null | jq .alg  # alg:none is classic CTF
echo "$JWT" | cut -d. -f2 | base64 -d 2>/dev/null | jq .     # payload/claims
```

### pwn
```bash
# Binary triage (run all three immediately)
file ./challenge; checksec --file=./challenge
strings ./challenge | grep -iE 'flag|ctf|password|secret|win|shell|/bin'
# checksec reading: NX off=shellcode; no PIE=fixed addrs; no canary=BOF; partial RELRO=GOT write
# Symbol table (look for win/flag/shell functions)
nm ./challenge 2>/dev/null | grep -iE 'win|flag|shell|secret|backdoor'
readelf -s ./challenge 2>/dev/null | grep -iE 'win|flag|shell|secret'
# Dangerous libc imports
objdump -T ./challenge 2>/dev/null | grep -E 'printf|gets|scanf|strcpy|system|exec'
# Format string offset finder
for i in $(seq 1 20); do
  echo "AAAA%${i}\$x" | nc TARGET PORT 2>/dev/null | grep -q '41414141' && echo "Offset: $i" && break
done
# Libc ID: after leaking a libc address, search https://libc.rip/ or libc-database
# ROP gadget survey
ROPgadget --binary ./challenge | grep -E 'pop rdi|pop rsi|ret$|syscall'
ropper --file ./challenge --search "pop rdi"
```

### crypto
```bash
# Quick RSA recon: factor small n via factordb
curl -s "http://factordb.com/api?query=$N" | jq '.factors'
# Identify RSA weakness from parameters
python3 -c "
n=$N; e=$E
print(f'n bits: {n.bit_length()}, e: {e}')
if e == 3: print('ALERT: small e, check Hastad / cube-root')
if e == 65537: print('Standard e, check factordb / shared modulus / Wiener')
if n.bit_length() < 512: print('ALERT: small n, factorable')
"
# RsaCtfTool quick try (attempts many attacks automatically)
python3 RsaCtfTool.py -n $N -e $E --uncipher $C
python3 RsaCtfTool.py --publickey pub.pem --uncipherfile cipher.txt  # from key file
```

### reverse
```bash
# Quick wins sequence (run in order; stop when you find the flag)
file ./challenge
strings ./challenge | grep -iE 'flag|ctf\{|password|key|secret'
strings -el ./challenge | grep -iE 'flag|ctf'   # wide strings (Windows binaries)
ltrace ./challenge <<< "test" 2>&1 | grep -iE 'strcmp|strncmp|memcmp|flag'
strace ./challenge <<< "test" 2>&1 | grep -iE 'open\|read\|write\|flag'
# Radare2 quick analysis
r2 -AAA ./challenge -c 'afl' -q                  # list all functions
r2 -AAA ./challenge -c 'afl~win\|flag\|check' -q # find interesting functions
r2 -AAA ./challenge -c 's main; pdf' -q           # disassemble main
r2 -AAA ./challenge -c 'izz~flag\|ctf\|key' -q   # all strings incl. data section
# Packer detection + UPX unpack
r2 ./challenge -c 'iH' -q | grep -i entropy
upx -d ./challenge -o ./challenge_unpacked 2>/dev/null && echo "UPX unpacked"
```

### forensics
```bash
# File ID + metadata + embedded files
file ./evidence.*; exiftool ./evidence.*
binwalk ./evidence.bin; binwalk -e ./evidence.bin  # extract to _evidence.bin.extracted/
binwalk -R '\x50\x4b\x03\x04' ./evidence.png      # ZIP magic inside image
xxd ./evidence.bin | head -5; xxd ./evidence.bin | tail -5
# PCAP analysis
tshark -r capture.pcap -qz io,phs                          # protocol hierarchy
tshark -r capture.pcap -qz follow,tcp,ascii,0               # first TCP stream
tshark -r capture.pcap --export-objects http,/tmp/http-obj/  # HTTP objects
tshark -r capture.pcap -Y dns -T fields -e dns.qry.name | sort -u  # DNS exfil
tshark -r capture.pcap -Y 'http.request' -T fields -e http.request.method -e http.request.uri
# Stego survey
zsteg ./image.png -a                    # LSB stego for PNG/BMP
steghide extract -sf ./image.jpg -p ""  # empty password for JPEG
exiftool ./image.jpg | grep -i comment  # EXIF comment field
# Memory forensics
volatility -f memdump.raw imageinfo
volatility -f memdump.raw --profile=Win7SP1x64 pslist
volatility -f memdump.raw --profile=Win7SP1x64 filescan | grep -iE 'flag|secret|password'
volatility -f memdump.raw --profile=Win7SP1x64 cmdscan
```

### osint
```bash
# Certificate transparency (subdomains from issued certs)
curl -s "https://crt.sh/?q=%25.TARGET.com&output=json" | jq -r '.[].name_value' | sort -u
# Wayback Machine (old pages, endpoints, leaked paths)
curl -s "https://web.archive.org/cdx/search/cdx?url=TARGET.com/*&output=text&fl=original&collapse=urlkey" | sort -u | head -50
# EXIF geolocation
exiftool -c "%.6f" -gpslatitude -gpslongitude ./photo.jpg
# DNS records (TXT often holds SPF with internal IPs)
dig TARGET.com ANY +short; dig TARGET.com TXT +short
whois TARGET.com | grep -iE 'registrant|admin|email|name.server'
```

### network
```bash
# Port scan with service detection
nmap -sV -sC -p- TARGET                  # full range + scripts
nmap -sV -p 1-10000 TARGET               # faster: top 10k
nmap -sU --top-ports 50 TARGET            # UDP (SNMP/TFTP/DNS)
nc -nv TARGET PORT </dev/null             # banner grab
# Service-specific enum
smbclient -L //TARGET -N                  # SMB shares, null session
snmpwalk -v2c -c public TARGET            # SNMP walk
dig @TARGET TARGET.com AXFR              # DNS zone transfer
showmount -e TARGET                       # NFS exports
```

### cloud
```bash
# AWS metadata (SSRF target or from compromised instance)
curl -s http://169.254.169.254/latest/meta-data/
curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/
curl -s http://169.254.169.254/latest/meta-data/iam/security-credentials/ROLE_NAME
# GCP metadata (requires header)
curl -s -H "Metadata-Flavor: Google" http://metadata.google.internal/computeMetadata/v1/instance/service-accounts/default/token
# Azure metadata
curl -s -H "Metadata: true" "http://169.254.169.254/metadata/instance?api-version=2021-02-01" | jq .
# S3 bucket enum
aws s3 ls s3://BUCKET --no-sign-request 2>/dev/null
curl -s "https://BUCKET.s3.amazonaws.com/" | head -20
```

### mobile
```bash
apktool d app.apk -o /tmp/apk-decompiled; jadx -d /tmp/jadx-out app.apk
grep -rn 'api_key\|secret\|password\|token\|flag\|ctf{' /tmp/jadx-out/
grep -rn 'http://\|https://' /tmp/jadx-out/ | grep -v 'schemas.android.com'
grep -E 'exported="true"|android:scheme|android:host' /tmp/apk-decompiled/AndroidManifest.xml
find /tmp/apk-decompiled -name '*.db' -o -name '*.sqlite'
```

### misc / jail
**Python jail** (send these as input to the jail, not as local commands):
```python
print(dir(__builtins__))                                    # available builtins
print(''.__class__.__mro__[1].__subclasses__())             # subclass walk for escape
[x for x in ''.__class__.__mro__[1].__subclasses__() if 'wrap' in str(x)]  # find os._wrap_close
import string; [c for c in string.printable if c not in BLOCKED]  # which chars are allowed
```
**Bash restricted shell**:
```bash
echo $SHELL; echo $0; echo $SHELLOPTS | tr ':' '\n' | grep restricted
compgen -c | sort | head -50              # available commands
echo $PATH; find / -writable -type d 2>/dev/null | head -20
# Escapes: vi (:!sh), awk 'BEGIN{system("/bin/sh")}', find . -exec /bin/sh \;
```

## recon-gen.py reference
Output is one target per line; pipe into `ffuf -w -`, `curl`, or a while-read loop.
```bash
python3 scripts/recon-gen.py internal-hosts --theme "project chimera"
python3 scripts/recon-gen.py internal-hosts --theme vault --roles vault,secrets,kms --tlds internal,corp
python3 scripts/recon-gen.py internal-hosts --theme app --schemes http,gopher
curl -s http://TARGET/static/js/main.js | python3 scripts/recon-gen.py js-endpoints -
python3 scripts/recon-gen.py js-endpoints --file /tmp/bundle.js
python3 scripts/recon-gen.py source-paths --lang py   # Python stack
python3 scripts/recon-gen.py source-paths --lang js   # Node/JS stack
python3 scripts/recon-gen.py source-paths             # both (default)
python3 scripts/recon-gen.py web-paths                # common endpoints
python3 scripts/recon-gen.py params                   # param names for ?FUZZ=test
python3 scripts/recon-gen.py api-versions --base /api/users
```

## Recon output parsing
```bash
# ffuf JSON output to readable list
ffuf ... -o /tmp/ffuf.json -of json
jq -r '.results[] | "\(.status) \(.length) \(.url)"' /tmp/ffuf.json
# nmap XML to port list
nmap -oX /tmp/nmap.xml TARGET
grep 'state="open"' /tmp/nmap.xml | grep -oP 'portid="\K[^"]+' | sort -n
# curl response triage (status + size + redirect)
curl -sSD - http://TARGET/path -o /dev/null | grep -iE 'HTTP/|location:|content-length:'
# Extract emails/usernames from any dump
grep -oP '[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}' /tmp/dump.txt | sort -u
# Recursively grep JSON responses for flags
echo "$RESPONSE" | jq -r '.. | strings' 2>/dev/null | grep -iE 'flag|ctf\{|secret'
```

## Discipline
Diagnose category first, then climb the ladder. Every rung is a fresh attempt, so
"keep trying new things" is structural, not willpower. Do not park a challenge that
still has un-climbed recon rungs. When you learn a recon fact worth reusing (a naming
scheme, a discovery path), record it with `ctf-learn record-lesson --category recon`.
