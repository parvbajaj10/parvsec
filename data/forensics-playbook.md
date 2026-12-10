# Digital forensics playbook (PCAP / memory / disk / logs / windows / linux / hardware)

For "here is a capture/dump/image, find what happened / recover the flag." Identify
the artifact type, run the right tool, follow the evidence. Complements stego-misc playbook.
`prior-art-query.py --corpus ~/.parvsec/prior-art/ctf-writeups --category forensics --keyword "<pcap|volatility|registry>"`.

## Triage decision tree

```bash
python3 {plugin_root}/scripts/ensure-tool.py binwalk exiftool foremost tshark volatility3 sleuthkit
file *; binwalk *; exiftool *; xxd * | head
```

| Extension / magic | Type | Section |
|---|---|---|
| `.pcap/.pcapng` | Network | [Network](#network-forensics-pcap) |
| `.raw/.mem/.vmem/.dmp/.lime` | Memory | [Memory](#memory-forensics-volatility-3) |
| `.dd/.img/.E01/.vmdk/.ova` | Disk/VM | [Disk](#disk-forensics) |
| `.evtx` / SAM/SYSTEM/NTUSER.DAT | Windows artifacts | [Windows](#windows-forensics) |
| `.log/.json` / auth.log / .bash_history | Logs/Linux | [Linux](#linux-forensics) |
| Docker tar / `.git` directory | Container/Git | [Linux](#linux-forensics) |
| USB/HID/Bluetooth PCAP | Peripheral | [Hardware](#hardware-and-peripheral-captures) |
| Image/audio/video/PDF | Stego carrier | stego-misc playbook |

Ref: `{external_skills}/ctf-forensics/SKILL.md`

---

## Network forensics (PCAP)

### Overview + export
```bash
tshark -qz io,phs -r cap.pcap             # protocol hierarchy
tshark -z follow,tcp,ascii,0 -r cap.pcap   # follow first TCP stream
tshark --export-objects http,/tmp/obj -r cap.pcap  # export HTTP objects
tshark -r cap.pcap -A | grep -iE "password|flag|authorization|base64"
```

### DNS tunneling
Long base32/hex subdomain labels = exfiltration. Concat subdomain parts, decode:
```python
from scapy.all import rdpcap, DNSQR
packets = rdpcap('cap.pcap')
labels = [p[DNSQR].qname.decode().rstrip('.').split('.')[0] for p in packets if p.haslayer(DNSQR)]
import base64; print(base64.b32decode(''.join(labels).upper()))
```
**dnscat2**: hex/base32 labels with 9-byte header; strip header, dedup retransmissions, reassemble.
**DNS trailing bytes**: extra `0x30`/`0x31` after question structure encode binary bits (one bit per packet).

### ICMP data exfil
`tshark -r cap.pcap -Y "icmp" -T fields -e data.data`. Variants: payload byte rotation,
echo length encoding, ping time-delay covert channel (inter-packet timing = bits).

### USB/HID in PCAP
Keyboard: 8-byte reports, byte 0=modifiers, byte 2=keycode. Mouse: accumulate dx/dy, render.
See [Hardware](#hardware-and-peripheral-captures). Ref: `{external_skills}/ctf-forensics/peripheral-capture.md`

### TLS decryption
1. **SSLKEYLOGFILE provided**: Wireshark -> Edit -> Preferences -> Protocols -> TLS -> Pre-Master-Secret log filename
2. **RSA private key provided**: TLS -> RSA keys list. Only works with RSA key exchange, NOT ECDHE/DHE
3. **Weak RSA in certificate**: extract cert, factor modulus, generate private key:
```bash
tshark -r cap.pcap -Y "tls.handshake.type==11" -T fields -e tls.handshake.certificate | head -1
# Factor weak modulus via factordb.com or yafu
python rsatool.py -p <p> -q <q> -e 65537 -o server.key
# Add to Wireshark: Edit -> Preferences -> TLS -> RSA keys list
```
4. **Master key from coredump**: search coredump for session ID (from Wireshark handshake),
   read 48 bytes before it as master key. Write as `CLIENT_RANDOM <random_hex> <master_hex>`.

Ref: `{external_skills}/ctf-forensics/network.md`

### Covert channels

| Channel | Signal | Decode |
|---|---|---|
| Packet interval timing | Two distinct inter-packet delays | Threshold to binary |
| TCP flag covert | 6 flags = 0-63 | Map to base64 alphabet |
| DNS last-byte / trailing bytes | Last char or `0x30`/`0x31` after question | Concat / binary stream |
| Brotli bomb seam | Discontinuity in repeating blocks | Decompress seam region |

### NTLMv2 from PCAP
Extract from NTLMSSP_AUTH packet in Wireshark: server challenge (from NTLMSSP_CHALLENGE),
NTProofStr (first 16 bytes of NtChallengeResponse), and remaining blob. Brute-force:
```python
import hashlib, hmac
from Crypto.Hash import MD4

def try_password(password, username, domain, server_challenge, blob, expected_proof):
    nt_hash = MD4.new(password.encode('utf-16-le')).digest()
    identity = (username.upper() + domain).encode('utf-16-le')
    ntlmv2_hash = hmac.new(nt_hash, identity, hashlib.md5).digest()
    proof = hmac.new(ntlmv2_hash, server_challenge + blob, hashlib.md5).digest()
    return proof == expected_proof
```

### Other network
- **SMB3 decryption**: session key from NTLM auth. Ref: `{external_skills}/ctf-forensics/network.md`
- **Timeroasting**: NTP + machine RIDs -> HMAC-MD5 hashes. `hashcat -m 31300`
- **SMB RID recycling**: LSARPC `LsaLookupSids` with incrementing RIDs
- **RADIUS shared secret cracking**: brute-force from Access-Request/Accept
- **WPA/WEP**: `aircrack-ng -w wordlist capture.pcap`
- **PCAP repair**: `pcapfix -d corrupted.pcap`
- **TFTP netascii fix**: `data.replace(b'\r\n', b'\n').replace(b'\r\x00', b'\r')`
- **HTTP exfil**: `tshark --export-objects http,/tmp/obj` for uploaded files
- **Split archive**: same-sized HTTP files with hash names; order by timestamp, concat

Ref: `{external_skills}/ctf-forensics/network-advanced.md`

---

## Memory forensics (Volatility 3)

```bash
python3 {plugin_root}/scripts/ensure-tool.py volatility3
vol -f dump.raw windows.info               # OS info (auto-detects profile)
vol -f dump.raw windows.pslist             # process list
vol -f dump.raw windows.pstree             # process tree
vol -f dump.raw windows.cmdline            # command lines (FLAG often here)
vol -f dump.raw windows.filescan | grep -i flag
vol -f dump.raw windows.dumpfiles --virtaddr <addr>
vol -f dump.raw windows.netscan            # network connections
vol -f dump.raw windows.hashdump           # password hashes
vol -f dump.raw windows.malfind            # injected code
vol -f dump.raw windows.registry.printkey -K "Software\\Microsoft\\Windows\\CurrentVersion\\Run"
vol -f dump.raw windows.memmap --dump --pid <PID>   # dump process -> strings it
```

Linux: `linux.pslist`, `linux.bash`, `linux.pstree`.

**Where the flag hides in memory** (check in this order):
1. `cmdline` of a process (most common)
2. Dumped file from `filescan` + `dumpfiles`
3. Clipboard content (Volatility 2 `clipboard` plugin)
4. Notepad/process memory: `memmap --dump --pid <PID>` then `strings | grep flag`
5. Registry key values
6. Browser history URLs in memory
7. Network connection destination (C2 URL from `netscan`)
8. MFT records (`mftscan`) for timestamps and filenames

**VMware snapshot to memory dump**:
```bash
vmss2core -W path/to/snapshot.vmss path/to/snapshot.vmem
# Output: memory.dmp (analyzable with Volatility)
```

**Ransomware key recovery via MFT**: if original files deleted, MFT preserves mtime.
Seed-based encryption: recover mtime -> derive PRNG key.

**When Volatility fails**: open raw dump in GIMP as raw RGB data at monitor width (~1920).
Scroll through file offset while adjusting width. Framebuffer screenshots of user's desktop
become visible when width matches the original stride.

**Coredump analysis**:
```bash
gdb -c core.dump
(gdb) info registers; x/100x $rsp; find 0x0, 0xffffffff, "flag"
```

Ref: `{external_skills}/ctf-forensics/disk-and-memory.md`

---

## Disk forensics

```bash
python3 {plugin_root}/scripts/ensure-tool.py sleuthkit bulk_extractor foremost
mmls image.dd                              # partition table
fls -r image.dd                            # file listing (DELETED = *)
icat image.dd <inode> > file               # recover by inode
foremost -i image.dd -o carved/            # signature carving
photorec image.dd                          # interactive carving
bulk_extractor -o out image.dd             # emails/URLs/base64 sweep
```

Then triage recovered files with `file`/`binwalk`.

### MFT analysis
```bash
python analyzeMFT.py -f \$MFT -o mft.csv  # timestamps, filenames, ADS, parent dirs
```

### Registry hives from disk
Key hives: `SAM` (accounts), `SYSTEM` (boot key), `SOFTWARE` (installed), `NTUSER.DAT` (per-user).
```bash
# Password hashes (SAM + SYSTEM required together)
python3 -c "
from impacket.examples.secretsdump import LocalOperations, SAMHashes
SAMHashes('SAM', LocalOperations('SYSTEM').getBootKey()).dump()
"
# Crack NTLM: hashcat -m 1000 hashes.txt wordlist.txt
# User registry: rip.pl -r NTUSER.DAT -p all
```

### Timeline construction
```bash
fls -r -m "/" image.dd > bodyfile.txt
mactime -b bodyfile.txt -d > timeline.csv  # TSK mactime
# Or comprehensive: log2timeline.py plaso.dump image.dd
```

### VM forensics (OVA/VMDK)
```bash
tar -xvf machine.ova                       # OVA = TAR of VMDK + OVF
7z l disk.vmdk | head -100                 # list contents
7z x disk.vmdk -oextracted "Windows/System32/config/SAM" -r  # targeted extract
```
Key files: SAM, SYSTEM, NTUSER.DAT, browser data, PowerShell history.

### Disk recovery patterns

| Pattern | Method |
|---|---|
| LUKS + memory dump | `aeskeyfind` to find AES key schedule in memory |
| BTRFS deleted | `mount -o subvol=@backup` for snapshots |
| APFS snapshots | `icat` with different XID offsets |
| Ext2 orphaned inode | `e2fsck -y disk.img` reconnects to `/lost+found` |
| FAT16 deleted | `fls -r -d img` + `icat img <inode>` |
| Corrupted ZIP | Fix filename length at offsets 26 (LFH) and 28 (CD) |
| XFS corrupted | Parse inode extent directly, `dd` extract blocks |
| Tar duplicates | `tar -xf archive --occurrence=2 -O` |
| PRNG timestamp seed | Brute-force +/-24h window around file mtime |
| TrueCrypt/VeraCrypt | `veracrypt --mount` or `cryptsetup open --type tcrypt` |

Ref: `{external_skills}/ctf-forensics/disk-recovery.md`

---

## Windows forensics

### Event logs (.evtx)

Key IDs: 1102 (log cleared), 4624/4625 (logon), 4688 (process), 4104 (PS script block),
4720 (user created), 4781 (renamed), 21/24/1149 (RDP).
```python
import Evtx.Evtx as evtx
with evtx.Evtx("Security.evtx") as log:
    for r in log.records(): print(r.xml()[:200])
```

### Amcache / Shimcache
Executed programs with timestamps and SHA-1 hashes:
```python
from regipy.registry import RegistryHive
reg = RegistryHive('Amcache.hve')
for entry in reg.recurse_subkeys(as_json=True):
    print(entry)
```

### USN journal ($J)
File operations timeline. Critical when event logs are cleared. Contains MFT reference,
timestamps, and operation reasons (DATA_EXTEND = file write, RENAME = file rename).

### PowerShell history
```bash
cat "Users/*/AppData/Local/Microsoft/Windows/PowerShell/PSReadLine/ConsoleHost_history.txt"
```
Reveals attacker commands even when event logs are cleared.

### Other key artifacts
- **Defender MPLog**: separate log with threat detections and ASR events, survives log clearing
- **NTFS ADS**: hidden data in named streams. `fls -r img | grep ":"` detect, `icat img <inode>:<stream>` extract
- **Recycle Bin** (`$Recycle.Bin\<SID>\`): `$R*` = deleted content, `$I*` = metadata (original path + timestamp)
- **WMI persistence**: `PyWMIPersistenceFinder.py OBJECTS.DATA`. Look for base64 PowerShell in consumer commands
- **Prefetch**: program execution evidence with timestamps
- **Hosts file**: check for hidden content with excessive whitespace (`xxd hosts | tail -20`)

### Anti-forensics fallback order (when logs are cleared)
USN Journal -> SAM timestamps -> PS history -> Defender MPLog -> Prefetch -> Amcache -> User profile creation

Ref: `{external_skills}/ctf-forensics/windows.md`

---

## Linux forensics

### Log analysis
```bash
grep -iE "(flag|part|piece|fragment)" server.log
grep "FLAGPART" server.log | sed 's/.*FLAGPART: //' | uniq | tr -d '\n'   # reconstruct
sort logfile.log | uniq -c | sort -rn | head   # find anomalies
```

### Attack chain reconstruction
```bash
grep -A2 "session opened" /var/log/auth.log     # SSH sessions
cat /home/*/.bash_history                        # user commands
find /usr/bin -newer /var/log/auth.log           # recently modified binaries
tshark -r capture.pcap -Y "tftp" -T fields -e tftp.source_file  # exfiltrated files
```

### Docker image forensics
Config JSON preserves ALL `RUN` commands even after cleanup layers:
```bash
tar xf app.tar
python3 -m json.tool blobs/sha256/<config_hash> | grep -A2 "created_by"
```
`docker save` exports layered tars; deleted files persist in earlier layers.
`docker history --no-trunc` reveals build secrets.

### Browser artifacts
- **Chrome/Edge**: decrypt `Login Data` SQLite with AES-GCM using DPAPI master key from `Local State`
- **Firefox**: `sqlite3 places.sqlite "SELECT url FROM moz_places WHERE url LIKE '%flag%'"`

### Git directory recovery
```bash
gitdumper.sh http://target/.git/ output/         # exposed .git on web
git fsck --unreachable --no-reflogs              # squashed/orphaned commits
git show <hash>                                   # inspect each orphan
```
Corrupted blob: brute-force each byte position (256 x file_size) verifying with `git hash-object`.

### Other Linux techniques
- **KeePass v4**: standard `keepass2john` lacks v4/Argon2; use `ivanmrsulja/keepass2john` fork
- **Python in-memory recovery**: `pyrasite-shell` + `uncompyle6` (<=3.8) or `pycdc` (3.9+)
- **VBA macro cell data**: reverse encoding formula (e.g., `(val-78)//3`), extract binary
- **Ethereum tracing**: follow tx chain via mempool.space/etherscan API
- **ROT18**: ROT13 letters + ROT5 digits, common final decode layer

Ref: `{external_skills}/ctf-forensics/linux-forensics.md`

---

## Hardware and peripheral captures

### USB HID keyboard
8-byte reports: byte 0=modifiers (Shift=0x02/0x20), byte 2=keycode (0x04='a'..0x1d='z').
```bash
tshark -r cap.pcap -Y "usb.transfer_type==1" -T fields -e usb.capdata
```
Ignore reports where byte 2 = 0x00 (key release). Map HID scan codes to characters using
standard HID Usage Table. Handle modifier keys (Shift for uppercase/symbols).

### USB HID mouse/pen drawing
Relative dx/dy movements. Accumulate positions, render per draw mode:
- Separate draw modes (different button states = different text layers)
- Skip pen lifts (large dx/dy jumps > threshold)
- Scale 5-8x with margins for readable handwriting
- Color by temporal order (rainbow gradient) to trace stroke direction

### USB keyboard LED exfil
Host-to-device SET_REPORT toggles Caps Lock LED. Timing = Morse code.

### Bluetooth RFCOMM
Reassemble RFCOMM packets, concatenate data fields.

### VGA/HDMI/DisplayPort
VGA: parse raw frames. HDMI TMDS: decode 10b->8b. DP: 8b/10b + LFSR descrambler.

### Other hardware
Side-channel power analysis, keyboard acoustic (MFCC+KNN), caps-lock LED Morse from video,
I2C bus decode, serial UART from WAV, USB MIDI Launchpad grid, Linux input_event keylogger.

Ref: `{external_skills}/ctf-forensics/peripheral-capture.md`, `{external_skills}/ctf-forensics/signals-and-hardware.md`

---

## PDF analysis

```bash
exiftool doc.pdf; pdftotext doc.pdf -; strings doc.pdf | grep -i flag; binwalk doc.pdf
mutool clean -d -c -m in.pdf out.pdf       # decompress all streams
```
Checklist: metadata fields, `pdfimages -all` + `zsteg`, redaction boxes, FlateDecode streams,
link annotation URIs, unreferenced objects, post-`%%EOF` data.
Ref: `{external_skills}/ctf-forensics/steganography.md`

---

## Common encodings + magic bytes

```bash
echo "str" | base64 -d; echo "hex" | xxd -r -p; echo "rot" | tr 'A-Za-z' 'N-ZA-Mn-za-m'
```
**ROT18**: ROT13 letters + ROT5 digits. Common final layer.

| Magic | Format | | Magic | Format |
|---|---|---|---|---|
| `OggS` | Ogg | | `PK` | ZIP/DOCX |
| `RIFF` | WAV/AVI | | `\x89PNG` | PNG |
| `%PDF` | PDF | | `\xff\xd8` | JPEG |

---

## Discipline

1. Triage first (`file`/`binwalk`/`exiftool`/`xxd`) before specific tools
2. Right tool per artifact: tshark/volatility3/sleuthkit
3. Follow the chain: PCAP -> file -> stego -> flag
4. When stuck: `strings -a -n 8 artifact | grep -iE "flag|pass|key|secret"`
5. `ctf-learn record-lesson --category forensics`
