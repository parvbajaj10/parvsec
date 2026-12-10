#!/usr/bin/env bash
# install-prior-art.sh - fetch disclosed-report + CTF-writeup corpora for
# parvsec's retrieval layer. Corpora are fetched on demand and queried top-K by
# prior-art-query.py, so thousands of reports/writeups never enter the model's
# context - only the handful relevant to the current target. Re-run to refresh.
#
# For a LARGE (>20k) category-covering CTF corpus, this aggregates many writeup
# repos into one indexed set. Cloning them all takes a while; it is a one-time
# ingestion. Set PARVSEC_PRIOR_ART_FULL=1 to include the big/slow repos too.
set -uo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
DEST="${PARVSEC_PRIOR_ART_DIR:-${CLAUDE_PLUGIN_DATA:-$HOME/.parvsec}/prior-art}"
mkdir -p "$DEST" "$DEST/ctf-writeups"
echo "prior-art corpus dir: $DEST"

fetch() { # dir repo
  local dir="$1" repo="$2"
  if [ -d "$dir/.git" ]; then
    echo "  refreshing $(basename "$dir")…"; timeout 300 git -C "$dir" pull --depth 1 --ff-only 2>&1 | tail -1 || true
  else
    echo "  cloning $(basename "$dir")…"
    timeout 300 git clone --depth 1 --single-branch --filter=blob:none "$repo" "$dir" 2>&1 | tail -1 || echo "  (skip: $repo)"
  fi
}

# md-only sparse clone: blobless + sparse-checkout limited to markdown, so only
# the writeup *.md blobs are downloaded. Essential for the giant mega-repos
# (ctfs/write-ups-201x are 100-800MB of binary challenge files we never index -
# md-only pulls a couple MB instead). We only index *.md anyway, so this loses
# no coverage.
fetch_md() { # dir repo
  local dir="$1" repo="$2"
  if [ -d "$dir/.git" ]; then
    echo "  refreshing (md-only) $(basename "$dir")…"
    timeout 300 git -C "$dir" pull --ff-only 2>&1 | tail -1 || true
    return
  fi
  echo "  cloning (md-only) $(basename "$dir")…"
  if timeout 600 git clone --no-checkout --depth 1 --single-branch --filter=blob:none "$repo" "$dir" 2>&1 | tail -1; then
    git -C "$dir" sparse-checkout init --no-cone 2>/dev/null || true
    git -C "$dir" sparse-checkout set '*.md' '*.markdown' '*.MD' 2>/dev/null || true
    timeout 300 git -C "$dir" checkout 2>&1 | tail -1 || true
  else
    echo "  (skip: $repo)"
  fi
}

# 1) 14k+ disclosed HackerOne reports (bug-bounty prior art), tagged data.csv
fetch "$DEST/hackerone" https://github.com/reddelexc/hackerone-reports.git

# 2) CTF writeups - AGGREGATE many repos into $DEST/ctf-writeups/<repo>, then index
#    the whole tree once. Category is inferred per writeup (web/pwn/crypto/reverse/
#    forensics/osint/cloud/ai-ml/blockchain/active-directory/hardware/mobile/misc).
CTF_REPOS=(
  "daffainfo      https://github.com/daffainfo/ctf-writeup.git"
  "perfectblue    https://github.com/perfectblue/ctf-writeups.git"
  "balsn          https://github.com/balsn/ctf_writeup.git"
  "w181496        https://github.com/w181496/CTF.git"
  "smoke          https://github.com/smokeleeteveryday/CTF_WRITEUPS.git"
  "sajjadium      https://github.com/sajjadium/ctf-writeups.git"
  "tfns           https://github.com/TFNS/writeups.git"
  "apoirrier      https://github.com/apoirrier/CTFs-writeups.git"
  "mzfr           https://github.com/mzfr/ctf-writeups.git"
  "justcatthefish https://github.com/justcatthefish/ctf-writeups.git"
  "chrispritchard https://github.com/ChrisPritchard/ctf-writeups.git"
  "inndy          https://github.com/Inndy/ctf-writeup.git"
  "david942j      https://github.com/david942j/ctf-writeups.git"
  "ctfhacker      https://github.com/ctfhacker/ctf-writeups.git"
  "b0e85          https://github.com/0e85dc6eaf/CTF-Writeups.git"
  "cajac-pico     https://github.com/Cajac/picoCTF-Writeups.git"
  "ctflearn       https://github.com/rishitsaiya/CTFlearn-Writeups.git"
)
# big/slow ones (HTB/Vulnhub/THM box walkthroughs + hacker101 web) only with --full
if [ "${PARVSEC_PRIOR_ART_FULL:-0}" = "1" ]; then
  CTF_REPOS+=(
    "kitctf         https://github.com/kitctf/writeups.git"
    "sixstars       https://github.com/sixstars/ctf.git"
    "htb-ignite     https://github.com/Ignitetechnologies/HackTheBox-CTF-Writeups.git"
    "vulnhub-ignite https://github.com/Ignitetechnologies/Vulnhub-CTF-Writeups.git"
    "thm-ignite     https://github.com/Ignitetechnologies/TryHackMe-CTF-Writeups.git"
    "vulnhub-ctf    https://github.com/VulnHub/ctf-writeups.git"
    "manoelt-50m    https://github.com/manoelt/50M_CTF_Writeup.git"
    "hacker101      https://github.com/testert1ng/hacker101-ctf.git"
    "shiltemann     https://github.com/shiltemann/CTF-writeups-public.git"
  )
fi
for entry in "${CTF_REPOS[@]}"; do
  name="${entry%% *}"; repo="${entry##* }"
  fetch "$DEST/ctf-writeups/$name" "$repo"
done

# 2b) md-only sparse clones: many more real team/community writeup repos. These
#     are cloned markdown-only (fetch_md) so even the giant mega-repos cost a
#     couple MB. This is the bulk lever toward a 20k+ category-covering corpus.
#     Small/diverse + rare-category (crypto/pwn/ai-ml/blockchain) repos: always.
CTF_REPOS_MD=(
  # satoki + aszx87410 are markdown writeups but ship 100s of MB of binary
  # challenge artifacts - md-only keeps them to a few MB.
  "satoki        https://github.com/satoki/ctf_writeups.git"
  "aszx87410     https://github.com/aszx87410/ctf-writeups.git"
  "pcw109550     https://github.com/pcw109550/write-up.git"
  "bytebandits   https://github.com/ByteBandits/writeups.git"
  "pwning-public https://github.com/pwning/public-writeup.git"
  "orange-cd     https://github.com/Orange-Cyberdefense/ctf-write-ups.git"
  "polygl0ts     https://github.com/polygl0ts/writeups.git"
  "pwntools-wu   https://github.com/Gallopsled/pwntools-write-ups.git"
  "hackthissite  https://github.com/HackThisSite/CTF-Writeups.git"
  "ctfs-2013     https://github.com/ctfs/write-ups-2013.git"
  "ctfs-2018     https://github.com/ctfs/write-ups-2018.git"
  "lyle-ctf      https://github.com/LyleMi/CTF.git"
  "singularsec   https://github.com/singularseclab/CTFs.git"
  "m3ssap0       https://github.com/m3ssap0/CTF-Writeups.git"
  "nguyenduyhieu https://github.com/nguyenduyhieukma/CTF-Writeups.git"
  "lazytitan     https://github.com/LazyTitan33/CTF-Writeups.git"
  "levitating    https://github.com/LevitatingLion/ctf-writeups.git"
  # rare-category boosters
  "ashutosh-cry  https://github.com/ashutosh1206/Crypto-CTF-Writeups.git"   # crypto
  "satml-llm     https://github.com/ethz-spylab/satml-llm-ctf.git"          # ai-ml/llm
  "trustai-llm   https://github.com/TrustAI-laboratory/LLM-Security-CTF.git" # ai-ml/llm
  "web3-scratch  https://github.com/0xScratch/Web3_Security_CTFs.git"       # blockchain
  "steven-pwn    https://github.com/5teven1in/Pwn-CTF-writeups.git"         # pwn
  # enterprise-category thin-category boosters (cloud / network / active-directory).
  # All are markdown-native (wikis / per-box writeups), so md-only clone loses
  # nothing. Category is inferred per-file, so their non-target files land in
  # web/misc harmlessly - category-separated retrieval keeps target queries clean.
  "payloads-att  https://github.com/swisskyrepo/PayloadsAllTheThings.git"   # AD + cloud + network methodology (clean, high-signal)
  "htricks-cloud https://github.com/HackTricks-wiki/hacktricks-cloud.git"   # cloud (AWS/Azure/GCP/K8s pentest wiki, ~all cloud)
  "htricks       https://github.com/carlospolop/hacktricks.git"             # AD (kerberos/ntlm/delegation) + network-services pentest
  "goad-ocd      https://github.com/Orange-Cyberdefense/GOAD.git"           # active-directory (Game of Active Directory lab docs)
  "is1ab-htb     https://github.com/is1ab-web/HackTheBox-writeups.git"      # per-box HTB writeups, several tagged [Active Directory]
  "twe1ve-htb    https://github.com/Twe1ve-web/HackTheBox_writeup.git"      # per-box HTB writeups (Forest/Control/Mango incl. AD)
  "johnson-thm   https://github.com/Johnson90512/tryhackme-writeups.git"    # per-room THM writeups (AD basics, networking, network-services)
  # ---- enterprise thin-category depth boosters (batch 2) ----
  # ai-ml: grouped under an "aiml/" parent dir. build-prior-art-index.py treats a
  # path segment that IS a category name as a stronger signal than content-keyword
  # guessing (its own comment: "far more reliable ... especially for the rare
  # categories where content keywords are sparse"). These repos are 100% AI/LLM
  # security, but pure content scoring mis-routes them to "web" because every
  # writeup's URLs contain "http". The "aiml/" parent buckets them correctly.
  "aiml/owasp-llm-top10     https://github.com/OWASP/www-project-top-10-for-large-language-model-applications.git" # ai-ml (OWASP LLM Top-10 vuln docs; multi-version + many translations)
  "aiml/mlsec-bbr           https://github.com/13o-bbr-bbq/machine_learning_security.git"    # ai-ml (adversarial ML / data-poisoning / trojan-attack papers)
  "aiml/awesome-lm-ssp      https://github.com/CryptoAILab/Awesome-LM-SSP.git"               # ai-ml (LM safety/security/privacy per-topic collection)
  "aiml/promptinjection-ctf https://github.com/ppradyoth/prompt-injection-ctf.git"           # ai-ml (prompt-injection CTF writeups)
  "aiml/hackaprompt         https://github.com/PromptLabs/hackaprompt.git"                   # ai-ml (HackAPrompt LLM prompt-injection competition)
  "aiml/aivillage-defcon31  https://github.com/conor-99/AI-Village-CTF-DEFCON-31.git"        # ai-ml (DEF CON 31 AI Village CTF writeup)
  "aiml/gandalf-lakera      https://github.com/alessiobenvenuti/lakera-gandalf-llm-security-writeups.git" # ai-ml (Lakera Gandalf prompt-injection writeup)
  # OWASP ML Security Top-10 kept UNGROUPED: docs/ are ML-security gold but the
  # repo also ships 165 exported GitHub issues, so let per-file categorization
  # handle it instead of forcing the whole (partly-noisy) tree into ai-ml.
  "owasp-mlsec   https://github.com/OWASP/www-project-machine-learning-security-top-10.git"  # ML-security docs (+ issue-export noise) -> per-file categorized
  # network: grouped under a "network/" parent (same rationale). ONLY topically-
  # homogeneous network/pcap repos go here; mixed DFIR repos (cyberdef*) stay
  # per-file categorized so their non-network writeups are not mislabeled network.
  "network/turtlesun-nettctf https://github.com/TurtleSun/Networks-CTF-WriteUp.git"          # network (networks-course CTF writeups)
  "network/netforensics-labs https://github.com/Hatim-Bousseta/Network-Forensics-CTF-Writeups.git" # network (network-forensics labs)
  "network/wireshark-goodies https://github.com/security-goodies/wireshark_challenge.git"    # network (wireshark packet-analysis challenge)
  "network/wireshark-c3      https://github.com/C3n7ral051nt4g3ncy/Wireshark-CTF-Writeup.git" # network (wireshark CTF writeup)
  "network/intro-netforensics https://github.com/bolisettynihith/Intro-Network-Forensics-challenges.git" # network (intro network-forensics challenges)
  "network/malware-traffic   https://github.com/nullidy/malware-traffic-analysis-writeup.git" # network (malware traffic analysis writeups)
  "network/an2in-netforensics https://github.com/an2in/Network-Forensics.git"                # network (network-forensics writeups)
  "network/df-netforensics   https://github.com/tsytsykvitaliy/digital-forensics-network-forensics-challenge.git" # network (network-forensics challenge)
  "cyberdef-pvk  https://github.com/phanvankhanh21082002/cyberdefenders-writeups.git" # network/forensics DFIR labs (per-file categorized)
  "cyberdef-qh   https://github.com/qerelhasiq/cyberdefenders-writeups.git"     # network/forensics DFIR labs (per-file categorized)
  # cloud: CloudGoat AWS scenarios + Azure red-team + cloudgoat2 (content/path -> cloud)
  "cloudgoat     https://github.com/RhinoSecurityLabs/cloudgoat.git"            # cloud (AWS IAM/lambda/s3 attack scenarios, per-scenario md)
  "attack-cg2    https://github.com/appsecco/attacking-cloudgoat2.git"          # cloud (CloudGoat2 AWS exploitation writeup)
  "azure-rt      https://github.com/rootsecdev/Azure-Red-Team.git"              # cloud (Azure red-team technique docs)
  "awesome-azsec https://github.com/kmcquade/awesome-azure-security.git"        # cloud (curated Azure security markdown)
  # active-directory (+ multi): InternalAllTheThings path-buckets docs/active-directory + docs/cloud
  "internalatt   https://github.com/swisskyrepo/InternalAllTheThings.git"       # active-directory + cloud (docs/active-directory, docs/cloud)
  "uknowsec-ad   https://github.com/uknowsec/Active-Directory-Pentest-Notes.git" # active-directory (AD pentest notes: kerberos/ntlm/delegation)
  "s1ck-ad       https://github.com/S1ckB0y1337/Active-Directory-Exploitation-Cheat-Sheet.git" # active-directory (AD exploitation cheatsheet)
)
# giant mega-repos (100-800MB full; md-only makes them a few MB) only with --full
if [ "${PARVSEC_PRIOR_ART_FULL:-0}" = "1" ]; then
  CTF_REPOS_MD+=(
    "ctfs-2017     https://github.com/ctfs/write-ups-2017.git"
    "ctfs-2016     https://github.com/ctfs/write-ups-2016.git"
    "ctfs-2015     https://github.com/ctfs/write-ups-2015.git"
    "ctfs-2014     https://github.com/ctfs/write-ups-2014.git"
    "washi1337     https://github.com/Washi1337/ctf-writeups.git"
    "yuawn         https://github.com/yuawn/CTF.git"
    "datajerk      https://github.com/datajerk/ctf-write-ups.git"
    "blackfan      https://github.com/BlackFan/ctfs.git"
  )
fi
for entry in "${CTF_REPOS_MD[@]}"; do
  name="${entry%% *}"; repo="${entry##* }"
  fetch_md "$DEST/ctf-writeups/$name" "$repo"
done

# 3) build ONE category-separated index over the whole aggregated ctf-writeups tree
python3 "$HERE/build-prior-art-index.py" --corpus "$DEST/ctf-writeups" \
  --base-url "" || true

# 4) bug-bounty WRITEUPS corpus - deep real-world PoCs / chains. The #1 HackerOne
#    corpus is summary-level; the step-by-step PoCs live in blog/Medium writeups.
#    ToS-clean, FREE sources ONLY: published full-text RSS interfaces + raw
#    markdown catalogs grouped by bug class (the section heading seeds vuln_type).
#    No Medium Pro, no paywalled-HTML scraping. fetch-bugbounty-writeups.py dedups
#    by link, so re-runs are idempotent. Every network call is timeout-wrapped and
#    ||true'd, so a slow or rate-limited feed becomes a skipped feed - never a hang
#    or a failed install. Queried by class/keyword via prior-art-query.py.
BBW_DIR="$DEST/bug-bounty-writeups"; BBW_OUT="$BBW_DIR/writeups.jsonl"
BBW_FETCH="$HERE/fetch-bugbounty-writeups.py"
if command -v python3 >/dev/null 2>&1 && [ -f "$BBW_FETCH" ]; then
  mkdir -p "$BBW_DIR"
  echo "building bug-bounty writeups corpus -> $BBW_OUT"
  bbw_rss()  { timeout 40 python3 "$BBW_FETCH" rss        --feed "$1" --source "$2" --out "$BBW_OUT" 2>&1 | tail -1 || true; }
  bbw_md()   { timeout 60 python3 "$BBW_FETCH" md-index   --url  "$1" --source "$2" --out "$BBW_OUT" 2>&1 | tail -1 || true; }
  bbw_json() { timeout 90 python3 "$BBW_FETCH" json-index --url  "$1" --source "$2" --out "$BBW_OUT" 2>&1 | tail -1 || true; }

  # 4-0) pentester.land writeups.json - ~6.5k deep blog writeups already labeled by
  #      bug class (free, no login). Highest-signal single source; run it first.
  bbw_json "https://pentester.land/writeups.json" pentesterland

  # 4a) curated GitHub writeup catalogs (grouped by bug class -> seeds vuln_type)
  bbw_md "https://raw.githubusercontent.com/ngalongc/bug-bounty-reference/master/README.md"          ngalongc
  bbw_md "https://raw.githubusercontent.com/devanshbatham/Awesome-Bugbounty-Writeups/master/README.md" devanshbatham
  RH="https://raw.githubusercontent.com/reddelexc/hackerone-reports/master/docs/tops_by_bug_type"
  for t in TOPACCOUNTTAKEOVER TOPAPI TOPAUTH TOPAUTHORIZATION TOPBUSINESSLOGIC \
           TOPCSRF TOPFILEREADING TOPGRAPHQL TOPIDOR TOPINFODISCLOSURE TOPMFA \
           TOPOAUTH TOPOPENID TOPOPENREDIRECT TOPRACECONDITION TOPRCE \
           TOPREQUESTSMUGGLING TOPSQLI TOPSSRF TOPSSTI TOPSUBDOMAINTAKEOVER \
           TOPUPLOAD TOPWEBCACHE TOPXSS TOPXXE; do
    bbw_md "$RH/$t.md" reddelexc-h1
  done

  # 4b) deep-PoC security-research blogs (full-article RSS; not rate-limited)
  for fs in \
    "https://portswigger.net/research/rss|portswigger-research" \
    "https://www.yeswehack.com/feed|yeswehack-blog" \
    "https://blog.doyensec.com/atom.xml|doyensec-blog" \
    "https://blog.assetnote.io/feed.xml|assetnote-blog" \
    "https://blog.intigriti.com/feed/|intigriti-blog" \
    "https://blog.projectdiscovery.io/rss/|projectdiscovery-blog" \
    "https://samcurry.net/api/feed.rss|samcurry-blog" \
    "https://spaceraccoon.dev/feed.xml|spaceraccoon-blog" \
    "https://bishopfox.com/feeds/blog.rss|bishopfox-blog" \
    "https://blog.includesecurity.com/feed/|includesecurity-blog" \
    "https://www.horizon3.ai/feed/|horizon3-blog" \
    "https://labs.watchtowr.com/rss/|watchtowr-labs" \
    "https://blog.detectify.com/feed/|detectify-blog" \
    "https://www.sonarsource.com/blog/rss.xml|sonarsource-blog" \
    "https://blog.ret2.io/feed.xml|ret2-blog" \
    "https://googleprojectzero.blogspot.com/feeds/posts/default|googleprojectzero"; do
    bbw_rss "${fs%%|*}" "${fs##*|}"
  done

  # 4c) Medium InfoSec-writeups publication + per-class tag feeds (full-text RSS,
  #     ~10 latest each, refreshed every run). Medium may rate-limit rapid runs;
  #     the timeout+||true makes that a skipped feed. sleep spaces the requests.
  bbw_rss "https://medium.com/feed/bugbountywriteup" infosecwriteups
  for tag in bug-bounty penetration-testing ssrf idor xss account-takeover \
             graphql oauth api-security web-security jwt rce sql-injection \
             csrf ssti xxe privilege-escalation subdomain-takeover recon \
             cors open-redirect race-condition request-smuggling \
             prototype-pollution deserialization business-logic 2fa saml; do
    bbw_rss "https://medium.com/feed/tag/$tag" "tag-$tag"; sleep 1
  done

  python3 "$BBW_FETCH" dedup --file "$BBW_OUT" 2>&1 | tail -1 || true
  BBW_N=$( [ -f "$BBW_OUT" ] && wc -l < "$BBW_OUT" | tr -d ' ' || echo 0 )
  echo "bug-bounty writeups collected: $BBW_N   (dedups by link; re-run to refresh)"
else
  echo "skip bug-bounty writeups corpus (python3 or fetch-bugbounty-writeups.py missing)"
fi

# 5) personal NOTES corpus - your own knowledge base (Obsidian vault, CPTS/OSCP
#    field manual, writeups) as retrieval, not context-stuffing. Point PARVSEC_NOTES_DIRS
#    at one or more colon-separated dirs; each is indexed to title+tags+excerpt+PATH so
#    the agent Reads the relevant note on demand. The note CONTENT stays local; only the
#    index lives under ~/.parvsec (never committed). Personal/proprietary - opt-in.
NOTES_ING="$HERE/ingest-notes.py"
if command -v python3 >/dev/null 2>&1 && [ -f "$NOTES_ING" ] && [ -n "${PARVSEC_NOTES_DIRS:-}" ]; then
  NOTES_OUT="$DEST/notes/writeups.jsonl"; mkdir -p "$DEST/notes"
  echo "indexing personal notes -> $NOTES_OUT"
  OLDIFS="$IFS"; IFS=":"
  for d in $PARVSEC_NOTES_DIRS; do
    [ -d "$d" ] || { echo "  notes dir not found: $d"; continue; }
    src=$(basename "$d" | tr ' ' '-' | tr 'A-Z' 'a-z')
    python3 "$NOTES_ING" --dir "$d" --source "$src" --out "$NOTES_OUT" 2>&1 | tail -1 || true
  done
  IFS="$OLDIFS"
  NOTES_N=$( [ -f "$NOTES_OUT" ] && wc -l < "$NOTES_OUT" | tr -d ' ' || echo 0 )
  echo "personal notes indexed: $NOTES_N   (dedups by path; re-run to refresh)"
else
  [ -z "${PARVSEC_NOTES_DIRS:-}" ] && echo "skip notes corpus (set PARVSEC_NOTES_DIRS=/path1:/path2 to enable)"
fi

echo
N=$( [ -f "$DEST/ctf-writeups/index.csv" ] && echo $(( $(wc -l < "$DEST/ctf-writeups/index.csv") - 1 )) || echo 0 )
echo "CTF writeups indexed: $N   (re-run with PARVSEC_PRIOR_ART_FULL=1 for the big repos; add more to CTF_REPOS to grow toward 20k+)"
echo "query CTF prior art:  python3 $HERE/prior-art-query.py --corpus \"$DEST/ctf-writeups\" --category ai-ml --top 6"
echo "query bug bounty:     python3 $HERE/prior-art-query.py --corpus \"$DEST/hackerone\" --class SSRF --program <target> --top 8"
echo "query BB writeups:    python3 $HERE/prior-art-query.py --corpus \"$DEST/bug-bounty-writeups\" --class SSRF --keyword <tech> --top 6"
