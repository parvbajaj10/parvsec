# Mobile playbook (Android + iOS CTF / app pentest)

For an APK/IPA or a running mobile app. Method: DECOMPILE -> map the surface from the
manifest -> hunt the flag statically (most CTF flags are in resources/code/native
libs) -> go DYNAMIC (Frida) only if it is computed/guarded at runtime. Pull prior art:
`prior-art-query.py --corpus ~/.parvsec/prior-art/ctf-writeups --category mobile --keyword "<frida|smali|deeplink|native>"`
and the notes corpus. Native `.so`/Mach-O internals -> hand off to
`data/reverse-engineering-playbook.md`.

## ANDROID (.apk)
Decompile:
```bash
python3 {plugin_root}/scripts/ensure-tool.py apktool jadx
apktool d app.apk -o app_apktool        # resources + smali + AndroidManifest.xml
jadx -d app_jadx app.apk                 # readable Java
```
Map the surface from **AndroidManifest.xml**: `package`; EXPORTED activities/services/
receivers/providers (`android:exported="true"` = reachable via `adb am start`/intents);
`android:debuggable`; deep-link schemes/hosts (`<data android:scheme=...>`);
`usesCleartextTraffic`/network-security-config; dangerous permissions.

Static flag hunt (where mobile CTF flags actually live):
```bash
grep -rEi 'flag|ctf\{|[A-Za-z0-9+/]{20,}={0,2}|https?://' app_jadx app_apktool/res app_apktool/assets
```
- `res/values/strings.xml`, `assets/`, `res/raw/`, `BuildConfig` - hardcoded flags,
  API keys, firebase/S3/backend URLs.
- smali/Java - base64/XOR/AES-obfuscated strings (find the decrypt routine, replicate
  in Python); a check comparing input to a constant.
- Follow leaked URLs (a backend endpoint, a QR-linked site) - the flag is often served.
- **Native `lib/*/*.so` FIRST-PASS** (validated on DIVA - a secret often sits in a plain
  `strncmp`): `strings -a app_apktool/lib/*/*.so | grep -iEn 'secret|key|pass|flag|ctf'`
  BEFORE escalating to the reverse-engineering playbook (angr/radare2 is overkill for a
  plain-string native secret; only go there for real logic).
- `apkleaks` is supplementary (its LinkFinder regexes miss bare-string secrets) - lead
  with jadx + this manual grep.

Dynamic (when the flag is computed/guarded at runtime):
```bash
python3 {plugin_root}/scripts/ensure-tool.py frida-tools objection
```
**DYNAMIC SETUP - the full emulator + frida-server flow (validated on OWASP UnCrackable
L1-L3). The GOTCHAS below are load-bearing - each one silently breaks the naive flow:**
```bash
# 0) PIN FRIDA 16.x. frida 17 REMOVED the global `Java` bridge -> every Android Java hook
#    dies with "ReferenceError: 'Java' is not defined". Install: pip install 'frida-tools<17'
#    (ensure-tool.py already pins this). frida-server MUST equal the host `frida --version`.
# 1) boot an AVD (x86_64 is far easier for frida than arm), headless + detached:
nohup $ANDROID_HOME/emulator/emulator -avd <AVD> -no-window -no-snapshot > /tmp/emu.log 2>&1 &
adb wait-for-device; adb shell 'while [ "$(getprop sys.boot_completed)" != 1 ]; do sleep 2; done'
# ROOT: `adb root` FAILS on a google_apis `user` build (ro.debuggable=0). Those images are
# rooted via MAGISK instead -> run frida-server + privileged cmds through `su 0 -c '...'`
# (Magisk eats bare `su -c` flags). Check: `adb shell su 0 -c id`.
# 2) ALWAYS use `adb -s <serial>` (a transient "more than one device" race silently drops
#    install/push). Get serial from `adb devices`. Get arch: `adb -s $S shell getprop ro.product.cpu.abi`.
S=emulator-5554
adb -s $S install app.apk
adb -s $S push frida-server-16.x-android-<arch> /data/local/tmp/frida-server
adb -s $S shell 'su 0 -c "chmod 755 /data/local/tmp/frida-server"'   # push resets mode to 0644 - re-chmod AFTER push
adb -s $S shell 'su 0 -c "/data/local/tmp/frida-server &"'
# 3) hook the method that builds/checks the flag:
frida -U -f <pkg> -l hook.js          # dump args/returns, replace return values
objection -g <pkg> explore            # bypass root/cert-pinning, dump keychain/prefs
```
Against an ANTI-FRIDA app (L3-class): the native watchdog scans `/proc/self/maps` for
"frida"/"gum" and checks `ptrace` - hook those to return NULL/0 (`strstr`->0), and
neutralize the check SILENTLY (logging every busy-loop hit generates 10MB+). Then capture
the secret mid-computation (the XOR key / ciphertext in a register or `.data`).

**NON-FRIDA dynamic (when the challenge BANS Frida, or the win is a UI/IPC state - validated
on TakeMyFlag):**
- **UI automation instead of hooking**: `adb shell uiautomator dump` (read the view tree),
  `adb shell input tap/text/keyevent`, and `adb logcat` to observe state transitions. This
  drives login/business-logic flows the app expects a human to do.
- **Companion exploit APK** (when `am`/drozer CANNOT deliver the payload - a nested Parcelable
  `Intent` extra, a controlled pause/resume, a `getCallingActivity()` gate that must equal a
  specific component): build a tiny attacker app that sends the crafted Intent from the
  required caller context. Recipe: `javac -cp android.jar` -> `d8 --lib android.jar
  classes.jar` -> `aapt package` a manifest -> `apksigner sign`. Pitfalls: `d8` NEEDS
  `--lib android.jar`; **d8 8.2.2 on JDK 21 crashes on anonymous inner classes** - use a
  NAMED `Runnable`/class. Send with the right `FLAG_ACTIVITY_*` and, for a two-phase
  `onResume` gate, send twice ~1.5s apart.
- **Emulator reuse**: `nohup emulator -avd <AVD>` FATAL-exits if that AVD is already booted -
  check `adb devices` FIRST and reuse it (or add `-read-only`). On Apple Silicon an arm64
  AVD runs arm64 APKs natively (the "x86_64 is easier" note is host-dependent). Prefer
  `ANDROID_SERIAL=<serial>` over `-s`.
Use Frida to hook the check/decrypt method and print the flag directly, patch a root/
emulator/jailbreak/pinning check's return, or dump runtime-only state. If no AVD is
available, do STATIC only and PARK the runtime-only part noting "needs emulator".
Use Frida to: bypass root/emulator detection, defeat SSL pinning (then intercept the
API with mitmproxy/Burp), read local storage (shared_prefs, sqlite), and print the
decrypted flag straight from the method that computes it.

**IPC / exported-component attack surface (drozer - the mobile enum workhorse):**
```bash
python3 {plugin_root}/scripts/ensure-tool.py drozer apkleaks mitmproxy
drozer console connect
run app.package.attacksurface <pkg>              # exported activities/services/providers/receivers
run scanner.provider.injection -a <pkg>          # SQLi / path-traversal in content providers
run app.provider.query content://<auth>/ --projection "* FROM SQLITE_MASTER--"
run app.activity.start --component <pkg> <activity>   # invoke a GATED activity directly to SKIP the gate
run app.broadcast.send --component <pkg> <receiver> --extra string ...
```
Access-control challenges: don't just Frida-patch the check - **invoke the gated exported
component directly** so the gate never runs. Validated recipes (DIVA):
- exported by custom ACTION: `adb shell am start -a <pkg>.action.VIEW_CREDS`
- boolean business-logic bypass via an intent extra: `adb shell am start -n <pkg>/<act> --ez check_pin false`
- content provider WITHOUT drozer (no root): `adb shell content query --uri content://<authority>/<path>`
Deep link: `adb shell am start -a android.intent.action.VIEW -d "<scheme>://..."`.

**Device-side storage pull (no root, via `run-as` on a debuggable app):**
```bash
adb shell run-as <pkg> cat /data/data/<pkg>/shared_prefs/*.xml     # secrets/tokens
adb shell run-as <pkg> ls  /data/data/<pkg>/databases/             # sqlite - pull + `sqlite3`
adb shell run-as <pkg> cat /data/data/<pkg>/*.tmp ; adb shell ls /sdcard/
```
**Insecure logging:** `adb logcat | grep -iE 'flag|token|password|key'` while exercising the
app - many CTF flags/creds are logged (DIVA-class).

**WebView / hybrid apps (Cordova/Ionic - DVHMA class):** check for
`addJavascriptInterface` (a JS->Java bridge = RCE from any loaded page/XSS), dangerous
settings (`setAllowUniversalAccessFromFileURLs`, `setJavaScriptEnabled` + `file://` load),
and an exported activity that takes a URL extra into `loadUrl()` (origin/injection). Fire
a crafted intent/deeplink to load attacker JS into the bridge.

Automated triage (optional, heavy): MobSF static scan surfaces hardcoded secrets,
URLs, exported components, and insecure storage in one pass.

## iOS (.ipa / Mach-O)
Unzip the IPA; the Mach-O is in `Payload/<App>.app/`. `Info.plist` (URL schemes,
ATS exceptions), `strings`, `class-dump`/Ghidra for Obj-C/Swift classes.
**FairPlay caveat:** an App-Store binary is ENCRYPTED - `strings`/class-dump/Ghidra
return garbage until you decrypt it with `frida-ios-dump` (or bagbak) on a jailbroken
device. Practice IPAs (DVIA) are usually already decrypted.
Runtime (jailbroken device / sim): **objection**/**Frida** -
`objection -g <app> explore` then `ios keychain dump`, `ios jailbreak disable`,
`ios sslpinning disable`; hook methods to read decrypted class info. DVIA's jailbreak-
detection levels map to `objection`'s jailbreak-disable + Frida hooks. Common flags:
hardcoded in the binary/plist, in the Keychain, or behind a jailbreak/pinning check you
Frida past.

## Practice targets (for validating this skill, not the CTF)
DIVA (Android), DVIA-v2 (iOS), DVHMA (hybrid) exercise: insecure storage, hardcoded
secrets, exported components, deep-link abuse, native-lib reversing, and pinning bypass.

## Discipline
Static first (decompile + grep the whole tree) - most flags never need dynamic. Go to
Frida only when the flag is built or guarded at runtime. Record the technique + app
shape with `ctf-learn record-solve` for the next mobile challenge.
