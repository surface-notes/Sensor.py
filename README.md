# Sensor.py
<img width="1210" height="227" alt="image" src="https://github.com/user-attachments/assets/201c6f7d-0fec-422b-bb85-0e6909b5548d" />

# Sensor.py

**A read-only Windows 11 auditor for the parts of a machine most security tools
never look at:** biometric and smart-card hardware, infrared cameras, DMA ports,
the TPM, BitLocker, boot integrity, firmware tables and kernel drivers that can
read physical memory.

For every value it reports, Sensor.py tells you what it found, what it **could
not establish**, and which layer of the system could have fed it a false
answer.

- Python 3.11+, a single file, standard library only
- Read-only: no writes to the registry, services, firmware, TPM or disk, and no
  network calls
- A text report for people and a JSON report for pipelines

> **A scan takes 10–20 seconds.** That's expected, and it isn't the script's
> size: Python loads all of it in about 0.15 s. The time goes on waiting for
> Windows. One scan reads 12 areas through about 50 separate sources, including
> a full Plug and Play device walk, Authenticode signature checks and about six
> PowerShell launches that each cost roughly 1.4 s of CPU. Sensor.py runs its
> collectors in parallel, so most of that overlaps; the rest is limited by CPU,
> and other programs running at the same time move a scan around within that
> range. On a 4-core machine: about 9.5 s at best, 12–18 s typically.

---

## Why it exists

Antivirus asks whether something malicious is running. Sensor.py asks a
different question: **which protections could this machine have, and which
does it actually have?**

That gap is worth knowing even when the hardware can't close it. BitLocker off
on a machine with no TPM is still reported. A machine with no IOMMU, and so no
defence against DMA attacks through its ports, is still reported. Someone who
bought the machine deserves to learn what protections they could have had.

It reports a gap only between the current state and a better state that can
actually be reached. Turning off an optional feature that *reduces* attack
surface is not a gap. That's why a biometric framework disabled by policy is
reported, but never flagged as a weakness.

Most importantly, Sensor.py reports **the limits of its own knowledge**. When it
cannot establish a value, because a read was denied, a query failed or a source
was missing, it says `undetermined (not established)`. It never shows that as
"absent" or "off", anywhere in the report. A tool that quietly turns "I couldn't
check" into "you're fine" can't be trusted, and that distinction is the reason
this report can be.

---

## What it checks

Every source below is read, never written. Each one appears by name in the
report's source list (`--collectors`), and **Trust** says which layer you are
trusting when you believe the answer.

| Area | What it reads | Trust |
|---|---|---|
| **Identity devices** (`pnp`) | The Plug and Play device tree for the Sensor, Biometric, SmartCardReader and Infrared classes, plus Camera and Image to catch Windows Hello IR cameras; per-device manufacturer, driver version and date, hardware IDs, problem code and location | OS |
| **TPM** (`tpm`) | `Get-Tpm` and `Win32_Tpm`; whether TPM owner authorization is stored locally (presence only, the value is never read); TPM policy | OS |
| **BitLocker** (`bitlocker`) | Volume protection status, encryption method and key-protector *types*; never recovery keys | OS |
| **DMA and Thunderbolt** (`dma`) | Kernel DMA Protection via `Win32_DeviceGuard`, checked against the ACPI IOMMU tables (`DMAR` for Intel VT-d, `IVRS` for AMD-Vi); DMA policy and BitLocker's DMA bus exceptions; Thunderbolt and USB4 devices, including ones no longer attached | Firmware |
| **Software-defined radios** (`sdr`) | Known SDR and DVB-T devices (RTL2832, HackRF, bladeRF, LimeSDR, USRP, Airspy, SDRplay and others) by USB vendor and product ID; not a full USB history | OS |
| **Generic drivers** (`drivers`) | Driver service entries and third-party driver packages (`%WINDIR%\INF\oem*.inf`) | OS |
| **Interception surface** (`interception`) | Filter drivers inserted above or below the real driver for keyboards, mice, HID, biometric, smart-card, sensor, camera and imaging devices; Windows Biometric adapter registrations | OS |
| **Boot integrity** (`boot-integrity`) | Kernel code integrity, memory integrity (HVCI), test signing and debug mode, read from the kernel; the vulnerable-driver blocklist; the boot configuration (`bcdedit /enum {current}`) | Kernel |
| **Low-level hardware access** (`hardware-access`) | 39 known drivers that give user programs access to physical memory, CPU registers or I/O ports (WinRing0, RTCore64, gdrv, AsIO, mhyprot, several anti-cheat drivers and others): installed or not, running or not, Authenticode signature and signer, leftover device nodes, and which running programs share their folder | OS |
| **Firmware surface** (`firmware`) | ACPI tables, including `WPBT` (firmware that drops a program into Windows at boot) and `WSMT` (SMM protections); the `wpbbin.exe` that `WPBT` can drop; SMBIOS; firmware resource registrations; the WMI-ACPI bridge; BIOS and CPU descriptions | Firmware |
| **Smart-card certificates** (`certificates`) | Personal certificates in the current user's and the machine's stores, and how they got there; the certificate propagation service and policy. Private keys are never opened, so there is never a smart-card PIN prompt | OS |
| **Historical residue** (`historical`) | Devices in the identity and camera classes that were attached in the past, with their install and removal times; leftover Windows Biometric databases and account links; smart-card reader and card registrations | OS |

The report itself has eighteen sections: host, TPM, BitLocker, DMA/Thunderbolt,
source trust, interception surface, boot integrity, low-level hardware access,
firmware surface, smart-card certificates, generic driver and INF audit,
SDR/TV tuners, historical residue, device inventory, device risk notes,
posture gaps, findings, and collection errors.

---

## Reading the report

### Three states, everywhere
Every value is **present**, **absent**, or **`undetermined (not established)`**.
A failed read is never shown as a clean absence.

### Posture gaps, in three tiers
Where Sensor.py finds a weakness, it says how far away the fix is:

| Tier | Meaning |
|---|---|
| **A** | Fixable from Windows |
| **B** | Needs a firmware or BIOS change |
| **C** | Not available on this hardware; reported so you know what protection is missing |

All three tiers are highlighted: bold yellow on a terminal, or marked `>>` when
the output is redirected to a file.

**An undetermined value never produces a tier row.** Tier C says "your hardware
can't do this". Sensor.py won't say that about something it simply failed to
check, because that would tell you your machine lacks a capability it might
well have.

Sensor.py detects and reports. **Fixing anything is up to you**, and the tool
doesn't pretend otherwise.

### Source trust
Every answer comes from some layer of the system, and anything above that layer
can be fooled from below it. The report states, for each area, whether its
answers come from **firmware** (only firmware can lie), the **kernel** (a
kernel-level attacker can lie), or **OS state** (an administrator can change
it). An answer is only as trustworthy as the layer beneath it.

The JSON report contains everything the text report shows, and no flag changes
what goes into the JSON.

---

## Requirements

- **Windows 10 or 11, run from an elevated (administrator) terminal.** Most
  areas read keys and firmware interfaces a standard user can't open. Run
  without elevation, Sensor.py still runs, but it warns you and most values come
  back as "not established".
- **Python 3.11 or later.**
- **Windows PowerShell 5.1,** which ships with Windows. Sensor.py runs it only
  from `%SystemRoot%`, never through `PATH`.
- Optional: the `wmi` / `pywin32` packages for native WMI access.

## Usage

```powershell
python Sensor.py                          # text report to the terminal
python Sensor.py --format json -o out.json
python Sensor.py --findings               # the reasoning behind each finding
python Sensor.py --collectors             # every source by name, plus timing per area
python Sensor.py --only tpm,bitlocker,dma # run some areas only
python Sensor.py --skip historical        # leave one area out
python Sensor.py --fail-on high           # exit 1 if a High finding is present (for CI)
python Sensor.py --redact                 # hash the hostname and serials; keep only SID RIDs
python Sensor.py --diagnose               # run each PowerShell query alone and show its raw result
```

Area names for `--only` and `--skip`: `pnp`, `tpm`, `bitlocker`, `dma`, `sdr`,
`drivers`, `interception`, `boot-integrity`, `hardware-access`, `firmware`,
`certificates`, `historical`.

Other options:

| Option | Purpose |
|---|---|
| `--workers N` | How many areas are scanned at once. The default is the CPU core count, between 2 and 6; `1` scans them one at a time. |
| `--timeout N` | Seconds allowed per PowerShell query (default 30). |
| `--script-delivery auto\|stdin\|command` | How queries reach PowerShell. `stdin` keeps query text out of process-creation logs; `auto` (the default) checks whether stdin works on this machine and falls back to `command` if not. Passing `command` directly skips that check and saves about 1.5 s. |
| `--no-color`, `--no-related-cameras`, `--force`, `-v` | Run `python Sensor.py --help` for details. |

The report contains your hostname, user SIDs, BitLocker protector setup and a
full peripheral inventory. `-o` refuses to overwrite an existing file unless
you pass `--force`; save reports somewhere only you can read. Use `--redact`
before sharing a report.

---

## What it will never do

Sensor.py is for defensive and authorized use: incident response, threat
hunting, and reviewing the security of machines you own or are authorized to
assess. It does not:

- exploit anything, or disable any device
- write to the registry, services, firmware or TPM (no `Clear-Tpm`,
  `Enable-Tpm` or ownership changes)
- extract biometric templates, BitLocker recovery keys or private keys
- send smart-card commands beyond inventory
- make network connections

---

## Known limits

- **Tier B and Tier C rows have not yet been seen on real hardware.** The
  machines tested so far produce only Tier A gaps, so the other two tiers are
  checked against test data only.
- **Third-party filter drivers are flagged against a built-in list** of
  Windows' own filters. That list can't be confirmed complete from one machine,
  so an unfamiliar filter is worth a manual look.
- **Boot configuration parsing assumes English output** from `bcdedit`. It has
  not been tested on a non-English Windows install.
- **On some machines, sending queries to PowerShell over stdin silently fails.**
  The cause is not yet known. Sensor.py detects this and falls back to the
  command line automatically.
- **Thunderbolt and SDR detection have only been compared against the original
  queries on machines without those devices**, so their matching has not yet
  been confirmed against real hardware.

## Not yet covered

- **Secure Boot state.** Whether Secure Boot is on, and whether the firmware is
  in Setup Mode (no keys enrolled, so Secure Boot isn't enforced while still
  appearing supported). This is the next planned addition.
- **Self-elevation.** For now, start it from an elevated terminal.
- **Secure Boot revocation list (`dbx`) currency** and **measured-boot log
  parsing.** Both are larger projects.

---

## How it's built and tested

Sensor.py has been through nine rounds of adversarial review. A few rules came
out of that and govern every change:

1. **Never make a failure look like a clean negative.** A denied read is
   reported as denied, not as "nothing found".
2. **Expected values in tests come from the specification or from real machine
   output, never from the tool's own report.** A test that checks the tool
   against itself only proves it's consistent, not that it's right.
3. **"The machine says" means raw command output,** not the tool's summary of
   it.
4. **When two sources can answer the same question, ask both.** Firmware and
   registry, `Get-Tpm` and the registry, the driver blocklist and memory
   integrity, and the DMA policy each get cross-checked.
5. **Every three-state value is tested in all three states** before it reaches
   the report.

The test suites run on any platform, no Windows needed. They cover regression
history, replayed evidence from real machines, report layout under hostile
input, registry edge cases, attacker-controlled device names and redaction, the
tier logic, and parallel collection:

```powershell
python -m unittest discover
```

When a faster code path replaces an original query, `--diagnose` runs both on
your machine and compares them row by row. A speed-up is only kept once those
comparisons match.
