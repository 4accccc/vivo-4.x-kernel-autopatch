### APATCH WORKING ON 4.14.141+ !!!!!
<img src="https://github.com/user-attachments/assets/4320b1db-258d-468a-9246-7203604cafc8" width="20%" alt="APatch with LSPosed">
<img src="https://github.com/user-attachments/assets/a8e96218-0c4a-4824-b148-d261b15fbb57" width="20%" alt="Fully Read/Write Boot partition when in Android">



---
well, I have to admit that AI is much better at writing readme.md than me LOL   

---
# vivo-4.x-kernel-autopatch

An automated kernel patching tool for **vivo / iQOO devices running Linux 4.x kernels**.  
This tool is designed to simplify the process of patching restricted kernels so that **Magisk and root solutions can function properly**.

---

## Release Status

<img src="https://github.com/user-attachments/assets/4c1c2036-8fb4-4b97-9278-c6ccd0bbc113" width="25%" alt="English UI"> <img src="https://github.com/user-attachments/assets/80aefdff-197e-49f7-8dc5-9943963a9d8b" width="25%" alt="Chinese UI">
<img src="https://raw.githubusercontent.com/4accccc/vivo-4x-kernel-patch/refs/heads/main/after_patch.png" width="50%" alt="After patch result">

👉 **Downloads:**  
[GitHub Releases](https://github.com/4accccc/vivo-4x-kernel-patch/releases)

---

## ⚠️ WARNING

**Modifying a device kernel is inherently dangerous.**  
Incorrect patching may result in a **hard brick**.

If you:
- do not fully understand what this tool does, or  
- believe the tool may contain malware, or  
- are unwilling to accept the risks  

**DO NOT USE THIS TOOL.**

You have been warned.

---

## System requirements   
 (For legacy)  
 - Windows 10 (x64) / 11  
 - Android 9+

 (For CSharp release/debug)
 - Windows XP x86/x64 (with [OCA](https://github.com/shorthorn-project/One-Core-API-Binaries)) +   
 - .net 4.0.30319  
 - Android 9+

 (For Kernel4.9 (Python))
 - Python 3.11+
 - Uncompressed AArch64 Linux 4.9 kernel
 - Android 8+
---

## Kernel Version Compatibility

| Kernel Version | 4.9.77+ | 4.14.94+ | 4.14.98 | 4.14.141+ | 4.14.186 | 4.14.190 | 4.19.127 | 4.19.191 | 4.19.191+ |
| :--------------: | :------: | :------: | :-----: | :-------: | :------: | :------: | :-------: | :-------: | :-------: |
| **Status** |    ✔️³    |    ❓    |   ❓   |   ✔️   |   ✔️¹²   |   ❓¹   |   ✔️¹²   |   ✔️¹²   |   ✔️¹²   |

- ✔️ Tested and working
- ❓ Needs more user feedback
- ❌ Failed

**Notes:**
1. Mount fix caused a bootloop  
2. `vivo do_mount_check` patch required  
3. CSharp and Legacy cannot be used for Linux 4.9. Use `source/Kernel4.9/autopatch.py`.

👉 Feedback welcome:  
https://github.com/4accccc/vivo-4.x-kernel-autopatch/discussions/1

---

## Features

✔ Automatically unpack `boot.img`  
✔ Automatically extract and patch kernel  
✔ Automatically repack `boot.img`  

### Additional functionality

- Automatically detects **Linux kernel major version**  
  - Warns user if kernel is **not 4.x**
- Automatically decompresses compressed kernels
- **Mount fix patch is optional**
- Optional patch for  
  [`/system → /syswxl`](https://github.com/wuxianlin/build_magisk_vivo/blob/aa744fc5d7a1cb6c1d44071651a745a80bba8e13/patches/Magisk/patch_vivo_do_mount_check.diff#L9)  
  required for Magisk on some models

---

## Project Status

This tool is **feature-complete** and **no longer under active development (except debug)**.

⚠️ Important:
- This tool **ONLY patches the kernel**
- It **does NOT fix** issues caused by:
  - SELinux
  - init scripts
  - vendor framework restrictions
  - non-kernel components

If the patch does not work for your device, consider using **Magisk SUU** instead.



_~fxxk you vivo, fxxk you bbk, look at what you've done~_

---

## How to compile?

### CSharp
For release:   
~~~
csc /optimize+ /out:main.exe main.cs   
csc /optimize+ /out:patch.exe patch.cs   
~~~   

For Debug:   
~~~
csc /define:DEBUG /optimize- /debug /out:main.exe main.cs   
csc /define:DEBUG /optimize- /debug /out:patch.exe patch.cs   
~~~

### Legacy (PowerShell)
(Use ps2exe)
~~~
ps2exe -inputfile main.ps1 -outputfile main.exe
ps2exe -inputfile patch.ps1 -outputfile patch.exe
~~~

### Kernel 4.9

Use this Python tool for Linux 4.9, **not CSharp or Legacy**.
Requires Python 3.11+ and an unpatched, uncompressed AArch64 kernel (not `boot.img`).

```sh
python3 -m venv .venv
.venv/bin/python -m pip install -r source/Kernel4.9/requirements.txt
# Apply all patches (recommended)
.venv/bin/python source/Kernel4.9/autopatch.py kernel.raw kernel-patched.raw
# Or select some patches manually
.venv/bin/python source/Kernel4.9/autopatch.py kernel.raw kernel-patched.raw --patches 12346
# Or select automatically for 64-bit Magisk 24
.venv/bin/python source/Kernel4.9/autopatch.py kernel.raw kernel-patched.raw --magisk-version 24 --bits 64
```

Which patches do I need?

**Recommended: apply all P1-P6 patches to keep things simple.**

OR：

| Version | Bitness | P1-P4 | P5 | P6 |
|---|---|---|---|---|
| Magisk <= 24 | 32 | Required | Not needed | Not needed |
| Magisk >= 25 | 32 | Required | Required | Not needed |
| Magisk == 24 | 64 | Required | Not needed | Required |
| Magisk >= 25 | 64 | Required | Required | Required |

### IMPORTANT SAFETY NOTICE

During execution, this tool will:
 - Unpack boot.img
 - Generate temporary kernel files
 - Create multiple temporary files
 - Automatically clean up the current directory after completion

Therefore:

### STRONGLY RECOMMENDED
Please run this tool ONLY inside an independent temporary folder!

For example:   
  D:\temp\   
  C:\Users\xxx\Desktop\temp\   
  ......

Do NOT:
 - Run it directly from the desktop
 - Run it inside a directory containing important files
 - Run it from the system drive root directory
 - Run it directly inside the downloads folder

Otherwise, important files in the current directory may be accidentally deleted!

---
## Credits

- [romanovj](https://github.com/romanovj) — kernel restriction solutions (su, mount fix)
- [wuxianlin](https://github.com/wuxianlin) — `do_mount_check` patch
- [radare2](https://github.com/radareorg/radare2) — reverse engineering framework
- [Magisk](https://github.com/topjohnwu/Magisk) — boot image unpacking and repacking
- [LoveRedscholar](https://github.com/LoveRedscholar)  
  & [Nevoraa](https://github.com/Nevoraa) — multi-device testing
  & [LeadroyaL](https://github.com/LeadroyaL) — 4.9 kernel patcher contributor
- ~[vivo Open Source](https://opensource.vivo.com/Project) — useless shit~   


## Disclaimer

This project does **NOT** provide or distribute any proprietary exploits, confidential information, or undisclosed vulnerabilities.

All patching methods used by this tool are:
- **Publicly known**
- **Independently researched**
- **Previously published** in open communities

This project merely **automates an existing manual process** using publicly available tools and techniques.

The author:
- Does **not** claim ownership of the underlying methods
- Does **not** bypass any server-side or account-based protections
- Does **not** provide any commercial service

This tool is provided **for research and educational purposes only**.

Users are solely responsible for:
- How they use this tool
- Any damage to their devices
- Any legal consequences resulting from misuse

If this project violates any policy or local regulation, please open an issue for discussion.

