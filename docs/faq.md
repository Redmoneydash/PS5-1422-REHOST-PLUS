# FAQ

**What is this, in one sentence?**
A genuine PlayStation 5 14.22 kernel, booted on an ordinary PC under QEMU with no Sony
hypervisor — first to device-config (upstream), and in this fork **past the double-fault wall
into synthetic CPL3 userspace**, with a complete, honest account of everything that made it
possible. See [`../FINDINGS.md`](../FINDINGS.md).

**Is the kernel emulated?**
No. The PS5 and this PC share the same processor family (x86-64, AMD), so the kernel runs its own
code directly. What is reconstructed is the *environment* a console would normally prepare before
the kernel starts — see [glossary: rehost](glossary.md).

**Can I run it without a PlayStation?**
You can run the harness, but not the boot — you supply your own, legally obtained, 14.22 kernel
image (and, for the userspace path, your own plain-ELF64 binaries). This repository contains no
firmware. See [reproducing.md](reproducing.md) for what you need and
[provenance.md](provenance.md) for the artifact identities to check yours against.

**Can it run userland / programs?**
**Synthetic loader, genuine binary — partially.** ACTDSP (our GDB-side ELF
loader) runs plain ELF64 processes at ring 3 and services real syscalls — and
it can now load a **decrypted** Orbis ELF (kyty's `mini-syscore`), which runs
genuine Sony code at CPL3 and makes real syscalls (`#202 __sysctl`). The
kernel's own *embedded* init is SELF-encrypted (ciphertext → `#PF`), and
genuine SELF *exec* of external binaries needs the secure processor's
fused-key SM. Current wall: Orbis TLS/`%fs` init + the runtime env
(`sce*`/`/dev`/services). See `REAL_ORBIS_USERLAND.md`. Registered `FS-01`–`FS-09`
in the [synthetic register](synthetic-register.md).

**Can it boot Orbis / run games?**
Not yet. Two separate walls: (1) genuine Orbis binaries are **SELF**-encrypted and decrypt only
inside the secure processor's auth-manager SM (fused keys — no offline decryptor exists);
(2) even with plaintext, the full Orbis service stack (`mini-syscore`, `sce*` services, GPU)
isn't modelled. There is no game path here. See `SELF_DECRYPT_NOTES.md` §8 for the decrypt wall
and the ranked options.

**What is ACTDSP?**
The fork's synthetic exec path: a GDB-side loader that intercepts `execve`, builds user page
tables, maps a plain ELF64, and `iretq`s to CPL3. It exists because genuine SELF exec needs the
secure processor. It is *our* mechanism — treat its behaviour as an emulation decision, not
hardware fact. See [glossary: ACTDSP](glossary.md) and `V7_EXEC_AUTH_BYPASS.md`.

**Why boot it with no hypervisor? Isn't the hypervisor part of the console?**
It is — and running without it is the point. The hypervisor's role in the boot (the services the
kernel calls into) is answered directly by the harness and by modelled hardware in QEMU, which is
both simpler and more transparent than reproducing Sony's `lv1`. The hypervisor image was studied
to learn what those calls expect, but it is never executed.

**How do I know the boot is real and not a trick?**
Every run records the moment the kernel's own entry point executes
([glossary: the gate](glossary.md)); without it, the run is discarded. The complete logs in
[`../evidence/logs/`](../evidence/logs/) contain that checkpoint and every substitution the boot
relied on, each announcing itself — so a run is self-describing rather than something to take on
faith. The verification discipline is in [`../METHODOLOGY.md`](../METHODOLOGY.md) §2.

**What are the "62 patches"? Isn't a patched kernel a fake kernel?**
The patches don't change the kernel's logic; they supply the values the missing boot chain would
have provided, so the kernel's *unmodified* code runs. 62 is the baseline — the remainder that
stands in for parts of the console QEMU cannot be, such as a secure processor and its keys. The
fork adds a second class of substitutions on the exec path (`FS-xx`); each is listed and
reversible in the [synthetic register](synthetic-register.md).

**What do I need to run it?**
An AMD x86-64 host with nested virtualization, QEMU 8.2.2 built with the device models, the usual
build tools, your own kernel image, and (for userspace) your own plain-ELF64 binaries in `rootfs/`.
Full list and steps: [reproducing.md](reproducing.md).

**Did you reach the A53 / coprocessor?**
Partially — this is the frontier. The A53/MP4 ("Belize") coprocessor is mapped: PCI topology,
BAR2/mailbox, deci5s protocol, QEMU device models (`ps5_belize.c`), and a Unicorn A53 firmware
bridge (`a53_bridge.py`). Genuine `a53mm`/`a53io`/`mp40` attach and real BAR2 traffic are still in
progress. See `A53_QEMU_NOTES.md`.

**Can it decrypt SELF files?**
No — and that's a finding, not a gap. SELF decryption is performed by the secure processor's
Secure Module with fused keys; there is no software AES path and no offline decryptor. Emulating
the SEP can't yield real decryption without the keys. The practical route to plaintext Orbis is
dumping already-decrypted binaries from a live jailbroken console. See `SELF_DECRYPT_NOTES.md`.

**What about vulnerabilities — did you find any?**
Reaching device configuration exercises the kernel's device and driver code under a debugger,
which is the research purpose. Anything found is reported privately to the vendor through
coordinated disclosure and is deliberately not part of this release. This repository names no
flaw and includes no proof-of-concept.

**Is this legal?**
It is security research and interoperability analysis on firmware obtained for that purpose,
distributing no copyrighted code or keys and enabling no piracy. See
[provenance.md](provenance.md) for the full scope-and-legality statement. You are responsible for
obtaining any firmware you use lawfully in your own jurisdiction. Sony key material referenced
during research is redacted; you must supply your own.

**Can I build on this?**
Yes — that's much of the point. The [methodology](../METHODOLOGY.md) is written to be reused on
other versions or other targets, the [synthetic register](synthetic-register.md) and
[harness manifest](../harness/MANIFEST.md) tell you exactly where each stand-in lives and how to
retire it by modelling the real thing, and `FINDINGS.md` maps the fork's open frontier (real
SELF exec, the A53 bridge, Orbis boot).
