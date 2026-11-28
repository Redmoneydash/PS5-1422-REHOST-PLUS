# PS5 14.22 rehost — A53 (a53mm/a53io) emulation notes

Goal: emulate the A53 coprocessor (ARM64) in QEMU via Unicorn so the
14.22 kernel's a53mm/a53io drivers succeed and mini-syscore can use them.

## Status: recon done, device model NOT yet built. Multi-session effort.

## VA mapping (kernel_raw_1422.bin)
- `VA = file_offset + 0xffffffff80200000`  (verified via "a53mm" name ptrs)

## a53mm module (the memory-manager / command-ring driver)
- module-name string "a53mm" @ file 0x132bd99 -> VA 0xffffffff8152bd99
- moduledata @ file 0x2580c68 (VA 0xffffffff82780c68): name + modevent
- **modevent = 0xffffffff80a2ef80** (via thunk 0xffffffff80470a40 -> jmp)
  - cmd==0 (MOD_LOAD) -> `call 0xffffffff80a2f000` = INIT; eax!=0 -> MOD_LOAD error
  - cmd==1 -> unload/cleanup path
- **init = 0xffffffff80a2f000** — HUGE function (~0x80a2f000..0x80a31000+),
  full driver bring-up: allocs 0x9a0 softc, 32 per-index slots (loop r14<0x20),
  many resource-map calls, device registration, thread creation.
  Returns error via r14d->eax at ret 0xffffffff80a2f7ab.
- **MOD_LOAD fails error 16** on our boot (serial line ~580).

## a53mm init resource mapping
- Calls `0xffffffff809bd010` (resource map/alloc) with rsi=[rip+global],
  edx=size, rcx=name-string, r8d=1. Sizes seen: 0x4000000, 0xc000000,
  0x50000, 0x850000.
- Resource-name strings decoded from lea targets: pagetable, rings,
  MMDriverParam, admincmdbuf, MMTrcTail, iommu, s_dma0_rb, admincmd,
  MMRing, iommummio — MATCHES the 13.60 MP4 resource table.
- **The rsi physical addresses are ALL 0 in the image** — globals
  0xffffffff83cb8380..0x83cb8b40 are BSS/runtime-populated by a SEPARATE
  device-probe/resource-discovery function (NOT written inside init).
  => A53 addresses come from a runtime device description, not hardcoded.

## Boot ordering (serial1422s157r6.log)
- ~544 "fake a53io ctrlr is loaded" / "a53io driver is loaded"
- ~552 "a53io_load: ariel_init_bc() returned: 0x6"
- ~556 "a53io_mp4_dmamap: a53ring_map_mp4() failed: 6"
- ~560 "a53io write throttling is ready"   (partial a53io works)
- ~580 "MOD_LOAD (a53mm) error 16"
- ~596 "start_init: trying /mini-syscore.elf"
- Other modules also fail (dce/pcist/av_control=6, sbl/vcn/camera/srtc=45) — normal.

## Existing a53io harness work (session_inject_v5.sh)
- a53io_load @0x807c20fa -> initialize_naps FUN_807c4770 does
  bus_dmamap_create x440 needing NAPS bus_dma_tag at DAT_838e79b0.
- Harness injects fake NAPS tag @ scratch 0xffffffff84030000 (impl
  0xffffffff81d19a10, nsegments=1) -> a53io_load SUCCEEDS, but "leaves the
  a53io controller fundamentally absent -> runtime request handlers fault".

## A53 firmware (13.60 only — NO 14.22 fw yet)
- `/root/ps5-jb` (win: C:\Users\Owner\Desktop\Sony\ps5-jb\):
  - a53_1360_full_v2.bin  (786432 B raw SRAM image, ~551KB real code)
  - a53_1360.bin / a53_1360_full.bin / a53full.bin / a53img*.bin
- a53emu harness: ps5-jb/a53emu/{a53emu.py (raw .bin @base0),
  a53elf.py+a53run.py (a53.elf ELF loader + sysreg/MMIO emu)}
- a53.elf = ps5_dumps/mp4_fw/7.61/7.61_mp4/a53.elf (1186296 B, 15 segs, entry 0)
- Unicorn 2.1.4 + capstone installed; libunicorn.so.2/.a + headers in
  /usr/local/lib/python3.14/dist-packages/unicorn/{lib,include}
  -> linkable into custom qemu-8.2.2-src build.

## Firmware behavior in Unicorn (a53run.py Runner)
- Runs from ~0x2000, reaches steady poll loop ~pc 0x6000c04.
- ZERO MMIO in steady state -> polls shared RAM rings (doorbell-triggered
  emulation is viable; no continuous MMIO storm).

## Device-model pattern (qemu-8.2.2-src)
- Existing: hw/misc/ps5_belize.c (belize-glue HPET, ari-stub PCIe).
- New ps5-a53 device: MemoryRegion for SRAM + MMIO r/w handlers;
  link libunicorn; doorbell write -> uc_emu_start bounded.

## CRITICAL PATH / OPEN QUESTIONS
1. WHERE does a53mm get its resource addresses? (device description source:
   Sony param-TLV / device tree / ACPI / registry — the harness already
   handles param-TLV @PA 0x9B000). Must find to know what QEMU must provide.
2. a53mm init error-16 exact source (which resource/step fails).
3. A53 MMIO/doorbell map the driver expects (BARs -> CPU phys addrs).
4. 14.22 A53 firmware availability (only 13.60 now) + protocol compat.
5. Firmware's own needs: GIC/timer/IOMMU/DMA the x86 side must satisfy.
6. Command-ring shared-memory + head/tail + doorbell protocol (13.60 notes
   in ps5-jb/A53_NOTES.md: rings IOMMU 0x50c00000, doorbell 0x22c1000+iVq*0x1000).

## ERROR-16 ROOT CAUSE (traced this session)
- init ret path: `mov eax,r14d` @0x80a2f79a; error set `mov r14d,0x10` @0x80a2f78b.
- Trigger: init calls `0x808eb880` TWICE (allocs stored to softc 0x83cb8318 /
  0x83cb8320); if either returns NULL -> error 16. Confirmed via hbreak @init
  entry 0x80a2f000 (caller/ret=0x80a2ef97 = modevent) + post-run dump.
- `0x808eb880` = param-marshalling wrapper -> `0x808eb1b0` (builds object w/
  vtable, tag "a53mm", param 0x1ff) -> `0x80b11ba0` (allocs 0x178 obj) ->
  `0x80e34bd0` = GENERIC kernel malloc (should NOT fail on 0x178).
- => NULL comes from a LATER check inside 0x808eb1b0 (a memory domain/arena or
  resource the A53 needs), NOT raw OOM. NEXT: break @0x808eb880 ret / inside
  0x808eb1b0 to find which sub-check NULLs (likely A53 dedicated mem domain).
- CORRECTION: resource globals 0x83cb8380-0x83cb8408 stay 0 FOREVER (3 hw
  watchpoints armed @init entry never fired; post-init still all zero). They
  are NOT physical addrs — descriptor-init 0x809bd010 stores addr=0 legitimately.
  Device-desc theory WRONG. 0x809bd010 = resource-descriptor initializer
  {name[0x20]@+0, type@+0x20, addr@+0x38, size@+0x40}.

## ERROR-16 ROOT CAUSE — PRECISE (this session, confirmed live)
- init error path: `mov r14d,0x10` @0x80a2f78b, reached ONLY via `je` @0x80a2f14b.
- Trigger @0x80a2f143: `call 0x80e4b260` returns rax; `test rax,rax; je ->err16`.
- `0x80e4b260` = `mov rax,[rip]->0xffffffff8402eb88 ; test rax; je ret0 ;
  ret [rax+0x18]`. So it returns A53-device-softc[+0x18], or 0 if softc==NULL.
- LIVE CONFIRMED: at a53mm init entry, `[0xffffffff8402eb88]=0x0`, and a hw
  watchpoint on it NEVER fired across the whole boot -> device softc NEVER set.
  => A53 device is NEVER enumerated/attached. (CORRECTION: earlier I typo'd the
  global as 0x8412eb88; correct is 0x8402eb88 = a53io device softc region.)

## THE DEVICE ATTACH (who SHOULD set the softc)
- Sole writer of 0xffffffff8402eb88: `mov [rip],rax` @0x80e502d8 inside func
  0x80e502b0. That func: rdi=device; call 0x804baa20(malloc)->softc; store to
  global; softc[0]=device; init fields; call 0x80d2f940 ... (device ctx setup).
- 0x80e502b0 is reached via linker stub 0x80468740 (`jmp` thunk), itself stored
  as a func-ptr in registration tables @0xffffffff80f3b850 & 0xffffffff810ca778
  (linked-list of {stub,impl} device-op nodes, ctx ptrs 0xffffffff81d18xxx).
- => it is a registered device callback invoked by device enumeration. It never
  runs because the A53 device node is never created.

## DOWNSTREAM (once softc exists)
- a53io_load @~0x807c1f00: bus_alloc_resource(0x80e34990)+bus_map(0x807c4110)
  for regs, then `call 0x80bc7020` = REAL A53 ctrlr attach; on softc==NULL it
  returns err -> a53io falls back to "fake a53io ctrlr" (what we see in serial).
- 0x80bc7020 (on success) maps A53 MMIO via 0x80e43f80 at offsets
  0x24000 / 0x8000000 / 0x40000 (the A53 register windows).
- 0x80e4b280 (adjacent) does PORT I/O: `in eax,dx` at port 0x10500+[softc+0x10]
  and 0xf1000+... -> A53 also has an X86 IO-port interface, not just MMIO.

## THE BLOCKER = DEVICE ENUMERATION (Sony-proprietary)
- No DTB (no 0xd00dfeed), no "sony,"/"amd," compatible strings in kernel.
- Kernel DOES have PCI (pcie_*, pcib_acpi, ECAM 0xfd50xxxx) but ariel/a53 is a
  CUSTOM coprocessor iface (port-IO+MMIO), not a PCI function -> not QEMU-PCI.
- A53 device node must be created by Sony's device framework from a declaration
  we have not located (device table / SBL-passed devinfo / custom bus).

## BLOCKER ROOT = ACPI DEVICE DECLARATION (confirmed via serial)
- serial1422s157r6.log shows `ACPI APIC Table: <BOCHS BXPC>`, `acpi0`,
  `pcib0 <ACPI Host-PCI bridge>`, `pci0 <ACPI PCI bus>` — the kernel DOES
  enumerate ACPI, but the tables are QEMU/SeaBIOS GENERIC (BOCHS), describing
  PC hardware only. NO PS5 devices (no A53/ariel node) exist in them.
- Kernel has full ACPI AML parser (_HID/_CID strings present). The A53 device
  is declared in PS5's real ACPI DSDT (or Sony devinfo), which we do NOT provide.
- ps5dump OS partitions (system/system_ex/system_data/preinst .img) contain NO
  plaintext ACPI tables; PS5UPDATE1.PUP.dec is compressed/structured (no raw
  RSDP/DSDT signatures in first 400MB).

## DRIVER IDENTITY (this session)
- The low-level A53/coproc driver module = **"mp4"** (VA ~0x80e4xxxx-0x80e6xxxx):
  strings mp4_coredump, mp4_map_iommu_full_discont, SceMp4CdevMtx, /dev/mp4,
  /dev/mp4/dump, mp4_iodump, mp4_queue*, mp40:%s instance names.
- Device ops table (reg @0xffffffff80f3b850 / 0xffffffff810ca778):
    probe  0x80e50150  = queries device via method-dispatch (edx=2,edx=3),
                         validates magic 0x1022/0x13ef -> returns match/no-match
    attach 0x80e502b0  = mallocs softc -> stores 0xffffffff8402eb88 (a53mm ctx)
    0x80e519a0 = stub ret0 ; 0x80e519b0 = subsystem init chain
- Sibling drivers: "a53io","a53mm","decid","deci5s" are SEPARATE modules that
  consume the mp4-provided A53 context (softc[+0x18]).
- No Sony-specific ACPI _HID found (only generic ACPI000x/PNP0xxx) -> the mp4
  device is likely declared via a CUSTOM Sony devinfo/bus OR an unusual _HID,
  NOT a standard ACPI device. Enumeration mechanism still unconfirmed
  (ACPI _DSM vs custom bus) — the probe's method-dispatch (r15=[tab+idx*8])
  is consistent with EITHER ACPI _DSM OR a custom device-method table.

## DEVICE REGISTRATION TABLE (found this session)
- Static table of `{count=0x8, name_ptr, methods_ptr}` entries @
  0xffffffff80ef0140+ (data). Entries seen: 'az','mp4','xhci0','xhci1','acp',
  'sctpnat' — a driver/device registration list. mp4's methods ptr =
  0xffffffff8108a978 (currently all-zero in image = runtime-populated).
- A second {name,impl} table @0xffffffff810ca760+ pairs linker stubs
  (0xffffffff804687xx jmp-thunks) with impl ptrs 0xffffffff81d18xxx — the
  device-op linked list that includes probe 0x80e50150 / attach 0x80e502b0.
- "mp4" name string @ file 0x13d199b -> VA 0xffffffff815d199b (other "mp4"
  strings at 0x13507d2/0x136153e/0x136b872/0x13edfbd are devfs/log strings).

## DEVICE PROBE DETAIL (0x80e50150)
- Gets device ctx via 0x804bb9f0; does NAME-BASED method dispatch:
  `[tab + selector*8]` entry, `cmp [entry], name_str`, call `[entry+8]` with
  edx=2 then edx=3 (two method queries), validates returned magic
  (xor 0x1022 / 0x13ef). Returns eax=6 on match else 0.
- The method-name strings resolve into a data struct (not plain C-string) —
  consistent with ACPI _DSM-style OR a custom named-method table. UNRESOLVED
  whether ACPI or custom bus.

## CONSOLIDATED A53/MP4 HARDWARE SPEC (from ps5-jb/A53_NOTES.md, 13.60)
This is the device model QEMU must implement once enumeration is solved:
- Devices on real HW: /dev/a53mmsys, /dev/a53io, /dev/a53mm(EBUSY), /dev/mp4(dir
  w/ dump, dump_for_decid). Kernel drivers: a53io, a53mm, mp4, decid, deci5s.
- Command rings: IOMMU 0x50c00000, KernelShared cfg @ MMDriverParam (PA
  0x7f800000/IOMMU 0x50800000, magic 0xfedcba98 @+0x28). rings resource
  {PA 0x6200000, dmapVA 0xffffff80a44e0000, IOMMU 0x50c00000, size 0x10000}.
  ring+0x0-0x8000 = cmd data; ring+0x8000 = head/tail ctrl. Active input rings
  0,9,11,12,13; element=u32.
- IOMMU map: g6d5_fix PA 0x60000000->IOMMU 0x50000000; iommu_mmio PA
  0xfdd88000->IOMMU 0x50e00000; sdma mmio/rb -> 0x51000000/0x51200000/
  0x51400000/0x51600000. IOMMU regs base phys 0xfdd80000/0xfdd88000.
- Doorbell/ring MMIO: per-VQ base 0x22c1000+iVq*0x1000 (+0x04 tail_lo,
  +0x08 head_lo, +0x14 doorbell-write). Also 0x22e1000 variant.
- a53io/a53mm ioctl set (group 0xAC): CALL_INDIRECT_BUFFER=0xC030AC03 (submit),
  GIVE_DIRECT_MEM=0xC030AC02, MAPPER_QUERY_PA=0xC018AC0B, etc.
- mp4 resource names (from a53mm init): pagetable, rings, MMDriverParam,
  admincmdbuf, MMTrcTail, iommu, s_dma0_rb, admincmd, MMRing, iommummio.
- a53io MMIO map offsets seen in 0x80bc7020: 0x24000/0x8000000/0x40000;
  low-level port I/O 0x80e4b280: ports 0x10500+[softc+0x10], 0xf1000+.

## DUMP / IMAGE INVENTORY (this session's survey)
- /mnt/g/PS5UPDATE.PUP (~1.26GB, SLB2 hdr) ; PS5UPDATE1.PUP.dec (~1.25GB,
  decrypted binary hdr — firmware pkg, compressed/structured, NO raw ACPI sigs
  in first 400MB).
- /mnt/g/mp4/softc.bin (4096B — possible softc snapshot, starts w/ kernel ptrs).
- /mnt/g/ps5dump/*.img: system.img, system_b.img, system_ex.img,
  system_ex_b.img (EXFAT, mountable), system_data.img (UFS, NOT mountable via
  WSL), preinst.img. OS partitions — peripheral fw under etc/{aston,bond,
  hunt,leonardo}; NO a53/ariel/mp4 fw by filename; NO plaintext ACPI.
- /mnt/c/Users/Owner/Desktop/Sony/ps5-jb/a53emu/{a53emu.py,a53elf.py,a53run.py}
  — Unicorn A53 harness (a53_1360_full_v2.bin boots; a53.elf ELF loader).
- Kernel: /root/ps5-1422/kernel_raw_1422.bin ; VA=fo+0xffffffff80200000.

## HARNESS STATE (session_inject_v5.sh)
- Armis hw watchpoint on 0xffffffff8402eb88 (never fires = softc never set).
- A53MM-INIT-HIT dump @0xffffffff80a2f000 logs softc ptr + 0x83cb83xx globals.
- a53io NAPS-tag inject (scratch 0xffffffff84030000) already lets a53io_load
  pass but leaves ctrlr absent -> "fake a53io ctrlr" in serial.
- Run logs: run_a53devwp{,2,3}.out ; gdbstep1422s157r6.log ; serial1422s157r6.log.

## PS5 BIOS DUMP (user-provided, NEW LEAD)
- File: C:\Users\Owner\Downloads\PS5 Disk Edition EDM-010 (CFI-1015A)
  working BIOS.bin — 2MB PS5 boot firmware (NOR flash). Header "SONY COMPUTER
  ENTERTAINMENT INC." at 0x0.
- Layout: high-entropy (packed/encrypted) regions 0x10000-0xeffff (~900KB main
  fw); SLB2 packages @0x4000,0x82000,0x100000,0x110000 (0x100000 & 0x110000 are
  identical 32KB ARM64-looking blobs, backup pair). Rest is 0xff/sparse.
- "SLB2" = Sony firmware-package magic (same family as PUP). Tags inside:
  C0050100, C0058100.
- Address-immediate hits in SLB2 code: 0x51000000(sdma IOMMU)@0x103e76/0x105dfa,
  0x50000000(iommu)@0x10200a/0x102482, 0x60000000(g6d5 PA)@0x4021/0x82021 —
  suggests device-init/IOMMU-setup code references the A53 resource map.
- BUT: ARM64 disasm at those offsets is misaligned/garbage; payloads are
  packed/encrypted (Sony custom). NO plaintext ACPI/devinfo/device strings.
- VERDICT: real boot firmware w/ device-init code, but extracting the A53
  device DECLARATION needs firmware decrypt/decompress + ARM64 RE of the
  device-init path — large effort, uncertain payoff (devinfo may be generated,
  not stored). Keep as reference; do NOT block on it.

## ABSENT-DEVICE LANDSCAPE (from SYNTH patch ledger in serial log)
The harness already REFUSE-patches every absent Sony device to fail-soft.
This maps exactly which SoC devices QEMU lacks — A53/mp4 is ONE of them:
- P41 pcist: "PS5 SoC PCI devices AMD 0x1022:0x13df/0x13e4 + Sony
  0x104d:0x90eb 'titania f0' are CATEGORICALLY ABSENT in QEMU -M pc" -> pcist
  REFUSE (ENXIO). The SoC PCI domain bridging to coprocessors is NOT modeled.
- P39 MP1/SMU: softc DAT_84033330 NULL (writer never ran = absent MP1/SMU fw)
  -> register-primitive REFUSE.
- P45 SIE-IOMMU: softc *(0xffffffff83783a70)=NULL (absent IOMMU/northbridge)
  -> SYSINIT PASID-bind GUARD.
- P36-38/P42/P44: GPU/display stack (gbase/dce/av_control/cam) REFUSE — no GPU.
- P43 sbl_sm_service: secure-processor absent -> err45.
- PRESENT (real, via belize/QEMU model on pci1): tpcie0 Titania PCIe glue,
  fcram0 Titania DRAM, hpet_pci0 Titania HPET. So partial Titania exists but
  NOT the SoC-PCI domain that hosts coprocessors.
- _mp4_interaction_setup() RAN ("finished. Shadowing is disabled") -> the mp4
  MODULE loads/inits its interaction layer, but the mp4 DEVICE node (the
  coprocessor) is never created -> attach 0x80e502b0 never runs -> softc NULL.
- => mp4/A53 is a SoC coprocessor behind the ABSENT SoC-PCI/custom device
  domain. Same disease as MP1/IOMMU/pcist. To get it: model the SoC device
  path that declares+attaches mp4, THEN the A53 MMIO/doorbell/rings.

## MP4/A53 DEVICE INTERFACE (from ps5-jb/elfs/upstream/mp4rw_full — GOLD)
Userland MP4 R/W research source. Documents the REAL device node + MMIO protocol.
- Device is a kernel device node nameunit **'mp40'** (bswap32 'mp40'), instance 0.
  Found by walking `bus_data_devices` global linked list (devlink). Root='root'.
- device_t offsets: DEVLINK(next)=+0x18, NAMEUNIT(ptr to 'mp40' str)=+0x58,
  SOFTC=+0x88. nameunit is a ptr; *nameunit == 'mp40' (bswapped).
- Device reached via **ZCN_BAR2**: mp4sc+0x18 -> resource -> +0x10 = bushandle =
  mapped BAR2 base (`zcn_bar2`). "ZCN" = SoC interconnect; BAR2 naming => likely
  a PCI/SoC-MMIO BAR. THIS IS THE HOST->A53 MMIO WINDOW.
- BAR2 scratch regs (C2P = coprocessor doorbell args):
    zcn_bar2+0xf6000 = COMMAND   (write cmd -> kick coprocessor)
    zcn_bar2+0xf7000 = ARG1      (buffer_iommu >> 32)
    zcn_bar2+0xf8000 = ARG2      (buffer_iommu & 0xffffffff)
    zcn_bar2+0xf9000 = ARG3      (buffer_size)
  softc fields: +0x160 reqnum, +0x164 current_command.
- Coredump cmd = 0x20303000 via /dev/mp4/dump ioctl
  (MP4_DUMP_SYSCORE_START_MP4DUMP / _UNKNOWN_ALTER_STATE / _FINISH).
  Flow: fill coredump buffer w/ deci5s pkt -> set state/flags -> write args+cmd
  to BAR2 -> kevent fires on completion.
- deci5s protocol ('PD5s' magic) = the A53 DEBUGGER cmd protocol:
  READ_MEMORY=0x1040021, WRITE_MEMORY=0x1040031, GET_REG=0x1050020,
  BREAK/CONTINUE/STEP, HW/SW breakpoints, ADDRESS_TRANSLATION=0x1200011,
  MP4_GET_MSGBUF=0x1190201. Targets: KERNEL=0x80FF0180, MP4=0x80FF0201.
  hdr: magic,self_size,packet_size,src,dst,protocol_id(SDBGP=0x20000201),
  attr,user_data,timestamp. This is how host issues A53 debug cmds.
- A53 firmware (a53.elf) found at EL3 phys addrs tried: 0x88100000,
  0x88440000, 0x8a00000 (mp4_read of ELF). coredump buf ~0x200000.
- Auth: SYSCORE_ID=0x4800000000000007, DECID_ID=0x4800000000010003.
- Kernel offsets per-fw in mp4rw_offsets.c (allproc, bus_data_devices).
- => For QEMU: need 'mp40' device enumerated (parent bus TBD - BAR2 suggests
  PCI/SoC-interconnect), BAR2 MMIO window w/ +0xf6000 cmd + arg regs, a
  coredump buffer (IOMMU-mapped), deci5s pkt handling, completion IRQ.
  Bridge: on cmd write -> hand buffer to Unicorn A53 fw -> it runs deci5s ->
  raise completion. THE DEVICE MODEL SPEC IS NOW CONCRETE.

## CONCRETE PATH FORWARD (ranked)
  A) Obtain PS5's ACPI tables (DSDT declaring the A53 _HID/_CID + _CRS resource
     addresses) from boot firmware (PUP extraction) or a firmware/boot dump,
     then inject into QEMU's ACPI table generation (replace/extend SeaBIOS
     tables) so acpi0 creates the A53 device node -> attach 0x80e502b0 runs.
  B) Hand-craft an A53 ACPI device node (need the _HID/_CID + _CRS the a53
     driver matches) and inject into guest ACPI tables pre-enumeration.
  C) "make-it-exist" GDB injection of the attach chain (fabricate softc) —
     bypasses enumeration but still needs MMIO/IO-port model + firmware.
  D) Accept A53 absent; kernel already reaches userland + mini-syscore.
NEXT: determine the A53's ACPI _HID/_CID + resource map (from PS5 DSDT or by
reversing the a53 driver's ACPI match), then pursue (A)/(B).

---

## MP4/A53 = PCI DEVICE — CONFIRMED (2026-11-24, gangg111/ps5-a53-1360-research + linux-hardware lspci)

BREAKTHROUGH: MP4/A53 is a real PCI function, not an opaque custom node.

### PCI identity / topology (real PS5, firmware 13.60/14.x)
- PCIe root complex: AMD "Ariel" `1022:13e0` (PS5 I/O die). Buses 00/20/40.
- AMD Ariel devices `1022:13xx`: IOMMU=`1022:13e1`, encrypt=`1022:13ec`/`13ef`, HDaudio=`13eb`, USB=`13ed`/`13ee`, bridges=`13df`/`13e2`/`13e5`/`13f0`-`13f7`.
- Sony SoC blocks `104d:90xx`:
  - `90a1`=Aeolia RTC, `90cc`=Belize RTC, `90db`=Baikal RTC, `9107`=Salina RTC
  - `90ec`=Titania UART0, `90eb`=CXD90062GG (storage-class), `9105`/`9106`=Salina AHCI SATA, `9104`=Salina GBE, `9108`=Salina USB
  - **`90f3`-`9102` = 16 unnamed Sony "non-vga unclassified" devices = the SoC coprocessor bank; MP4/A53 is one of these**
- MP4 IOMMU requester/device-id = `0x2003` (AMD IOMMU devid, bus 0x20 dev0 func3 per gangg111).

### MP4 register window (from PCI config, NOT ACPI)
- BAR base = `0xfdd80000`, computed `(cfg48<<32)|(cfg44&0xffffc000)` — same formula as IOMMU.
- Mapped window `0xfdd80000`-`0xfdda0000` (0x18000). IOMMU regs at `+0x8000`=`0xfdd88000` (16kB, device-addr `0x50e00000` to MP4 fw); iommurb ring `0x51800000`/`0x2000`.
- BAR2 scratch/mailbox regs: `+0xf6000` cmd, `+0xf7000`/`+0xf8000`/`+0xf9000` buf IOMMU-addr-hi/lo/size, `+0xfa000` 2nd cmd channel. Coredump cmd `0x20303000`, cmds `0x20303002`/`0x20303003`.

### softc layout (13.60, verified)
- `+0x18` resource -> `+0x10` = BAR2 mapped VA (zcn_bar2)
- `+0x40` reg-map VA, `+0x48` BAR base `0xFDD80000` (magic to ID the driver)
- `+0x160` req counter, `+0x164` cmd, `+0x168` cmd2
- `+0x6a8` mbuf size `0x200000`, `+0x6b0` mbuf IOMMU dev-addr `0x70000000`, `+0x6b8` mbuf kernel VA
- `+0x440` SOFTC_DEV_A53IO (A53 device-addr reg), `+0x858`-`+0x870` state fields
- iface global: `kernel_text + 0x3DEEB58` (13.60) holds MP4 softc ptr (OFF_IFACE_A)

### Transport (deci5s/SDBGP)
- `/dev/mp4/dump` ioctls: START `0x800c410b`, ALTER_STATE `0x40184115`, FINISH `0x8008410f`, cmd `0x20303000`, 2MB buf.
- SDBGP: magic `0x73354450` "PD5s"; src `0x80ff0180`(kern)/`0x80ff0200`(MP4); dst `0x80ff0201`(A53)/`0x80ff0180`; proto `0x20000201`.
- READ_MEMORY `0x01040021`, WRITE `0x01040031`, GET_CONF `0x01010010`; results `0x02040021`/`0x02010010`; MEM_TYPE_PA_TO_EL3 `0x020000`.
- Result hdr 0x28B: self `0x28`, access/type `0x02010001`, addr, requested, transferred, status(0=ok,0x20=fail). Trust `transferred==requested && status==0`, NOT retcode.
- Big reads (>~4KiB) FAIL (status 0x20); use small reads, verify headers.

### A53 firmware
- banner `cex(1.1.2.01):Oberon-KDE 2026/07/17 02:22 releases/13.60 229358`, ver `0x13600007`.
- Readable A53 PA windows confirmed: `0x0`, `0x28000`, `0xb0000`; NOT `0xc0000`,`0x100000`+.

### Kernel device table (13.60 live dump)
- `bus_data_devices` = DATA_BASE + `0x2098228` (also `0x20981e8` variant); points to first device_t.
- Device-name/driver table entries `{pci_id_qword, name_ptr, handler}` 0x18B @ data `0x1cb2e0`+ (maps 0x104d IDs to block names).
- PCI-enum table `{vid,did,field,index}` 10B @ data `0xa66dd4`+ (all Sony 0x90xx IDs, sequential idx).
- `mp40` nameunit string at data VA `0xffffffff9f745d3e`; device_t fields: nameunit`+0x58`, softc`+0x88`, devlink`+0x18`.

### QEMU implication
MP4 is PCI-backed: model the Ariel PCIe root complex (`1022:13e0`) + put Sony `0x104d:0x90XX` coprocessor devices on the right bus, give MP4 a BAR at `0xfdd80000`, implement the BAR2 scratch regs + deci5s mailbox. The `mp40` nameunit suggests Sony ALSO has a custom device-creation layer naming it `mp40` (not a stock pciX:Y.Z name) — the enum table @`0xa66dd4` is the likely declaration source.

---

## SESSION UPDATE - A53 fw booted to deci5s loop + free-run blocker (this session)

### A53 firmware (Unicorn /root/ps5-1422/_a53smp.py) - BOOT COMPLETE
- Dual-core boot now reaches the deci5s command service loop (msi_wait_command
  polling 0x30f6000/0x30fb000). Was stuck at MMU init before.
- Unlocks this session: at-instruction emulation (stage-1 walk + ELF VA->PA),
  physical page tables @TTBR0=0x88000000, ASSERT_NOP (assert gate 0x118128->ret;
  MMU self-checks are pure verification, Unicorn does not enforce page tables
  for normal ldr/str), populate_mm4p @0x88000c00 (main_mp4_param_t, self_size
  0x248), C2P mailbox response, force-0 self-clearing status regs between slices.
- GOTCHA: uc.mem_write inside Unicorn hooks does NOT persist here.
- mm4p contract + command channel + deci5s protocol details in ps5-jb/A53_NOTES.md.

### QEMU mp4 device - EXISTS, untested end-to-end
- TYPE_MP4 in hw/misc/ps5_belize.c: BAR0(0x2000)+BAR2(0x100000) ZCN cmd window
  (+0xf6000 cmd,+0xf7000/8/9 args,+0xfa000 cmd2). Compiled into qemu-8.2.2 build.
- session_mp4.sh wires 3 mp4 instances (trc addr3.0, arl addr0.0 mf + 0.3).

### FREE-RUN BLOCKER (important)
- Any boot WITHOUT -S+gdb crashes at kernel trap 12 / Fatal double fault on the
  first kernel instructions - WITH and WITHOUT the mp4 device. _mp4test.sh
  free-run cannot reach device enumeration. The kernel NEEDS the gdb-orchestrated
  harness (session_mp4.sh) to survive early boot; mp4 enumeration is untested.

### NEXT
- Run gdb-orchestrated session_mp4.sh: does kernel enumerate mp4, attach
  device_t, touch BAR2? Validates the PCI topology before the A53<->kernel
  shared-mem/mailbox bridge.
- Kernel prerequisite still open: ARI func-scan gap + guard 'soc pci bridge'
  panic (P41 pcist is REFUSE'd) so mp4 device_t enumerates.

### MP4 PCI ENUMERATION TEST RESULT (this session, session_mp4.sh + custom QEMU)
- QEMU=/root/qemu-8.2.2-src/build/qemu-system-x86_64 REQUIRED (stock /usr/bin qemu
  lacks ps5 devices -> ari-stub 'not a valid device model name').
- gdb-orchestrated boot RAN: reached PCI enum (tpcie0/fcram0/hpet_pci0 attached),
  module load (dce error 6 = expected P38 refuse), SNAP1 taken.
- RESULT: kernel NEVER touched mp4 BARs (0 [mp4] BAR2 accesses in qemu_err).
  mp4 devices on trc/arl pcie-root-ports are INVISIBLE to the Sony kernel's
  proprietary device enumeration (not standard PCI bus scan).
- Boot PANICKED 'Not find salina usp' during device config - a missing device
  the session_mp4 device-set does not provide (set is incomplete/different from
  session157r6 which reaches a53mm error-16).
- CONCLUSION: mp4-as-PCI-device is necessary but NOT sufficient. The kernel needs
  its Sony device-declaration path (soc-pci-bridge/pcist P41-refused, or the
  PCI-enum table @0xa66dd4, or ACPI _HID) to create the mp40 device_t and attach.
  Standard QEMU PCI presence alone does not enumerate it.


## === SESSION UPDATE: config proxy breakthrough -> salina cleared -> HPET wall ===

### KEY BREAKTHROUGH: Sony indirect config proxy implemented
The 14.22 kernel does NOT use flat ECAM dev*stride for SoC-PCI enumeration.
Its config path writes a packed BDF to titania-f0 (bus34 dev0 func0) config
0xd00  (bus=bdf>>24, dev=bdf>>19, func=bdf>>16) then reads the selected device
via config 0xf00+reg. Implemented config_read/config_write hooks in
hw/misc/aeolia_hpet.c (titania-f0). Device lookup walks parent_dev up to the
ROOT bus (bus0) because pci_find_bus_nr only descends -- sibling bus1 is only
reachable from the root. Log "[titania-cfg]" in qemu_err_mp4b.txt.

### TOPOLOGY (session_mp4b.sh) + RESULTS
  pad@0x17 bus-reserve=0x20 -> secondary bus1 ; trc@0x18 -> bus34 ; arl@0x19->bus35
  0x104d:0x910d salina usp placed bus1 dev0 func0 (QMP-verified) -> the kernel
  scan (bus1..31 dev0 fn0) FINDS it -> "Not find salina usp" CLEARED.
  serial now reaches: pci_attach bus0/bus34, "found titania pcie_glue",
  full device enum, "Not found PCI AER" (non-fatal),
  _mp4_interaction_setup() finished. Shadowing is disabled
  NEW WALL: panic "failed to find a polling timer hardware" (HPET).

### HPET wall analysis
- HPET = belize-glue 0x104d:0x90ec (BAR4+0x111000 alias -> QEMU HPET 0xFED00000),
  NOT aeolia. aeolia-hpet func4/func5 tests both failed -> aeolia is a decoy.
- hpet_pci "liveness double-reads HPET MAIN_COUNTER": needs belize matched
  (+0x168 ARI function-position), BAR4 assigned, HPET enabled (S-56 trampoline
  sets 0xFED00010 bit0), counter incrementing.
- fn_loop (0x805101d0) assigns devinfo+0x168 = function position in ARI
  function-groups; jump table @0x815fa65c maps sony id->type (mp4 type=ids
  0x90c9/ca/cb/d7/dc). belize/HPET table @0x810c59c0 = {0x90ec,0x9103};
  matcher checks +0x168==0x6 for the 0x9103 entry.
- OPEN: exact belize function-group slot / whether HPET presents as 0x90ec or
  0x9103. Requires full SoC ARI device map.

### FILES
  /root/qemu-8.2.2-src/hw/misc/aeolia_hpet.c  (titania-f0 config proxy + aeolia model)
  harness/qemu-device-models/ps5_belize.c      (belize-glue HPET + ari-stub)
  harness/boot/session_mp4b.sh                  (working topology)


## SESSION UPDATE (continued) -- config proxy corrected, real IDs, HPET root-caused
- Sony config proxy now matches ps5-linux sfc_read/sfc_write: TWO windows
  (bus<32 @0xd00/0xd10/0xf00-0xf7f ; bus0/32 @0xd80/0xd90/0xf80-0xfff),
  config offset = (bdf&0xf80)|(addr-window_base). Write path added.
- Real PS5 IDs: glue/HPET host = 0x104d:0x9107 (Salina PCIe Glue, spcie);
  0x90ec = PCIe Controller (belize-glue was wrong id, now configurable).
- HPET wall = architectural: kernel wants glue at +0x168=8 in a ~26-function
  ARI group; QEMU devfn func is 3 bits + ARI nextfn<=1 -> cannot reach func8.
  Tried 0x9107 @func5/devfn8 + ARI nextfn=0x19, still timer panic.
  Next: custom ARI func>7 support OR proxy remap OR runtime devinfo read.


## SESSION UPDATE (bus-enumeration limit + slot/classify tables)

### CONFIRMED: only ONE downstream bus gets pcib
- pci0 scans bus0 bridges; ONLY the PCI-PCI bridge at **bus0 device 24
  (addr 0x18)** gets pcib->pciN. pad(dev23)/arl(dev25) always "no driver
  attached". chassis/bus-reserve/bus-number do NOT matter -- it is purely
  the dev24 position (almost certainly the PS5 ACPI _BBN/_ADR describes only
  that one downstream bridge; kernel bus discovery is ACPI-driven).
- Consequence: only ONE subordinate bus is enumerated, so both Titania and
  Ariel must share it OR a second ACPI-described bridge is needed.

### COMBINED-BUS experiment (session_mp4c.sh)
- trc@0x18 (dev24->bus2, the enumerated bus) now carries BOTH:
    dev0 func0-6 = Ariel ARI chain (belize-gc func0 multifunction,
      stubs, mp4 0x1022:0x13ef @func3) -> intended fn_loop->mp40
    dev1-8 func0 = Titania devices as separate single functions
      (belize 0x90ec@1.0, titania-f0 0x90eb@2.0, stubs 0x90d7/90c8-90cb,
       salina 0x910d@8.0) -> intended ID-match -> hpet_pci0/tpcie/fcram
- RESULT: bus2 enumerates (pci1=bus2) but devices show "old non-VGA display
  device, no driver attached" -> ZERO nameunits (no mp40/gc0/tpcie/hpet).
  Wrong vendor/device/class = no recognition. salina usp still panics.

### REAL device-ID space (CORRECTS earlier wrong AMD guesses)
- 0x1002:0x13db / 0x1022:0x13ef etc are NOT in the kernel -> my earlier
  Ariel AMD IDs were fabricated/wrong. Real IDs are a MIX of vendors.
- Device-ID->slot-index table @ file-VA 0xffffffff8195df24, 10-byte entries
  {vid(2),did(2),field(4),idx(2)}. idx 1..22 are global SoC function slots:
    idx1 0x104d:0x90eb (titania-f0)   idx2 0x104d:0x90ec (belize/tpcie)
    idx3-7 0x104d:0x9104..0x9108      idx14-21 0x104d:0x90c8..0x90cf
    idx10-13 other vendors 0x14c3/0x14e4/0x11f8/0x12d8 (net/wireless IP)
  (prior notes: mp4 type = ids 0x90c9/ca/cb/d7/dc -> the 0x90c8-0x90cf set)
- Classification code @ 0xffffffff80891800+: reads device config regs via
  callback (offsets 0xe,2,3...) then scans a 3-byte-record table @
  0xffffffff8195ded3 matching [rax-2]==r12b,[rax-1]==bl -> assigns type.
  Table records (3B) include runs like 0x18 idx0-7 and 0x20 idx0-6 --
  0x18=24 / 0x20=32 look like BUS NUMBERS (32 == the SFC bus-32 window!),
  i.e. this may be the per-bus device-type map the SFC path keys on.

### NEXT (real path forward)
- Need the idx->function-NAME map (which slot = mp4/gc/az/...) and correct
  class codes; then set QEMU device vendor/device/class to the REAL IDs.
- OR build a custom QEMU device presenting the full ~26-function ARI group
  the kernel expects (per prior HPET-wall note: kernel wants glue @+0x168=8).
- The single-bus limit means EITHER merge complexes on bus2 correctly OR add
  a second ACPI-described downstream bridge.


## SESSION UPDATE (online recon + nested bridge + fn_loop fully decoded)

### ONLINE RECON (psdevwiki MMIO_Prototype + pci.ids + ps5-linux + ps5-a53-1360)
- REAL TOPOLOGY = TWO buses behind bridges:
    pci1 = Titania/Salina/Belize ~26-func ARI group (dev0 func 0x00-0x19):
      0.0 nvme0/titania 0.1 tpcie 0.2 GBE 0.3 ahci0 0.4 ahci1 0.5 spcie-glue
      0.6 xhci0 ... 0x10 bxe0 0x17 apcie0(belize) 0x19 deci_shm
    pci2 = Ariel 7-func group (dev0 func 0x00-0x06):
      0.0 gc0 0.1 az0 0.2 sbl0 **0.3 mp40** 0x4 xhci1 0x5 xhci2 0x6 ajm0(acp)
- REAL DEVICE IDs (pci.ids + ps5-linux patches CONFIRM):
    gc0=0x1002:0x13db(AMD CyanSkillfish) az0=0x1022:0x13ea sbl0=0x1022:0x13ec
    mp40=0x1022:0x13ef (Ariel ZCN/MP4) xhci=0x1022:0x13ed/0x13ee acp=0x1022:0x13eb
    Salina: 0x104d:0x9104=GBE(mts) 0x9105/9106=AHCI 0x9107=spcie-glue 0x9108=xhci
    bridges: 0x1022:0x13df=SoC PCI bridge, 0x1022:0x13e0=Ariel Root Complex,
      0x13e5/0x13e6=Ariel internal GPP->BusA/B, 0x104d:0x90eb=titania 0x90ec=belize
- a53dump/mp4rw/a53-1360 repos document deci5s/SDBGP + MP4 BAR 0xFDD80000.

### NESTED-BRIDGE topology (session_mp4d.sh) -- WORKS, reaches ARI enum
- pcie-root-port(trc@0x18,dev24)->bus1 ; pci-bridge(id=arbr)->bus2 ; bus=arbr
  holds the Ariel chain. QEMU realizes both buses fine.
- Kernel now reaches pci1 and panics "Error: ARI is not enabled (funchigh 0)"
  = it IS doing ARI function enumeration (progress past device discovery).

### fn_loop FULLY DECODED (0xffffffff805101d0, caller 0xffffffff80519166)
- Caller loop iterates function-GROUPS; per group reads HEADER TYPE (cfg 0xe):
  bit7(0x80)=multifunction -> then reads funchigh via 2nd config read -> ebx.
- fn_loop REQUIRES r9d(funchigh)==0xff else panic "ARI is not enabled".
- Then scans ARI function numbers r15d=0..0x100 (256!) reading vendor+device via
  config cb; matches Sony 0x104d ids {0x9104-0x9108,0x90c8+range,0x90d7} +
  jump-table @0x815fa65c for 0x90c8..0x90c7+0x3f; assigns devinfo+0x168 = func pos.
- => devices need: multifunction header type (0x80) on group root + a register
  returning funchigh=0xff. QEMU devfn func is 3-bit; ARI func>7 unreachable
  with stock model (matches prior note). bus:arbr is conventional PCI (no ARI).

### NEXT / BLOCKER
- funchigh=0xff not satisfied: header-type read likely goes via SFC/titania
  proxy path (not plain PCI config) so multifunction=on on endpoints did not help.
- OPTIONS: (a) kernel-patch the cmp ebx,0xff;jne panic @0xffffffff805101fe
  (6-byte jne -> 6 nops, file off 0x3101fe) so fn_loop always scans -- consistent
  w/ 62 existing P-patches but needs trampoline rebuild + IMGBUILD-ASSERT update;
  (b) find the exact funchigh register in titania-f0/SFC proxy and return 0xff;
  (c) custom QEMU ARI func>7 device for the ~26-func bus1 group.

## SESSION UPDATE 2 (funchigh patch + nested buses + salina usp + MP4 setup reached)

### BREAKTHROUGH: funchigh kernel patch (P47/S-57, 63rd patch)
- fn_loop requires r9d(funchigh)==0xff else panic "ARI is not enabled".
- funchigh is read from a device register gated on header-type multifunction
  bit (cfg 0xe bit7). QEMU endpoints did not satisfy it via the SFC proxy path.
- PATCHED: jne -> 6x nop @0xffffffff805101fe (file off 0x3101fe) in
  patches_1422_q35s144r6.inc (PATCH_COUNT 62->63) + tramp .asm SYNTH string
  62->63 + session assert. Trampoline auto-rebuilds. => fn_loop ALWAYS scans
  ARI funcs 0..0xff. VERIFIED: no more ARI panic.

### TOPOLOGY that enumerates (session_mp4d.sh)
- pcie-root-port trc@0x18 -> bus1(Titania/Salina dev0 func0-7 + bridges)
- pci-bridge slbr@trc:2.0 -> bus3 : ari-stub 0x104d:0x910d @dev0func0
- pci-bridge arbr@trc:1.0 -> bus2(Ariel) : belize-glue gc0 0x1002:0x13db +
  ari-stubs 0x1022:0x13ea/13ec + mp4 0x1022:0x13ef(func3) + 13ed/13ee/13eb
- bus1 func map: 0=titania-f0 0x90eb(multi) 1=belize 0x90ec 2-4=0x9104-6
  5=aeolia-hpet 0x90a1 6=0x9108 7=0x910d
- QEMU bus numbering CONFIRMED via [titania-cfg] proxy debug: bus1->titania-f0,
  bus2->belize-glue(ariel gc0), bus3->ari-stub(salina usp). SECONDARY_BUS IS
  set correctly by kernel enumeration (pci_bus_num reads parent bridge config).

### RESULT: boot now reaches FAR past device discovery
- pci1: found titania pcie_glue; PCI AER checks (benign); module refuses
  (dce/av_control/sbl/vcn/camera = expected P-patches);
  _mp4_interaction_setup() finished. Shadowing disabled. THEN
  panic: failed to find a polling timer hardware  <-- CURRENT WALL (HPET).

### HPET wall analysis (0xffffffff8051d530 timer init -> 0x80e6ab40 finder)
- Needs a polling-timer device registered (hpet_pci/aeolia attach) else panic.
- HPET must be devinfo+0x168==5 per aeolia_hpet.c notes; device id candidates:
  aeolia-hpet 0x104d:0x90a1 (purpose-built, BAR+0x109000->QEMU HPET) vs
  belize-glue 0x104d:0x9107 (BAR4+0x111000 alias). BOTH tried at dev0func5 ->
  still panic. Likely causes: (a) 0x90a1 NOT in fn_loop's matched Sony-id set
  (it's <0x90c8, jump-table range is 0x90c8..0x9107) so no devinfo is made;
  (b) +0x168 is discovery-ORDER not func-number so func5!=position5; (c) BAR
  not assigned/enabled. NEED: confirm which matched id hpet_pci accepts + the
  exact +0x168->function mapping + ensure BAR4/HPET aperture mapped+enabled.

### NEXT
- Pin down hpet_pci device-id + +0x168 position; possibly need aeolia id inside
  fn_loop's match set OR correct the position; verify BAR->0xfed00000 alias and
  HPET CONFIG 0xfed00010 bit0 enable (trampoline already sets it).
- After HPET: expect ariel_init_bc / mp40 nameunit / genuine a53io attach /
  BAR2+mailbox -> then bridge to Unicorn A53 firmware.

### fn_loop jump-table decode (device -> type r15d, @0x815fa65c base 0x90c8)
- Matched ids: explicit 0x90c8/0x90cc/0x90d7/0x90ec/0x9104 + range 0x90c8..0x9107
  + range 0x9104..0x9108. 0x90a1 (aeolia) is BELOW 0x90c8 => NOT matched =>
  aeolia-hpet can NEVER get a devinfo (confirmed dead end for HPET via fn_loop).
- Types (r15d -> devinfo via 0x805083d0):
  type3: 0x90c8,0x90cd,0x90dd,0x90de ; type1: 0x90ce ;
  type4: 0x90cf,0x90ec ; edi=4 flag: 0x90cc,0x90db ;
  default(f1e): 0x90d0-0x90d6,0x90d8-0x90da,0x90df-0x90ea,0x90eb,0x90ed-0x9106
  (incl all Salina 0x9104/5/6 + titania 0x90eb); 0x9107 = UNIQUE case (special).
- +0x168 = discovery-ORDER counter (0,1,2,..) NOT function number.
- HPET needs the RIGHT matched id at discovery position 5 + hpet_pci type match
  + BAR->0xfed00000. belize-glue 0x9107 restored @func5 (matched, gave pos5) but
  still panics -> hpet_pci likely wants a different id/type OR BAR not assigned.
- OPEN: which matched id+type hpet_pci accepts; whether bus0/bus2/bus3 devices
  consume +0x168 positions before bus1 (global vs per-bus ordering).

### HPET wall refinement (device-id correction)
- Device-match table @0x810bf330 (0x18-stride entries) = RTC drivers, NOT HPET:
  0x90a1="Aeolia RTC", 0x90cc="Belize RTC", 0x90db="Baikal RTC",
  0x9107="Salina RTC". => aeolia-hpet 0x90a1 & belize-glue 0x9107 are RTC
  functions, NOT the HPET. Earlier "HPET=0x9107/0x90a1" assumption was WRONG.
- HPET drivers present: hpet_acpi (needs ACPI HPET table), hpet_pci (PCI dev).
  Serial shows only "ACPI APIC Table <BOCHS BXPC>" — no HPET ACPI table seen.
- Boot reaches: ACPI/PCI/CPU/LAPIC up, "Timecounters tick every 1.000 msec",
  then panic "failed to find a polling timer hardware" @0xffffffff8051d530.
- OPEN: does BOCHS ACPI carry an HPET table (hpet_acpi path) or must hpet_pci
  match a Sony PCI HPET function (which device id/class)? Need hpet_pci's
  device-match criteria + whether aeolia-hpet BAR->0xfed00000 is reachable.

## AUTHORITATIVE DEVICE MAP (psdevwiki MMIO Prototype + ps5-linux + DeviceHunt)

### pci1 = Titania/Salina bus (trc secondary). "device 0.X" = ARI FUNCTION no (0x00-0x19).
| func | region | device | vendor:device | ps5-linux name |
|------|--------|--------|---------------|----------------|
| 0x00 | nvme0  | Titania NVMe   | 104d:90eb (CXD90062GG) | titan/nvme |
| 0x01 | tpcie0 | Titania PCIe glue | 104d:90ec | PCI_DEVICE_ID_TPCIE=0x90ec |
| 0x02 | mtsc0  | Salina GBE (Eth)| 104d:9104 | PCI_DEVICE_ID_GBE=0x9104 |
| 0x03 | ahci0  | Salina SATA0   | 104d:9105 | PCI_DEVICE_ID_AHCI_A=0x9105 |
| 0x04 | ahci1  | Salina SATA1   | 104d:9106 | PCI_DEVICE_ID_AHCI_B=0x9106 |
| 0x05 | spcie0 | Salina PCIe glue| 104d:9107 | PCI_DEVICE_ID_SPCIE=0x9107 |
| 0x06 | xhci0  | Salina USB xHCI| 104d:9108 | PS5_SALINA_XHCI=0x9108 |
| 0x10 | bxe0   | PCI BAR        | ? (Belize?)  | - |
| 0x17 | apcie0 | Belize(Caliban)PCIe glue | ? (Belize glue, ~0x90cc?) | - |
| 0x19 | deci_shm_main0 | deci5 SHARED MEMORY | ? | CRITICAL for A53 shm! |

### pci2 = Ariel bus (arbr secondary). "device 0.X" = function no.
| func | region | device | vendor:device |
|------|--------|--------|---------------|
| 0x00 | gc0    | GC (Cyan Skillfish APU) | 1002:13db (AMD_IS_APU) |
| 0x01 | az0    | GPU/Azalia audio        | 1022:13ea |
| 0x02 | sbl0   | Ariel PSP               | 1022:13ec |
| 0x03 | mp40   | MP4 (A53)               | 1022:13ef? (confirm) |
| 0x04 | xhci1  | PPR USB host            | ? |
| 0x05 | xhci2  | PPR USB host            | ? |
| 0x06 | ajm0   | ACP                     | ? |

### Sony 0x104d device-id name table (DeviceHunt)
- 0x908F Aeolia ACPI ; 0x90C8 Belize ACPI ; 0x90C9 Belize Ethernet
- 0x90CA Belize SATA AHCI ; 0x90CB Belize SD/MMC ; 0x90CC Belize PCIe Glue+Misc
- 0x90CD Belize DMA ; 0x90CE Belize Memory(DDR3/SPM) ; 0x90CF Belize USB3 xHCI
- 0x90EB CXD90062GG (Titania NVMe) ; 0x90EC Salina PCIe Controller(TPCIE)
- 0x90F3-0x90F9+ more Salina functions (unclassified) ; 0x9103 subsystem
- 0x9104 Salina Ethernet ; 0x9105/9106 Salina SATA ; 0x9107 Salina PCIe Glue(SPCIE)
- 0x9108 Salina USB xHCI ; 0x9121 Nextorage NVMe SSD ; 0x90a1 Aeolia RTC
- 0x90d7 Salina USP (the "salina usp" the kernel scans bus1-31 dev0fn0 for)

### TOPOLOGY CORRECTIONS vs current session_mp4d.sh
- bus1 funcs MUST be: 0=titania0x90eb,1=tpcie0x90ec,2=gbe0x9104,3=ahci0x9105,
  4=ahci1x9106,5=spcie0x9107,6=xhci0x9108. (I had func5/6 SWAPPED for an HPET
  guess — REVERT: func5=0x9107 spcie, func6=0x9108 xhci.)
- "device 0.X" uses ARI function numbers up to 0x19=25. funcs>7 (bxe0@0x10,
  apcie0@0x17, deci_shm@0x19) need ARI func>7 support — QEMU devfn func only 0-7.
- deci_shm_main0 (deci5 shared memory) at pci1 func0x19 is REQUIRED for the
  A53 shared-memory/ring protocol — must solve ARI func>7 or relocate.
- mp40 = pci2 func3 (I have mp4 0x1022:0x13ef @arbr func3 — likely correct pos).
- salina usp 0x910d: kernel scans bus1-31 dev0fn0; keep slbr bus OR check if it
  belongs as a bus1 high function.

### ps5-linux confirmed IDs (linux.patch)
- PCI_DEVICE_ID_TPCIE=0x90ec ; GBE=0x9104 ; AHCI_A=0x9105 ; AHCI_B=0x9106 ;
  SPCIE=0x9107 ; PS5_SALINA_XHCI=0x9108 ; PCI_VENDOR_ID_SONY=0x104d
- AMD: 0x1002:0x13db gc0 (Cyan Skillfish), 0x13da/0x13dc also APU variants

### HPET RESOLVED (psdevwiki PS4 Bootprocess + PCIe page)
- hpet_pci attaches to the SAME device as apcie0/icc0/sflash0/rtc0 — the
  "Aeolia/Belize PCI Express glue". On PS4: `apcie0 <Aeolia PCIe glue> at
  device 20.4 on pci0` hosts icc0, hpet_pci0, sflash0, rtc0 ALL at once.
- => The HPET is a FUNCTION of the PCIe-glue device, NOT standalone.
- On PS5 that glue = apcie0 = Belize(Caliban) PCIe glue at pci1 func 0x17(23).
- => HPET requires ARI function >7 (func 0x17) — SAME blocker as deci_shm
  (func 0x19). Both are high ARI functions QEMU devfn func(0-7) can't reach
  directly. THE central remaining HW-modeling problem.
- aeolia_hpet.c "function 5 / +0x168=5" refers to the glue's sub-function slot,
  not pci devfn func5. belize-glue/aeolia-hpet models are on the right track
  but must be placed at ARI func 0x17 (apcie0) to be found.
- Standard HPET also exists @0xfed00000 (ACPI HPET table); Linux uses ACPI.
  PS5 kernel's hpet_pci "Aeolia branch" keys on the glue devinfo instead.

### IMPLICATION for session_mp4d.sh
- Need ARI func>7 support to place apcie0(Belize glue+HPET)@pci1 func0x17 and
  deci_shm@pci1 func0x19. Options: (a) QEMU ARI func>7 device modeling via
  ari-nextfn chain assigning high function numbers; (b) check how kernel's
  fn_loop/devinfo maps ARI func->devfn (maybe func>7 collapses to func&7 with
  a group index); (c) relocate critical funcs to <=7 if kernel tolerates.

### ARI func>7 mechanism (how to reach apcie0@0x17, deci_shm@0x19, bxe0@0x10)
- ARI reinterprets the 8-bit {device,function} field as a single 8-bit FUNCTION
  number (device implied 0). So ARI function F == raw devfn byte F.
- QEMU places a device at bus->devices[devfn]; devfn=(dev<<3)|func. To expose
  ARI function F, place the device at the devfn whose byte value == F:
    ARI func 0x10=16 -> devfn 0x10 -> device 2 func 0 -> -device X,bus=B,addr=0x2.0
    ARI func 0x17=23 -> devfn 0x17 -> device 2 func 7 -> addr=0x2.7
    ARI func 0x19=25 -> devfn 0x19 -> device 3 func 1 -> addr=0x3.1
    ARI func 0x0d=13 -> devfn 0x0d -> device 1 func 5 -> addr=0x1.5  (Belize 0x90c8)
    ARI func 0x0e=14 -> devfn 0x0e -> device 1 func 6 -> addr=0x1.6  (Belize 0x90c9)
    ARI func 0x0f=15 -> devfn 0x0f -> device 1 func 7 -> addr=0x1.7  (Belize 0x90ca)
- ari-stub comment already says funcs 0xd-0x10 = Belize 0x90c8-0x90cb => the
  project intends these high ARI funcs via devfn>0 device slots on bus1.
- The kernel reaches them via the ARI next-function chain (cfg 0x104,
  ari-nextfn prop). Chain must be extended to cover devfn 0x10/0x17/0x19, not
  just sequential func0-7. Verify kernel fn_loop enumerates devfn>0x07 on bus1.
- OPEN: does the kernel's fn_loop scan devfn 0..255 (incl device>0) for ARI, or
  only func 0-7 + nextfn chain? Determines whether addr=0x2.x/0x3.x devices get
  discovered+devinfo. Test once WSL is back.

### HPET authoritative detail (aeolia_hpet.c header, L-345..L-355)
- hpet_pci requires HPET = FUNCTION 5 of Sony root 0x104d:0x90eb (titania-f0).
- pci_attach finds 0x90eb -> fn_loop writes devinfo+0x168 = function INDEX;
  HPET at function index 5 => +0x168=5 = what hpet_pci "Aeolia branch" demands.
- fn_loop needs funchigh==0xff (full ARI) else panic (=> P47 bypass handles).
- Model: titania-f0 (func0 root) + HPET func (aeolia-hpet dev_id 0x90a1 OR
  belize-glue dev_id 0x90ec; BOTH alias QEMU HPET@0xfed00000 into a BAR).
- belize-glue: BAR4+0x111000->HPET, dev_id 0x90ec, PCIe+ARI, MSI32. Comment calls
  it "Titania 0x90ec HPET function".
- aeolia-hpet: BAR0+0x109000->HPET, dev_id 0x90a1 (Aeolia RTC id! likely WRONG
  id but right concept), conventional-PCI (no ARI cap).

### RECONCILE MMIO vs aeolia comment
- MMIO: pci1 func5 = spcie0 = Salina PCIe glue 0x104d:0x9107. func1=tpcie0 0x90ec.
- aeolia says HPET func dev_id ~0x90a1/0x90ec subsystem. 0x90a1=Aeolia RTC,
  0x90ec=Titania PCIe glue(tpcie0 func1). Neither is obviously "func5 spcie".
- LIKELY TRUTH: hpet_pci matches by POSITION (+0x168==5) not device_id, and the
  func5 device must expose a BAR->HPET aperture. Real func5=0x9107 spcie glue
  probably hosts HPET in its BARs (like PS4 apcie0 hosting hpet/icc/rtc/sflash).
- => PLACE a HPET-BAR device at devfn func5 (the 6th function / +0x168=5).
  belize-glue already has the BAR4->HPET alias; use it at func5. If device_id
  matters, need configurable-id variant (belize-glue id is fixed 0x90ec; may need
  a device_id property added => QEMU rebuild once WSL is back).

### DEVICE-MODEL GAP for func>7 (deci_shm@0x19, apcie0@0x17, bxe0@0x10)
- ari-stub has configurable vendor/device/classid/revid + BAR0 + ARI cap. GOOD
  for placing Belize 0x90c8-0x90cb (func 0xd-0x10) and deci_shm/apcie0 stubs.
- But deci_shm needs a real shared-memory region (not dummy BAR0) and apcie0
  needs the HPET/ICC/RTC sub-functions => needs dedicated models later.
- Placement: ARI func F => devfn byte F => device=F>>3,func=F&7 (see prev note).

## SESSION UPDATE 3 - HPET wall: precise decode + func2-7 ENUMERATION blocker (this session)

### hpet_pci probe FUN_80e74ac0 - COMPLETE match table (verified by disasm)
vendor MUST be 0x104d; then device_id (rev = config byte 8, +0x168 = devinfo idx):
- 0x90a1 rev0  +0x168==5  -> Aeolia   (fn_loop UNMATCHED, <0x90c8 => DEAD)
- 0x90cc rev0  +0x168==5  -> Belize
- 0x90db rev0xff +0x168==5 -> Baikal
- 0x90ec rev1  +0x168==2  -> Titania PCIe glue (THE working path)
Each match path loads a name string then returns 0 (probe match).

### fn_loop FUN_805101d0 mechanism (disasm @0x805104e0..0x80510660)
- FIRST loop iterates func idx r15d=0..0xff; reads device_id; jump-table @0x815fa65c
  (base 0x90c8, range to 0x9107) maps device_id -> TYPE r15d (1,2,3,4,7,0x13,0x1f).
- Matched ids: 0x90c8-0x9107 + 0x9104-0x9108 + explicit 0x90c8/cc/d7/ec/104.
  0x90ec=type4, 0x90eb=titania default, Salina 0x9104-9106 default, 0x9107 UNIQUE.
- SPECIAL (non-default) types enter r14d sub-loop: r14d=1..TYPE, calls
  FUN_805083d0(ebx=func selector), writes devinfo+0x168=r14w. => +0x168 = the
  function GROUP sub-index (1-based), NOT raw devfn func and NOT global discovery.
- First pass sets devinfo+0x168=0 then the r14d pass overwrites 1..TYPE.

### belize-glue / ari-stub model verification (qemu-8.2.2 ps5_belize.c)
- belize-glue honors vendor/device/revid/subsys/ari-nextfn props (realize calls
  pci_config_set_{vendor,device,revision}); default device_id prop=0x0000 BUT
  class k->device_id=0x90ec; we pass device=0x90ec explicitly => config=0x90ec OK.
- belize-glue registers pcie_endpoint_cap + pcie_ari_init(0x100) + nextfn@0x105. OK.
- ari-stub class=PCI_CLASS_SYSTEM_OTHER, configurable ids, ARI cap, dummy BAR0.
- QEMU pcie_ari_init writes nextfn as (nextfn&0xff)<<8 -> byte 0x105 (correct ARI
  Next-Function-Number offset). Our ari_nextfn<<8@0x104 lands same byte. NOT a bug.

### *** REAL BLOCKER: device0 func2-7 are NOT enumerated ***
Class-string census of serial_mp4d.log shows ONLY:
  <old, non-VGA display device> x14  (= belize-glue class0, func1)
  <bridge, PCI-PCI>               (= arbr func8 / slbr func16 devfn)
  + standard Q35/ACPI.  ZERO <system peripheral>/SYSTEM_OTHER entries.
=> The ari-stub/belize devices at device0 func2-7 (devfn 0x02-0x07) are COMPLETELY
   ABSENT from the kernel PCI scan. Only func1 + the two bridges (devfn 0x08,
   0x10 = device1/2 func0) enumerate. This is NOT an +0x168 problem - fn_loop
   never gets a devinfo for func2-7 at all. It blocks the WHOLE Titania/Salina
   function set (pcist/mp40/a53mm), not just HPET.
- session157r6 WORKED because it placed extra fns at HIGH devfn 0x0d-0x10
  (device1 func5-7 + device2 func0), NOT device0 func2-7. belize func1 -> HPET ok.
- Hypotheses tried & FAILED: belize@func1/2/3 (all panic identically);
  6x belize-glue func1-6 (still only func1 seen); multifunction=on on belize;
  removing ari-nextfn (funcs2-7 vanish entirely => nextfn IS needed);
  func5 belize->ari-stub. None changed enumeration.

### OPEN / NEXT
- WHY does device0 func2-7 not enumerate while func1 + devfn0x08/0x10 do?
  Candidates: (a) QEMU not exposing devfn0x02-0x07 config (multifunction/ARI
  linkage); (b) kernel fn_loop ARI-scan reaches func1 then stops (nextfn chain
  func1->func2 broken? belize nextfn=2 may be misread); (c) devices need to be
  on SEPARATE devfn (device1/2 func slots) not device0 func2-7.
- TEST: move Salina funcs to HIGH devfn (157r6-style device1/2 func slots) OR
  verify QEMU config-read response for devfn0x02-0x07 via a PCI-config trace.
- The func2-7 gap likely ALSO explains why NO Titania driver (nvme0/tpcie0/
  fcram0/hpet_pci) attaches in mp4d vs all attaching in 157r6.

## SESSION UPDATE 4 - ONLINE: ps5-linux SFC proxy + contiguous-ARI mechanism

### KEY EXTERNAL SOURCE: ps5-linux/ps5-linux-patches (arch/x86/pci/common.c)
PS5 PCI config is NOT standard ECAM for SoC devices - it is INDIRECT via an
 SFC proxy, identical to our titania-f0 0xd00/0xd10 + 0xf00/0xf80 windows:
- pci_read/write: if pci_ari_enabled(bus): raw_pci_read(devfn,0x150,2,&rid)
  then sfc_read/write(domain,bus,rid,reg,len).
- sfc_read: busno=(rid>>8)&0xff slot=(rid&0xff)>>3 func=rid&0x07
    busno==0|32 : wr 0xd90=4 ; wr 0xd80=(32<<24)|(slot<<19)|(func<<16)|(reg&0xf80)
                  rd (reg&0x7f)|0xf80
    busno<32    : wr 0xd10=(busno==1?4:5) ; wr 0xd00=(busno<<24)|(slot<<19)|(func<<16)|(reg&0xf80)
                  rd (reg&0x7f)|0xf00
- *** ARI IS BROKEN ON PS5: commit 639992e 'hardcode ari functions' -
  next_ari_fn returns fn+1 for fn<45 (CONFIG_X86_PS5). Comment: 'PCI config via
  sfc_read does not have ARI capability, so just assume fn+1' / 'ARI capability is
  broken, so we just assume contiguous functions until 45.' => functions are
  CONTIGUOUS 0..44, NOT nextfn-chain. Our ari-nextfn values may be IRRELEVANT or
  actively confusing the kernel.
- func field in sfc rid is only 3 bits (0-7); ARI func>7 maps via rid to a
  (slot,func) proxy slot, so ARI function number != proxy func.

### OBSERVED in qemu_err_mp4d.txt (titania-cfg proxy trace)
- wr 0xd00 only ever = bus{0,1,2,3} dev0 fn0 (func field ALWAYS 0). Kernel reads
  off 0x0/0x2/0x4/0x100 only (vendor/device/cmd-status/cap-ptr). NO func1-7
  proxy writes, NO 0x150 rid reads via this window.
- => fn_loop ARI enumeration does NOT go through this 0xf00 window for func>0.
  It either uses standard ECAM reads OR the 0x150-rid path on a different access.
- bus1->titania-f0, bus2->belize-glue, bus3->ari-stub (proxy find results) -
  need to confirm these are the SECONDARY bus numbers vs trc.

### PSDevWiki MMIO Prototype (authoritative device map, CONFIRMED)
pci1 = Titania/Salina bus: 0.0 nvme0(104d:90eb Titania NVMe), 0.1 tpcie0(90ec),
0.2 mtsc0(9104 GBE), 0.3 ahci0(9105), 0.4 ahci1(9106), 0.5 spcie0(9107),
0.6 xhci0(9108), 0x10 bxe0(PCI BAR), 0x17 apcie0(910d Belize glue),
0x19 deci_shm_main0(0x880000000-0x89fffffff DECI5 shm). pci2=Ariel:
0.0 gc0,0.1 az0,0.2 sbl0,0.3 mp40(0xe0400000-0xe04fffff,0xe06c4000),
0.4/0.5 xhci1/2,0.6 ajm0.

### Titania = Marvell 88SS1098/99 NVMe/flash ctrl (EFC/EAP); Salina=southbridge.
### mp40 device 0.3 on pci2; deci_shm_main0 device 0x19 on pci1.

### HYPOTHESIS for func2-7 gap (to test)
- Kernel likely enumerates ARI funcs CONTIGUOUSLY (fn+1) reading each devfn's
  config via ECAM (not the 0xf00 window). func2-7 absent => their ECAM config
  reads return invalid OR fn_loop stops early.
- NEXT: verify QEMU ECAM actually returns valid vendor/device for bus1 devfn
  0x02-0x07 (the ari-stubs). Possible QEMU bug: device0 func2-7 not linked as
  multifunction children so ECAM reads return 0xFFFF. Check via QMP xp on ECAM
  or add config-read logging to ari-stub.
- ALSO: try REMOVING all ari-nextfn (kernel assumes contiguous anyway per
  ps5-linux) AND ensure device0 func0 reports multifunction header bit.

## SESSION UPDATE 5 - SFC proxy bus-mapping insight + func1-7 access path

### Proxy bus decode (titania-f0_cfg_find): bus=(bdf>>24) dev=(bdf>>19)&0x1f
### func=(bdf>>16)&0x7 ; devfn=(dev<<3)|func ; pci_find_device(bus0,bus,devfn)
Observed 0xd00 writes = bus{0,1,2,3} dev0 fn0 ONLY. Proxy find results:
  bus1 dev0 fn0 -> titania-f0 ; bus2 dev0 fn0 -> belize-glue ; bus3 dev0 fn0 -> ari-stub
=> The kernel accesses func0 of THREE different PCI buses via the proxy, NOT
   func1-7 of a single bus. The 'func1-7' MMIO functions are reached via the
   rid@0x150 -> (busno,slot,func) indirection, where ARI function number !=
   proxy devfn func. func field in rid is only 3 bits (0-7).

### MCFG=-1 (q35-pcihost) => NO ECAM memory window. PCI config must go via
### IO-ports (CF8/CFC) for standard buses and/or the SFC 0xf00 proxy for SoC.
### The func1-7 Titania/Salina functions are NOT touched by the 0xf00 proxy
### (only func0 reads seen) => they are enumerated by fn_loop through a path
### that does not log here (likely CF8/CFC ECAM-equivalent or the 0x150 rid).

### CONFIRMED blockers/rulings this session
- func2-7 absent from standard 'at device' PCI enum even with classid=0 =>
  genuine enumeration gap, NOT a class-print artifact.
- belize device_id/rev/ARI-cap/nextfn@0x105 all verified correct in QEMU.
- QEMU HAS func2-7 devices at correct devfn (qtree). So gap is kernel-side
  scan logic OR a config-access path that returns invalid for those devfn.
- hp et still 'failed to find a polling timer hardware' in all configs.

### NEXT concrete steps (ranked)
1. Determine HOW fn_loop reads func>0 config: disasm the config-read helper it
   calls (FUN_805083d0 -> rbx call) to see if it uses CF8/CFC, ECAM, or the
   0xf00 proxy, and what devfn/rid encoding. This reveals why func2-7 fail.
2. Check whether func2-7 need a valid rid@config0x150 (ps5-linux mechanism) -
   add a 0x150 register to ari-stub/belize returning a sensible rid and retest.
3. Reconsider topology: maybe functions belong on SEPARATE buses/devfn (the
   proxy already sees bus1/2/3 func0 devices) matching how the kernel groups
   them, rather than device0 func2-7.

## SESSION UPDATE 6 - HOW PS4 DOES IT (orbital-qemu reference, DECISIVE)

Source: github.com/AlexAltea/orbital-qemu hw/ps4/{ps4.c,aeolia_pcie.c,aeolia.h}
- PS4 boots Orbis kernels in QEMU (LLE). Southbridge = device 0x14 (20) func0-7,
  ALL created via pci_create_simple_multifunction(...,true,...):
    20.0 aeolia-acpi  20.1 aeolia-gbe  20.2 aeolia-ahci  20.3 aeolia-sdhci
    20.4 aeolia-pcie  20.5 aeolia-dmac  20.6 aeolia-mem   20.7 aeolia-xhci
- *** aeolia-pcie (the glue) device_id = 0x104d:0x90A1 *** - SAME id that on
  PS5 sits in the RTC table / below fn_loop jump-table base. On PS4 0x90a1 IS
  the PCIe-glue function (found via special 'found aeolia_pcie', not fn_loop).
- aeolia-pcie = ONE PCIDevice, class SYSTEM_OTHER, BAR0/BAR2/BAR4 registered.
  BAR4 (iomem[2]) is a DISPATCH window: reads/writes at BAR4+off route to
  sub-devices by offset - HPET@0x182000 (SysBusDevice child TYPE_AEOLIA_HPET,
  timers=4, INTCAP=0x10), ICC@0x184000, SFLASH@0xC2000, WDT@0x81000,
  MSI-ctlr@0x1C8400. So hpet_pci0/icc0/sflash0/rtc0/twsi0/uart0 are all
  children of the SINGLE pci function 20.4, told apart by BAR4 offset - NOT
  separate PCI functions.
- PS4 PCI config = STANDARD CF8/CFC (pcib0 port 0xcf8-0xcff). NO SFC proxy,
  NO ARI. That is why PS4 enumeration 'just works' - completely different
  access path than PS5's indirect SFC + ARI fn_loop.
- Liverpool(GPU) side: device 0x00 iommu, 0x01 gc/hdac, 0x02 rootp,
  0x18 func0-5 (the PCIe root/dev24 = our pcib equivalent).

### UNIFIED MODEL (PS4->PS5)
- Both have a 'glue' PCI function hosting sub-peripherals via a BAR dispatch
  window. PS4: apcie0@20.4 BAR4 subregions. PS5: belize-glue/tpcie0 BAR->HPET.
- HPET is NOT a separate PCI function on PS4 - it is a SysBusDevice child
  aliased into the glue BAR. PS5 hpet_pci is position-sensitive (+0x168) but
  the HPET REGISTERS still live behind the glue BAR (belize BAR4+0x111000).
- => belize-glue 0x90ec as 'the glue' is the RIGHT model; only +0x168==2
  (sub-function index) is missing.

### PS5 func2-7 gap - narrowed further
- ARI func N == devfn N (devfn0x08=device1func0=ARI func8 = our 'device 0.8'
  bridge; devfn0x10=device2func0=ARI func16='device 0.16'). CONFIRMED mapping.
- device0 func1 (belize) enumerates; device0 func2-7 do NOT, regardless of
  device type (belize AND ari-stub) or multifunction flag. Only func1 of
  device0's func1-7 range is seen => kernel stops scanning after func1.
- NEXT HYPOTHESIS: kernel reads func1's ARI nextfn / 'last function' marker
  and concludes func1 is terminal. belize nextfn=2 may not be read (ARI cap
  at 0x100 not exposed through whatever config path fn_loop uses for func>0).
  => try putting belize at func2 with a VALID matched func1 ahead of it, OR
  expose ARI nextfn on a path the kernel actually reads, OR check if fn_loop
  uses contiguous fn+1 probing (then func2 absence = config-read failure).

## SESSION UPDATE 7 - ROOT CAUSE FOUND: P47 patch + wrong topology (FIXED)

### BREAKTHROUGH: public repo Redomic/PS5-1422-REHOST = canonical working release
Cloned + diffed wp3_boot vs local. ONLY substantive divergence:
- patches_1422_q35s144r6.inc: local 63 patches vs public/proven 62.
  EXTRA local patch = P47/S-57 fn_loop funchigh bypass @0xffffffff805101fe
  (6x nop on the jne that panics 'ARI not enabled' when funchigh!=0xff,
   forcing fn_loop to scan ALL ARI funcs 0..0xff).
- tramp1422_16g_q35s144r6.asm: only the SYNTH banner '62'->'63' string.
- meta/params/tramp1422.ld: whitespace-only diffs (identical content).

### WORKING topology (session157r6.sh, PROVEN -> 'Device configuration finished')
  -device pcie-root-port,id=pad,bus=pcie.0,addr=0x17.0,chassis=2,bus-reserve=0x3e
  -device pcie-root-port,id=trc,bus=pcie.0,addr=0x18.0,chassis=1
  -device titania-f0,bus=trc,addr=0.0,multifunction=on      (func0)
  -device belize-glue,bus=trc,addr=0.1                     (func1, 0x90ec, NO multifunction)
  -device ari-stub,bus=trc,addr=1.5,device=0x90c8          (func13)
  -device ari-stub,bus=trc,addr=1.6,device=0x90c9          (func14)
  -device ari-stub,bus=trc,addr=1.7,device=0x90ca          (func15)
  -device ari-stub,bus=trc,addr=2.0,device=0x90cb,multifunction=on (func16)
=> NO device0 func2-7. Belize stubs at HIGH devfn func13-16. 0x90cb = MP4-family id.

### CONFIRMED WORKING BOOT (local, after revert to 62 patches + session157r6 topo)
  tpcie0 <Titania PCIe glue> on pci1 ; hpet_pci0 <Titania HPET> on pci1
  Timecounter HPET 12500000 Hz q950 ; Event timer HPET q450  (NO polling-timer panic)
  Device configuration finished.
  fake a53io ctrlr loaded ; a53io driver loaded
  a53io_load: ariel_init_bc()=0x6 ; a53ring_map_mp4() failed:6
  ... panic: double fault (LATER wall, separate from MP4-enum)

### LESSONS
- device0 func2-7 (Salina 0x9104-0x910d) do NOT enumerate in QEMU - the working
  model SKIPS them entirely and puts needed functions at high devfn func13-16.
- func1-7 'invisible' earlier was a TOPOLOGY error, not a QEMU/kernel bug.
- P47 (fn_loop full-ARI-scan) is a local experiment; public release does WITHOUT it.
- session157r6.sh must run via 'nohup bash session157r6.sh' (NOT setsid+</dev/null
  which breaks the gdb/qmp FIFO cat-bridge -> silent early exit).

### NEXT (toward a53mm/a53io/mp40 goal)
- a53ring_map_mp4() failed:6 = MP4 device (0x90cb @func16, currently ari-stub)
  needs REAL mp4 model (BAR2 ZCN cmd window +0xf6000/+0xf7000/+0xf8000/+0xf9000/+0xfa000)
  to provide ring/shared-mem. Swap ari-stub->mp4 at trc 2.0 and retest.
- Then the later 'double fault' wall.

## SESSION UPDATE 8 - BASELINE RESTORED, matches public release endpoint EXACTLY

### VERIFIED: session_mp4fix.sh (62-patch image + mp4@func16) == public s157r6
Serial tail is byte-identical to public evidence/logs/session157r6-serial.log:
  ... MOD_LOAD (srtc) err45 ; MOD_LOAD (a53mm) err16 ; sceSbl -37
  Trying to mount root from exfatfs:md0 ; GEOM swapdev0
  start_init: trying /mini-syscore.elf
  Fatal double fault  rip=0xffffffff8045c167  rsp=0xffffff8094dfbf30
  panic: double fault
=> The double-fault at mini-syscore IS the public release's achieved endpoint.
   'Device configuration finished' + reaching first userland = the milestone.

### MP4 device experiment result
- Swapped ari-stub 0x90cb@func16 -> real 'mp4' device (BAR0 regs + BAR2 ZCN
  cmd window +0xf6000..+0xfa000). ZERO [mp4] BAR accesses logged => kernel
  never touches it. a53ring_map_mp4 still fails 6 at DISCOVERY/mapping, not
  BAR access => 0x90cb@func16 is NOT the BDF/ID a53io looks up. The MP4
  device must be at the BDF the kernel's Sony PCI registry expects (likely a
  different func or the deci_shm/ariel path), OR needs a registry entry.

### STATE / NEXT FRONTIER (beyond public milestone = NEW work)
1. a53mm MOD_LOAD err16 + a53ring_map_mp4 err6 : need REAL MP4/A53 device at
   correct BDF + BAR2/ring/mailbox model. Determine the BDF the kernel looks
   up (disasm a53io/a53mm device-match or the Sony registry DAT_830a8df0).
2. 'double fault' @rip 0xffffffff8045c167 during start_init/mini-syscore :
   fault-in-fault-handler. rip is kernel text - likely exec/imgact or an
   init-time MMIO touch on absent HW. Disasm around rip to classify.
3. Both walls are the SAME root: absent MP4/A53 + absent secure-processor.
   The genuine path (a53mm/a53io -> MP4 MMIO/mailbox -> Unicorn A53 -> rings)
   is the enduring goal; current endpoint = public milestone.

## SESSION UPDATE 9 - MP4/A53 push: kernel does NOT recurse 2nd buses; pcist is the SoC-domain gate

### CONFIRMED (multiple topology experiments on the 62-patch working base)
- Kernel creates ONLY pci0 + pci1. pci1 comes from pcib1 = ACPI PCI-PCI bridge
  = trc pcie-root-port @pcie.0 addr0x18. The OTHER root ports / bridges are
  NEVER recursed: pad@0x17 (dev23), arl@0x19, and ANY nested pci-bridge /
  pcie-pci-bridge on pci1 all print ''no driver attached'' and spawn NO child
  bus. Matches prior note L424/L467: only addr0x18 gets pcib->pciN.
- => Ariel (pci2) is NOT reachable via plain PCI topology. It is created by the
  SoC-PCI-domain path = pcist (P41-refused) and/or ACPI/Sony registry, NOT by
  QEMU bridge recursion.

### MP4 device identity (CORRECTED vs earlier guess)
- mp40 = AMD 0x1022:0x13ef on the ARIEL bus (pci2 func3), NOT Sony 0x90cb.
  The mp4 driver probe validates magic 0x1022/0x13ef. 0x90cb = Belize SD/MMC.
- SoC PCI bridge = 0x1022:0x13df ; Ariel RC = 0x1022:0x13e0 ; IOMMU=13e1 ;
  encrypt=13ec/13ef ; HDaudio=13eb ; USB=13ed/13ee ; bridges=13df/13e2/13e5/13f0-7.

### pcist un-refuse experiment (P41 -> write==expected no-op, PATCH_COUNT stays 62)
- Making P41 site-1 write==expected lets the REAL pcist modevent run (no stub).
  Result: still ''MOD_LOAD (pcist) error 6'' but now from real pcist_load
  failing to locate the SoC PCI bridge (graceful ENXIO, no ''Not found soc pci
  bridge'' panic). Added ari-stub 0x1022:0x13df @pcie.0 0x1a.0 - NOT found.
- => pcist_load does NOT find 0x13df at an arbitrary bus0 slot. It likely
  consults the Sony PCI registry DAT_830a8df0 (populated by kernel enum) or a
  FIXED BDF / ACPI path. 0x13df is an AMD id - must confirm it actually
  enumerates+registers (Sony fn_loop matches 0x104d ids; AMD may need the
  standard-PCI path). NEXT: disasm pcist_load FUN_806c9e70 to learn the exact
  lookup (registry vs config scan vs fixed BDF) and place 0x13df correctly.
- Baseline RESTORED to proven P41-refuse after the test (patches_1422_q35s144r6
  .inc.p41orig backup). session_mp4g.sh retains the arbr/pad/0x13df experiments.

### REMAINING WALLS (unchanged endpoint = public milestone)
- a53mm MOD_LOAD err16 ; a53ring_map_mp4 err6 ; double fault @mini-syscore.
- Genuine path needs: pcist un-refused AND SoC-PCI bridge found -> Ariel domain
  -> mp40 0x13ef + deci_shm func0x19 -> real BAR2/rings -> Unicorn A53.

## SESSION UPDATE 10 - a53io LOADED via merged topology + double-fault classified (2026-11-26)

### BREAKTHROUGH (parallel session, confirmed on disk)
- session_mp4c.sh MERGED topology SOLVED the stall: single enumerated bus =
  trc@pcie.0:0x18 carrying titania-f0@0.0 + belize-glue@0.1 + **mp4 0x1022:0x13ef
  @0.3** + ari-stubs 0x90c8-cb @1.5-2.0. (The failed arl@0x18/trc@0x19 split lost
  HPET because only ONE secondary bus is enumerated.)
- serial_mp4c.log = 611 lines: Device configuration finished -> fake a53io ctrlr
  -> **a53io driver is loaded** -> a53ring_map_mp4 err6 -> a53mm err16 ->
  start_init: /mini-syscore.elf -> double fault. SAME endpoint as public milestone.

### CRITICAL CAVEAT - a53io is LOADED but NOT GENUINE
- The ''fake a53io ctrlr'' comes from GDB A53-INJECT @initialize_naps
  (FUN_807c4770): writes a fake NAPS bus_dma_tag to scratch 0xffffffff84030000
  (impl 0xffffffff81d19a10, nseg=1) -> DAT_838e79b0. Answers the
  cfi_check_fail(callee 0) wall so module init completes.
- Per harness note: ''leaves the a53io controller fundamentally absent -> runtime
  a53io request handlers fault on NULL meta-tag/maps.'' So this is LOAD-time only.
- mp40 was NEVER named: no mp40/13ef/nameunit lines in serial; devfn0x03 (mp4
  func3) got ZERO config reads; ZERO [mp4] BAR accesses. a53io did NOT use the
  real PCI device.

### GENUINE-mp40 blocker (the real frontier)
- mp40 needs: find_device_by_pci_id(0x1022,0x13ef) == find_device_by_nameunit
  (''mp40'') -> same device_t -> resource-bind maps BARs.
- 0x1022:0x13ef has NO kernel PCI match-table entry; pcist (Sony registry
  DAT_830a8df0) is P41-REFUSED -> registry empty -> mp40 unregistered/unnamed.
- Options: un-refuse pcist + provide SoC PCI bridge 0x1022:0x13df so pcist_load
  populates the registry; OR P48 resource-bind bypass (find_device_by_nameunit)
  BUT mp40 still needs a nameunit first (circular). pcist is the likely key.

### DOUBLE FAULT CLASSIFIED (rip=0xffffffff8045c167)
- Faulting insn = ''movl $0xc,0x78(%rsp)'' then reg-saves + rdmsr 0x1dd/0x1de =
  interrupt/exception FRAME SETUP writing to stack. A stack-write fault here =
  bad/exhausted RSP inside fault handling -> double fault -> panic.
- Consistent with known GS/kernel-stack exhaustion at the userland (mini-syscore)
  transition. USERLAND-ENTRY wall, SEPARATE from MP4 device path.
- VA->file-off = rip-0xffffffff80200000; kernel_raw_1422.bin.

## SESSION UPDATE 11 - pcist un-refuse RUNS pcist_load; needs exact PS5 bus map (2026-11-26)

### Experiment (isolated session_mp4e.sh, P41->no-op keeping 63 patches)
- Un-refusing P41 (write==expected) lets the REAL pcist modevent/pcist_load run.
- Added SoC PCI bridge ari-stub 0x1022:0x13df @pcie.0:0x1a -> pcist_load got PAST
  the bridge check (no ''Not found soc pci bridge'' panic) -> REAL progress.
- Then PANIC ''Not find salina usp'' @~line474. pcist_load scans kernel pci
  buses 1..31 for dev0fn0 = 0x104d:0x910d.

### Why salina usp is not found (root cause)
- pcist scans KERNEL pciN buses (pci1..pci31) at dev0fn0. Only trc@0x18 gets a
  kernel pciN (=pci1); pad + nested pci-bridges get ''no driver attached'' = NO
  kernel bus => their devices are invisible to the bus1..31 scan.
- On pci1(=trc) dev0fn0 = titania-f0 (0x90eb), NOT 0x910d. So no kernel bus has
  0x910d at dev0fn0.
- Tried 0x910d on pad bus AND on nested slbr bridge secondary -> still not found
  (neither gets a kernel pciN / config not routed to a scanned bus number).

### CONCLUSION - genuine pcist path = replicate exact PS5 SoC bus map
- pcist_load has HARDCODED expectations of the real PS5 multi-domain bus layout
  (Titania/Salina bus + Ariel bus + salina usp at specific bus/devfn). Our
  single-enumerated-bus QEMU topology does not provide the kernel pciN buses it
  scans. Satisfying it needs the FULL PS5 bus-number + device-placement map
  (bus1=Titania func0-0x19, bus2=Ariel func0-6, salina usp dev0fn0 on a pciN,
  deci_shm func0x19, etc.) mapped onto QEMU root ports/bridges - substantial RE.
- The GDB A53-INJECT path (fake NAPS tag) remains the working milestone for
  ''a53io loaded''; genuine mp40/a53mm needs this bus-map replication first.
- Restored working 63-patch P41-refuse state (session_mp4c milestone intact).
  Experiments kept in session_mp4e.sh + patches_working63.inc backup.

## CONSOLIDATED KEY FACTS (from parallel-session memory, for continuity)

### a53io load path (current milestone = GDB-inject, NOT genuine)
- a53io module init hits a NULL NAPS bus_dma_tag -> cfi_check_fail(callee 0)
  panic @0x80e441b8 during bus_dmamap_create (440 iters).
- A53-INJECT @ initialize_naps entry FUN_807c4770 (VA 0xffffffff807c4770):
  GDB writes fake NAPS bus_dma_tag to gdb scratch 0xffffffff84030000
  (impl=0xffffffff81d19a10 @+0x00, nsegments=1 @+0x48, flags bit0=0,
  +0x78/+0x80=0) and sets DAT_838e79b0:=scratch -> bus_dmamap_create returns 0.
  => a53io LOADS. CAVEAT: controller still absent; runtime a53io request
  handlers fault on NULL meta-tag/maps post-devconf.

### GENUINE mp40 / resource-bind (the real frontier, NOT yet working)
- a53io/a53mm resource-bind @ VA 0xffffffff80ae3ae0: calls
  find_device_by_pci_id(0x1022,0x13ef) AND find_device_by_nameunit('mp40')
  and requires BOTH to return the SAME device_t, then maps BARs.
- 0x1022:0x13ef has NO kernel PCI match-table entry; mp40 gets its nameunit
  only via the Sony device-declaration path (pcist / enum table), which is
  P41-refused -> Sony PCI registry DAT_830a8df0 empty -> mp40 unregistered.
- P48 (designed, NOT applied): 15-byte inline patch @ file off 0x008e3ae6 /
  VA 0x80ae3ae6 replaces find_device_by_pci_id call with
  find_device_by_nameunit('mp40') -> bypasses Sony-registry requirement.
  But mp40 still needs a nameunit first (circular) -> pcist is the real key.

### Q35 bus numbering (memory)
- DMI/host bridge @dev0x1e -> bus1 ; pad secondary -> bus2 ; arl secondary ->
  bus32 (old split topology). In MERGED topology only trc@0x18 -> the single
  enumerated pci1/bus. pcist_load scans KERNEL pciN buses 1..31 @dev0fn0.

### mp4 QEMU device model (hw/misc/ps5_belize.c)
- BAR0 0x2000 regs (reads->0), BAR2 0x100000 ZCN cmd window: +0xf6000 cmd/status,
  +0xf7000 arg1(hi), +0xf8000 arg2(lo), +0xf9000 arg3(size), +0xfa000 cmd2.
  Cmd writes set status=0 immediately (no spin). pcie_endpoint_cap@0xa0 +
  pcie_ari@0x100 + ari-nextfn@cfg0x104. ZERO BAR accesses in current boot.

### Double fault (endpoint wall, userland-entry)
- rip=0xffffffff8045c167 = 'movl $0xc,0x78(%rsp)' inside interrupt/exception
  frame setup -> stack write on bad/exhausted RSP -> double fault -> panic.
  = GS/kernel-stack exhaustion at mini-syscore userland transition. SEPARATE
  from MP4 device path. User-mode-exec/IRETQ/auth-bypass/GS details live in
  V6_GS_FIX_NOTES.md + V7_EXEC_AUTH_BYPASS.md (not duplicated here).

## SESSION UPDATE 12 - 700 PUP .dec EXTRACTED via ps5-pup-unpacker (2026-11-26)

### Extraction (tool: zecoxao/ps5-pup-unpacker, built in /tmp/ps5tools)
- Input: 700_PS5UPDATE1.PUP.dec (1.14GB, SELF-magic 0xEEF51454 container, NOT SLB2).
- Output: /root/pup700_out/ - all PUP components extracted.

### PLAINTEXT (fully readable)
- oberon_sec_ldr_{c,d,f}.bin (~406KB): Secure Loader magic E4DB7C02, valid
  header (hdrsize 0x400, entry 0xb0, bodysize, sec-rev, RSA4096 sig region).
  = PSP Initial Program Loader (Hypervisor/Kernel loader), NOT the A53.
  BUT body still AES-CBC encrypted (entropy 8.0) - header only.
- *.bls stubs (emc_salina_c/d, floyd, usb_pdc): SLB2 magic headers; bodies
  mostly entropy 8.0 (usb_pdc_salina_c partially readable Thumb-2, ent 6.56).
- eula.xml, version_name.xml, bd_firm_info.json, mbr.bin: plaintext metadata.

### STILL ENCRYPTED (entropy ~8.0, need real KDF/keys)
- 5_kernel.bin (23MB), 11_titania.bls body, 14/21_eap_kbl.bin,
  2_updatemode.self, /dev/513_wlanbt, /dev/515_ssd0.system_b,
  /dev/516_ssd0.system_ex_b.
- eap_kbl.bin header has Titania-master IV @0x10 (582e2420...); tried
  AES-128-CBC w/ the public Titania2 + EAP-KBL keys (values redacted — see
  psdevwiki/Talk:Keys) at offsets 0x20-0x200 -> ALL garbage. Needs real KDF/
  format (two-layer: Titania wrapper -> EAP KBL inner). Same wall as
  SELF_DECRYPT.

### Public key material (psdevwiki/psxhax, CP-Box-CFW research) — values redacted
- EAP KBL Dec Key + HMAC, Kernel Dec + Kernel MAC — documented publicly on
  psdevwiki / Talk:Keys / psxhax. *(key hex not reproduced here)*
- Titania master keys per rev (IV+Key) covering EFC IPL + EAP KBL IDs.
- Deep CCP/PSP keys STILL locked (deepkicks/TitaniaPy = active research,
  session-based crypto oracle, keys never touch RAM).

### Titania SoC cores (symbrkrs Beyond-Oberon SAS2024) - Unicorn-able!
- 4x Cortex-R5 = EFC (NAND ctrl), 1x Cortex-A7 = EAP (low-power),
  1x Cortex-M = BCM. All ARM -> Unicorn-emulatable. Firmware in .dec blobs.
- A53/MP4 = Cortex-A53 service coprocessor (a53.elf/el3_boot.elf), deci5s
  debug iface to targets cp/eap/main/mp3/mp4/sycorax/big.

### Bottom line
- .dec = container-decrypted inventory, NOT runnable firmware. All bodies
  still encrypted -> same SELF/secure-loader KDF wall. Extraction = map only.

## SESSION UPDATE 13 - A53 = AEOLIA security coprocessor; eap_kernel NOT in update PUP (2026-11-26)

> **CORRECTION / STATUS (2026-11-28, public-review pass):** two claims in this
> entry need qualification before relying on them.
> - **Naming:** "Aeolia" here is the A53-coprocessor codename from the cited
>   talk. On the PCI/device side the PS5 southbridge/PCIe complex is **Belize**
>   (`ps5_belize.c`, `belize-glue`); "Aeolia" PCI functions tested were a
>   decoy (`0x90a1`=Aeolia RTC vs `0x90cc`=Belize RTC). Treat the two names as
>   distinct — do not conflate coprocessor codename with PCIe-glue function.
> - **Role:** the MP4/A53 is a **service/management** coprocessor (ICC, power
>   management, `deci5s` debug) per the `a53io`/`a53mm`/`mp4`/`decid` drivers.
>   SELF decryption is the **PSP (`sbl0`) Secure Module** — "A53 = the SELF
>   decryption oracle" is an *unproven hypothesis*, not established. See
>   `SELF_DECRYPT_NOTES.md` §8 for the SM-mediated-decrypt finding.

### ARCHITECTURE CORRECTION (hardwear.io Specter talk + se7ensins PUP RE thread)
- MP4/A53 = **Aeolia** = Sony-designed SoC, DUAL Cortex-A53 cores + own OS,
  independent of x86. Kernel calls it ''a53''/''mp4''.
- Aeolia roles: hypervisor mem-protect (AMD SVM NPT), SELF authenticate,
  HW security keys, secure boot. PS5 runs TWO secure kernels: Sony Secure OS
  (MP0) + AMD Secure OS (MP3/PSP); A53/Aeolia is the THIRD security element
  ''moves secure stuff from x86''.
- **SELF/firmware decryption keys live in Aeolia secure storage** => the A53
  IS the decryption oracle. Getting A53 right in Unicorn = path to SELF dec.
- deci5 = Debug Comm Interface to coprocessor targets cp/eap/main/mp3/mp4/
  sycorax/big.

### eap_kernel = the Aeolia A53 OS (~330-466MB, 5 hw-variant copies in 5.50)
- ''Aeolia Application Processor kernel ... OS running on the security
  co-processor ARM cores.'' THIS is the real A53 OS firmware.
- **NOT present in either update .dec** (700 1.14GB + older 902MB) - update
  PUPs ship only CHANGED components. eap_kernel is in the RECOVERY PUP
  (PS5UPDATE2.PUP.dec) or on-device only.
- We HAVE a53.elf/el3_boot (~1.5MB) + a53_1360_full_v2.bin (786KB) = the A53
  EL3 BOOT firmware (Unicorn target). eap_kernel = fuller OS, separate/larger.

### Public EAP/Aeolia key material (psdevwiki Keys + Talk:Keys + psxhax) — values redacted
- EAP Kernel Cipher Key + IV (AES-128-CBC) — "decrypt PS5 EAP Kernel".
  *(key/IV hex not reproduced; see psdevwiki/Talk:Keys)*
- EAP KBL Kernel Dec Key + MAC, EAP KBL Dec Key (AES-128-CBC IV=0),
  EAP KBL HMAC — all publicly documented. *(values redacted)*
- Titania master keys (IV+Key) cover EFC IPL + EAP KBL IDs 0x6/7/8/0xE/0x15.
- Talk:Keys has eap_decrypt_header + aes_decrypt_cbc_cts reference script.
- Deep CCP/PSP keys still locked (TitaniaPy = active hw research).

### eap_kbl.bin decrypt attempts (on extracted 14_eap_kbl.bin)
- Header: magic 1d334777, Titania-master IV @0x10 (582e2420ecd9..).
- Tried AES-128-CBC: Titania2 key, EAP-KBL dec/kern keys, zero/titania/eap IVs,
  offsets 0x20-0x200 -> ALL high-entropy garbage. Needs real KDF/format
  (likely Titania wrapper -> inner EAP-KBL keyslots -> per-key AES). NOT a
  simple single-shot AES-CBC.

### Tools located
- zecoxao/ps5-pup-decrypt (makes .dec via running PS5), ps5-pup-unpacker
  (extracts .dec -> components; built at /root/pupunpack/pup_unpacker).
- se7ensins thread has pup_extract.py + analyse_extracted.py + extract_a53.py
  attachments (forum-login gated).
- AsakuraFuuko/a53dump - dumps a53.elf via SDBGP 0x01190201 (verified 12/13.60).
- idlesauce/PS5-SELF-Decrypter + ps5-self-pager - SELF dec needs LIVE kernel.

### Bottom line
- .dec = decrypted CONTAINER inventory; all firmware BODIES still encrypted.
- A53=Aeolia=decryptor is the strategic prize; eap_kernel (Aeolia OS) needs
  recovery PUP or dump. a53.elf (EL3) is what Unicorn currently runs.

## SESSION UPDATE 14 - mp4/softc.bin kernel softc analysis (2026-11-26)

Source: G:\mp4\softc.bin (4KB live kernel dump of MP4/A53 device softc, from
jailbroken PS5). Analyzed pointer classes + structure layout for QEMU model.

### softc layout (offsets -> meaning)
- 0x000-0x160: ARRAY of ~4 channel/queue descriptors, stride 0x50 (80B).
  Each desc fields (10 qwords):
    +0x00 heap buf A   (0xffffba9b019exxxx DMA-coherent buf)
    +0x08 index        (1,2,3,4)
    +0x10 heap buf B   (0xffffba9b019exxxx)
    +0x18 CONST 0xFEE00000  (MMIO/phys candidate - see note)
    +0x20 channel/function ID (0x58,0x59,0x5a,0x5b = 88-91)
    +0x28 kdata ptr1    (0xffffffff8c5c0bxx, +8/entry)
    +0x30 kdata ptr2    (0xffffffff8c5c50xx, +8/entry)
    +0x38 size/count
    +0x40 shared heap   (0xffffba9b0193d000, same all)
    +0x48 index2
  kdata ptr pairs (8c5c0bxx / 8c5c50xx) = likely {handler,ctx} dispatch table.
- 0x160: ASCII ''00 B00 '' version/board string fragment.
- 0x170-0x340: APERTURE / shared-memory map table.
  Repeating entries stride ~0x38 mapping KVA(devmap) -> PHYS base + sizes +
  ring addr. Key physical regions (see below).
- 0x4e0+: flags (0x00010001, 0xffffffff0000000b, bitfield 0x0112021200020000)
- 0x6b0: phys 0x70000000 + KVA 0xffffff809d200000 (another aperture)
- 0x6f0/0x710/0x730: func-ptr array 0xffffffff8c5caf28/30/38 (+8 stride)
- 0x7b0-0x7c8: func-ptr array 0xffffffff8c5c13f0/f8/400/408 (+8 stride)
- 0x7d0: 0xffffffff8f1c9208

### PHYSICAL shared-memory / DMA aperture map (for QEMU guest RAM)
- 0x50000000  = shared window/aperture base (repeated constant)
- 0x50a00000,0x50c00000,0x50e00000,0x51000000,0x51200000,0x51400000,
  0x51600000,0x51800000,0x51a00000,0x51c00000,0x54000000
  = 0x50xxxxxx-0x54xxxxxx aperture range (rings/shared bufs).
  NOTE: 0x50c00000 = the A53 command-ring IOMMU base we already found!
- 0x5e3e4000,0x5e3e8000,0x5e3ec000,0x5e3f0000 = FOUR command rings,
  16KB apart; +0x8 offset = doorbell/flag (seen as 0x5e3e4008 etc).
- 0x60000000,0x6c000000,0x70000000 = higher apertures.
- 0xfdd88000,0x0f8b0000 = high/other regions.
- Kernel devmap VAs: 0xffffff809c800000/9c728000/9d000000/9d200000 and
  0xffffff80a4fe0000/4000/8000/c000 (ring mappings, 16KB apart).

### Interpretation for QEMU MP4 model
- The device DMAs into ordinary guest DRAM apertures (0x50xxxxxx rings,
  0x5exxxxx ring pages). No special BAR needed for these - just ensure the
  guest RAM exists and the model can DMA there. The x86 kernel maps them at
  0xffffff80a4fexxxx.
- Channel descriptors carry per-channel DMA bufs (heap), a channel ID
  (0x58-0x5b), and a dispatch table (0xffffffff8c5c0bxx/0x8c5c50xx) - these
  are the command queues the a53mm/a53io ioctl path drives.
- 0xFEE00000 constant in each desc: candidate MMIO/doorbell base. NOTE
  0xFEE00000 is also the x86 LAPIC base - ambiguous; may be a doorbell
  register block OR an APIC/MSI-related field. Needs kernel-side confirm.
- Func-ptr arrays at 0xffffffff8c5cafxx / 0xffffffff8c5c13xx = driver ops.

### Still needed
- Identify WHICH softc this is (a53mm vs a53io vs mp4-core vs deci) - the
  kdata/func ptrs are kernel VAs; correlate w/ kernel-13.60-live.bin symbols.
- Confirm 0xFEE00000 meaning + real doorbell MMIO offset within BAR2.
- Map channel IDs 0x58-0x5b to actual MP4 command channels.

## SESSION UPDATE 15 - softc.bin driver identification (2026-11-26)

Correlated softc.bin against kernel-13.60-live.bin (virtual dump; RIP-rel
offsets resolve as file offsets). Driver code regions located:
- a53mm_priv : code ~0x6256e0 (small-offset struct parse/validate)
- a53mmsys   : code ~0x819fa0-0x849d03 (fields [r14+0x30..0x58])
- A53IO      : code ~0x3d7adf-0x3e4c8f
- mp4/mp40   : code ~0x51ca71,0x529ecb + mp40q ~0xc220b5,0xc244da,0xc28e71
- deci5s     : code ~0x4e6f15,0x4e8d99,0xafa065 ; deci_target ~0x54c0bb
- mini-syscore refs ~0x5379a2+

Driver source paths embedded: W:/Build/J03950001/sys/mp4/x86/kernel/modules/
a53mm/a53mm.c (+ a53mm_privilege_mo...). Strings: A53IO_CTRLR, ''fake a53io
ctrlr is loaded'', process_nsid3_ring_command, mp4_queue_thr0,
mp40:%s:mp4q->mp4q_n_pend, mmSDMA0/1 regs, SceDeciTargetMainChRingSpin,
deci5s_suspend_phase0, deci_target_init, a53mm_app_post_swapin.

### softc.bin verdict
softc.bin = the **MP4 device main softc** (the structure behind the mp40/mp4
PCI function / parent device). Evidence:
- mp40 code loads a GLOBAL softc singleton (mov rbx,[rip+..]) and touches
  fields at +0x4e4..+0x740 - exactly softc.bin''s ops/counter/table region.
- Layout: 4 channel descriptors (+shared-mem aperture map = a53mm domain,
  + command rings/IDs + ops tables = mp40/a53io domain) => parent device
  softc aggregating all MP4 sub-state, not a single leaf driver.
- Only ASCII is ''00 B00 '' board/rev fragment @0x165.

### Field map confirmed vs mp40 code
- +0x4e0 flags 0x00010001 ; +0x4e8 0xffffffff0000000b ; +0x4f0 bitfield
- +0x4f8 (mp40 writes 0x20) ; +0x508/+0x518 counters (mp40 increments)
- +0x6e0 ops/sub-struct base ; +0x6f0/0x710/0x730 {kptr,heap} handler pairs
- +0x740 heap ptr (mp40 mov rdi,[rbx+0x740])

### QEMU takeaway (unchanged, now confirmed)
Device DMAs into guest DRAM apertures: rings @0x5e3e4000/e8000/ec000/f0000
(16KB apart, +8 doorbell), shared bufs in 0x50a00000-0x54000000 incl the
0x50c00000 A53 cmd-ring base. Model needs: guest RAM there + MMIO doorbell
regs + the channel dispatch the ops tables point to.

## SESSION UPDATE 16 - VA base NAILED + driver softc globals (2026-11-26)

### kernel-13.60-live.bin base = 0xffffffff80000000  (CONFIRMED)
Verified 3 ways: (a) 139,946 stored qwords fall in-dump VA range
[0xffffffff80000000, 0xffffffff862c0000) - densest of all candidate bases;
(b) pointers into rodata resolve to real string starts (e.g. ''dump 0x%x(%d)
DWs from GDS base''); (c) rip-rel targets land on function prologues.
Dump covers kernel image VA 0xffffffff80000000 - 0xffffffff862c0000.
Driver code/rodata VAs: a53mm~0xffffffff8062xxxx, a53mmsys~0xffffffff8081xxxx,
A53IO~0xffffffff803dxxxx, mp40~0xffffffff80c2xxxx, deci~0xffffffff804e/8054xxxx.

### IMPORTANT: softc ops/fn ptrs point OUTSIDE this dump
softc.bin kptrs 0xffffffff8c5c0bxx/8c5c50xx/8c5cafxx/8c5c13xx/8d6b9281/
8f1c9208/8f9e4188/8e562498 -> VA 0xffffffff8c-8f = ABOVE dump end
0xffffffff862c0000. These are a HIGH kernel-map / runtime-alloc region
(dynamically-allocated ops tables or module space), NOT in kernel.bin.
Cannot resolve to functions w/o a dump of 0xffffffff8cxxxxxx or module imgs.

### Device softc globals (0xffff8e77... heap region) found per driver
- mp40  : global softc ptr @fileoff 0x3deeb58 = 0xffff8e7701996000
          (mp40q accesses [rbx+0x6e0],[rbx+0x740],[rbx+0x4e4-0x518] - MATCHES
          softc.bin func-table/counter region => softc.bin IS mp40-family)
- deci  : 0xffff8e77033a6080 , 0xffff8e775ff82920
- A53IO : array of ~9 chan ptrs glob@0x34d1800-0x34d1838 -> 0xffff8e7701c0xxxx
          (a53io ring/channel array)
- a53mm : many heap ptrs (shm mgmt) e.g. 0xffff8e7701904000/1904028/17b5200
- a53mmsys: 0xffff8e77019aa0d0, 0xffff8e7703395800, 0xffff8e7703389300 ...

### softc.bin ID (high confidence)
= the **mp40/mp4 PCI device softc** (parent MP4 device). mp40 code loads this
exact global softc and touches +0x6e0/+0x740/+0x4e4-0x518 which line up with
softc.bin''s ops-table(0x6f0-0x740)+counter(0x4f8-0x518) fields. The embedded
channel descriptors(0x000-0x160) are the mp4 command queues; the aperture map
(0x170-0x340) is the shared-memory the device DMAs into. a53io/a53mm/deci are
child devices w/ their own smaller softcs in the same 0xffff8e77 heap region.

### Still open
- Resolve 0xffffffff8c5cxxxx ops-table targets -> need high-region dump.
- Map channel IDs 0x58-0x5b + 0xFEE00000 const to real MP4 cmd channels/doorbell.

## SESSION UPDATE 17 - softc.bin = a53mm per-app softc (sc)  [CORRECTS upd14-16]

VA base kernel-13.60-live.bin = 0xffffffff80000000 (confirmed). Driver field
strings mined from kernel_raw_1422.bin reveal the real owner:

### a53mm driver structure (from assertion/format strings)
- GLOBAL ''a53mm_context'': .state (A53MM_STATE_DORMANT/INITIALIZING_DEV/
  MODIFY_PRIV/MODIFY_PG/SWITCHING_APP/PROC_SUSPEND/RESUMING/RUNNING/
  SWAPPING_IN/SUSPENDING/APPRING_SUSPEND), .current_owner(pid),
  .icr_taskqueue, .admin_ring, .mtx_info, .wait_init_dev,
  .proc_suspend_count/.appring_suspend_count/.app_switching,
  .mem_mm_private.size, .admin_result.wait_admin_ioc
- PER-APP softc ''sc'' via a53mm_find_sc(pid):
    sc->appParam.appId.m_pidApp , sc->appParam.addressInfo.m_gameBudgetPA_2M
    sc->config.target_type , sc->serial , sc->state , sc->p->p_pid
    sc->cq_spq_left (cq/spq), input rings[] {kva, mp4 bus addr, size}
    page tables cpu_pte[]/gpu_pt0e[]/gpu_pt1e[] (A53MM_CPU_PT/GPU_PT)
- Modules: a53mm.c, a53mm_privilege_mode.c, a53mm_util.c,
  a53mm_error_handling.c, a53mm_page_table.c, a53mm_input_ring.c
- Ring cmd path: process_input_ring_command / process_admin_ring_command /
  process_nsid1/3_ring_command ; mp4_intdev_channel_init ; a53mm_ioctl
- Addr xlat: a53mm_mem_pa2va / a53mm_ioma2va / is_mapper_pt_pa(sc,..)
- KEY fmt: ''input ring[%02d] RING kva: %p, mp4 bus addr: %p, size: %#x''
  -> rings have kernel-VA + MP4-BUS-ADDR + size. softc.bin''s ring phys addrs
  (0x5e3e4000/e8000/ec000/f0000, 0x50c00000) ARE the mp4 bus addrs.

### VERDICT: softc.bin = an a53mm ''sc'' per-app softc dump
- channel descs (0x000-0x160) = the app''s INPUT RINGS (kva buffers + ids)
- aperture map (0x170-0x340) = page-table / shared-mem mappings (cpu/gpu PT)
- ops tables = a53mm method/dispatch tables
- ''00 B00 '' = appParam/rev fragment
(CORRECTION: earlier ''mp40'' guess was a same-sized-softc coincidence;
 a53mm owns rings+shm+PT = softc.bin content.)

### QEMU/Unicorn implication (IMPORTANT)
- a53mm owns the x86<->A53 shared-memory + translation layer:
  cpu_pte = how x86 maps A53 mem ; gpu_pt = how A53/co-proc maps mem.
- ''mp4 bus addr'' = the IOVA/phys addr in the MP4 device''s DMA space.
- QEMU ps5_belize must present: rings at those bus addrs + doorbell/mailbox
  regs + whatever a53mm writes into the rings for the A53 fw to consume.
- The A53 fw (a53.elf) runs under these PTs - our Unicorn harness should
  mirror the same VA<->PA the rings use.

## SESSION UPDATE 18 - CORRECT VA map + device/cdevsw + a53mm_ioctl  (2026-11-26)

### Authoritative VA layout (from Dump-Kernel-13.60.7z README/JSON)
- kernel_TEXT : file 0x0      -> VA 0xffffffff9e3f0000  (13,369,344 B = 0xCC0000)
- kernel_DATA : file 0xCC0000 -> VA 0xffffffff9f0b0000  (90,177,536 B)
- 688 unmapped data pages zero-filled. (NB: earlier ''base=0xffffffff80000000''
  was WRONG - only relative offsets were valid; absolute VAs corrected here.)
- Mapping: off<0xCC0000 -> VA=0xffffffff9e3f0000+off ; else
  VA=0xffffffff9f0b0000+(off-0xCC0000). Driver code e.g. a53mm@file0x6256e0
  = VA 0xffffffff9ea156e0. Strings file0x1345495 = VA 0xffffffff9f735495.

### Device/cdevsw records FOUND in data region (file ~0x2540000)
- a53mm   rec @0x25404f8: name->''a53mm'' + 12 TEXT fn ptrs (jmp-stubs ->
  real fns) + device softc heap ptr 0xffff8e7703395800
- a53mmsys rec @0x2540618: name->''a53mmsys'' + fn ptrs + softc 0xffff8e7703395400
- Method stubs mostly return 0x13 (ENODEV/EOPNOTSUPP) - minimal /dev surface.

### a53mm_ioctl @ file 0x824340 (VA 0xffffffff9ec24340)  *** KEY ***
Compares cmd(rsi) vs ioctl consts; jump-table for nr range. ALL type=0xac,
dir=RW (_IOC_READ|_IOC_WRITE):
  0xc030ac01 nr=1  sz=0x30   0xc030ac02 nr=2  sz=0x30   0xc030ac03 nr=3  sz=0x30
  0xc010ac0a nr=0xa sz=0x10
  0xc038ac05 nr=5  sz=0x38   0xc038ac06 nr=6  sz=0x38   0xc038ac14 nr=0x14 sz=0x38
  0xc070ac05 nr=5  sz=0x70   (+ jump-table cmds nr~1-0xe via 0xc030ac01 base)
These are the user->kernel commands (mini-syscore etc.) for A53 mem/rings/shm.

### Status
- softc.bin = a53mm per-app sc (CONFIRMED via field strings)
- ops ptrs 0xffffffff8cxxxxxx still = un-dumped high region (module/kernel-map)
- BUT static ioctl/cdevsw now fully resolvable -> command protocol obtainable

## SESSION UPDATE 19 - A53+MDSR WitchKing dump: FULL MP4 map SOLVED  (2026-11-26)

New artifact: ps5-jb/a53_1360_witchking/ = a53-reconstructed.elf (real AArch64
Oberon-KDE 13.60 fw, 7 PT_LOAD, entry 0x4c00000), a53-window-1360.bin (SRAM
0x0-0xC0000), io_mdsr.txt + mm_mdsr.txt (live boot logs). mp40 device_t found
by dump tool: softc=0xffff9bc8098c5000 bar2=0xffff9bc8e0400000 (that boot).

### mm4p_* parameter block (read by A53 fw - THE device contract)
  mm4p_magic=0x113cb553  mm4p_flags=1
  mm4p_msi_address      = 0xFEE00000   <-- x86 LAPIC/MSI doorbell addr!
  mm4p_msi_vector_loader0=0x58
  mm4p_msi_io           = 0x59
  mm4p_msi_mm           = 0x5a
  mm4p_msi_vector_loader1=0x5b          <-- = softc.bin channel IDs 0x58-0x5b!
  mm4p_pasid_kernel     = 1
  mm4p_mm_rings_ioma    = 0x50c00000    <-- command rings (64KB, m_sizeRings)
  mm4p_mapper_page_table_ioma = 0x54000000  <-- aperture/PT map
  mm4p_iommu_command_buffer_pa   = 0x4130000 (size 0x2000)
  mm4p_orbis_sdk_version=0x13590001  mm4p_prospero_sdk_version=0x13600007..

### IOMMU/IOVA map (mimi_pa <-> iommu_addr the A53 uses)
  g6d5_fix      pa 0x60000000 -> iova 0x50000000 sz 0x800000
  iommu_mmio    pa 0xfdd88000 -> iova 0x50e00000 sz 0x4000
  sdma0_mmio    pa 0x0a5e4000 -> iova 0x51000000 sz 0x4000
  sdma1_mmio    pa 0x0a5e8000 -> iova 0x51200000 sz 0x4000
  sdma0_rb      pa 0x0a5ec000 -> iova 0x51400000 sz 0x4000
  sdma1_rb      pa 0x0a5f0000 -> iova 0x51600000 sz 0x4000
  mmDVM_IOMMU_RB=0x51800000  mmDVM_SDMA0_RB=0x51400000

### A53 code/data VAs (reconstructed ELF PT_LOAD)
  entry=0x4c00000 MM_CODE ; IO_CODE=0x4e28000 ; SHARED_CODE=0x501b000
  data segs 0x4862000/0x4468000/0x4085000/0x46b6000
  local SRAM/PA window 0x88400000-0x887ffc00 ; sysvaKernel 0x50000-0x4fffff
  vaSramMmController=0x40850c0 vaSRAM_MmController_BC=0x4c00000

### BootConfig ring params (MmcBootConfig)
  m_sysvaRings=0x50c00000 m_sizeRings=0x10000 m_pasidKernel=1
  m_sz_ICR_Log2Minus1=0x9 ; InputRing0,2,3,4 Log2Minus1=0x9 (2^10) rest 0
  OutputRing1=0x6 OutputRing2=0 ; m_bootParams=0xfedcba98 m_msiInterrupt=0x5a
  addressInfo fields == sc->appParam.addressInfo (pageTable/gameBudget/
  mapperManaged/multimap apertures, pidApp, pasidIndirect)

### C2P doorbell command
  msi_write_c2p_ack: command 0x20303000 <- 0x20303002/0x0d/0xae
  (A53 writes MSI msg 0x20303000-series to doorbell host; SKIP=not drained)

### QEMU model contract (now concrete)
Device must expose: rings@IOVA 0x50c00000(64K) + IOMMU cmd buf + MMIO
iova 0x50e/0x510/0x512/0x514/0x516 (sdma/iommu/rb) + MSI doorbell to
LAPIC 0xFEE00000 vec 0x58-0x5b + mapper PT @0x54000000. A53 fw =
a53-reconstructed.elf for Unicorn.

## SESSION UPDATE 20 - SYMBOLIZED A53 ELF (a53-13.60-Senior-named)  (2026-11-26)

New artifact ps5-jb/a53_1360_witchking/a53-13.60-Senior-named.elf:
ELF64 AArch64, entry 0x4c00000, FULL .symtab (1226 syms) + sections:
  .text.sram@0x4c00000(0x1b000) .text.dram_mmc@0x501b000(0xd000)
  .text.dram_ioc@0x4e28000(0x3a000) .text.el3_dump@0x100000(0x28000)
  .data.hw_regs_085@0x4085000 .data.nvme_regs@0x4468000
  .data.hw_regs_6b6@0x46b6000 .data.hw_regs_862@0x4862000
  .data.mmprivate@0x6200000(2MB) .data.cmd_rings@0x7f800000(64KB)
  .data.iommu_mmio@0xfdd88000(16KB)
syms saved -> a53_1360_witchking/a53_syms.txt

### Firmware = TWO coprocessors
- MMC (Memory Mgmt Ctrl) @0x4c0xxxx: page tables/TLB/map/unmap, PASID,
  MmPipelineApp_update{Map,Unmap,Multimap,Remap,PtManager,Rings},
  submitDvmTlbi, vaAttributeToPte/Pde, ptStage/pdeStageDispatchCh1-5
- IOC (I/O Ctrl = NVMe/flash) @0x4e2xxxx+0x4c17xxx: command rings, SQ/CQ,
  IOC_pipelineMainLoop, commandDispatch10way, opcodeDispatch,
  ptdma{Submit,Completion,VqProcess}, nvmController/SubmissionQueue

### DOORBELL protocol (disassembled)
- IOC_ringSubmissionDoorbell @0x4e29458:
    str w8,[x9,x11]  x11=0x02021004  x9=(qid<<7)&0x1f000
    => write ring TAIL to doorbell[qid] @ 0x02021004+qid*0x80
       (dsb st + dc cvac flush ring first)
- IOC_updateCompletionQueueHead @0x4e294ac:
    ldr w8,[x9,x8]  x8=0x02021008  => read completion HEAD @ +4
- IOC_writeDoorbellAndUpdateState @0x4e28a4c:
    writes 0x4468800c (.data.nvme_regs+0xc) = NVMe SQ doorbell
- updateTailFromMailbox @0x5026418: mailbox tail ptr (ring idx masking)

### QEMU contract refined
A53 expects: ring doorbell array @0x02021004(+qid*0x80, +4=comp head),
cmd rings VA0x7f800000/ioma0x50c00000, iommu_mmio@0xfdd88000,
nvme_regs@0x4468000, MSI->LAPIC0xFEE00000 vec0x58-0x5b.

## SESSION UPDATE 21 - firmware RUNS in Unicorn + MMIO map  (2026-11-26)

Ran a53-13.60-Senior-named.elf under a53emu/a53run.py Runner (Unicorn 2.1.4,
ARM64, sysreg emu + MMIO log). NOTE: ELF is a mem-reconstruction - section
heads are DATA headers not code; entry=0x4c00000 not directly executable.
Real entries: mm_controller_run@0x4c010f0 (main loop, x0=MmController*),
cmd_ring_consumer@0x4c014d0, cmd_ring_processor@0x4c0182c,
MMC_executePipeline@0x4c01710, hw_register_setup@0x4c02044,
authid_gate_cmd_dispatch@0x4c02458, interrupt_handler_dispatch@0x4c02eb4.

### Ran mm_controller_run(0x4c010f0) w/ scratch obj -> MMIO harvested:
  R 0x2001000,0x2002000  (status)
  R 0x2010058,0x201005c  (ctrl status pair - mm_controller_run polls)
  R 0x2290000,0x22902c0
Then crashed @0x647bc2c = bad fn ptr (zeroed obj) -> NEEDS real init.
=> MP4 register window for A53 ~= 0x0200_0000-0x022f_0000 ; doorbell array
   @0x02021004/0x02021008 (+qid*0x80). Confirmed fw executes + touches HW.

### To run commands need: MmController obj init (fields @+0x140..0x4fc reg
ptrs, +0x3a8/0x3ac/0x410/0x418/0x430/0x438/0x450/0x475 state) + ring structs
@VA0x7f800000 + boot config. Next: replicate boot init OR craft minimal ctx.

## SESSION UPDATE 22 - ps5-mp4 QEMU device model wired  (2026-11-26)

Added TYPE_PS5_MP4 (\ ps5-mp4\) to harness/qemu-device-models/ps5_belize.c.
PCIe endpoint (ARI cap @0x100, endpoint cap @0xa0, 32-vec MSI @0x50).
Per-instance ids via props: vendor/device/classid/revid/dbg (default
Sony 0x104d/0x90c9). BAR0=reg window (MP4_REG_SIZE 0x400000), BAR1=shm
aperture (MP4_SHM_SIZE 0x800000, g_malloc0 ram_ptr for bridge sharing).

Register semantics implemented from fw disasm (A53-view addrs -> BAR0 off):
  status 0x1000/0x2000 ; ctrlstat 0x10058/0x1005c ; misc 0x290000/0x2902c0
  ctrlreg 0x2060000 ; DOORBELL @0x21004 stride0x80 (write=ring tail +
  MSI vec 0x58+(q&3); read +4 = completion head)
Doorbell write -> msi_notify(dev,0x58..0x5b) so host a53mm sees completions.
Instantiate: -device ps5-mp4,device=0x90c9 (or 90ca/cb/d7/dc),dbg=on

HONEST STATUS: register OFFSETS are A53-view addrs mapped to BAR0 - the
x86 a53mm BAR layout is NOT yet verified; BAR1 shm is placeholder for the
0x50c00000 rings (IOMMU xlat not modelled). Needs a boot to see real
BAR usage + iterate offsets. This is the PCI shell + discovered semantics,
not yet a verified model.

## SESSION UPDATE 23 - mp40 identity corrected + boot script  (2026-11-26)

CORRECTION: mp40 = AMD 0x1022:0x13ef on ARIEL bus func3 (devfn 0x03), NOT
Sony 0x90XX. mp4 driver probe validates magic 0x1022/0x13ef. 0x90cb=Belize
SD/MMC. SoC bridge=0x13df ArielRC=0x13e0 IOMMU=13e1 enc=13ec/13ef.

ps5-mp4 defaults now vendor=0x1022 device=0x13ef (was wrongly 0x104d/0x90c9).

NEW harness/boot/session_mp4dev.sh = session157r6.sh base + added:
  -device ps5-mp4,bus=trc,addr=0.3,dbg=on   (dev0 fn3 = mp40)
  stderr -> qemu_err_mp4dev.txt (dbg reg/BAR traffic lands here)
PREREQ: build ps5_belize.c into <qemu-8.2.2>/hw/misc + meson.build, point
QEMU= at that build. EXPECTED: mp40 gets ZERO config reads until pcist is
un-refused + Ariel enumerated (topology blocker) - boot CONFIRMS + logs any
BAR access that does occur. This is the correct device+position; reachability
is the separate pcist/bus-map problem.

## SESSION UPDATE 24 - pcist/bus-map FULLY DECODED (disasm)  (2026-11-26)

### pcist_load @0xffffffff806c9e70 (seg1 off 0x4b9e70) requirements:
  ctx=malloc(0xf8)->global; find_device_by_pci_id(0x1022,0x13df)||(0x13e4)
  = SoC PCI bridge (panic 'Not found soc pci bridge' if absent);
  find_device_by_pci_id(0x104d,0x90eb)=titania-f0 (panic if absent);
  helper_A 0xffffffff806ca0c0 scans bus1..31 dev0fn0 for 0x104d:0x910d
  = 'salina usp' = apcie0/Belize-PCIe-glue (NOT 0x90d7 - code says 0x910d);
  returns busnum->ctx+0x98. helper_B 0xffffffff806ca2d0 = cfg-read jump tbl.

### mp40/mp4 resource-bind @0xffffffff80ae3ae0:
  find_device_by_pci_id(0x1022,0x13ef)->global; find_device_by_nameunit('mp40')
  must == same device_t; alloc 0x40000 (256KB shm/rings); registers 5 regions.
  PANICS if 0x13ef absent. nameunit only via pcist/Sony registry.

### find_device_by_pci_id @0xffffffff80508390:
  walks global device list head 0xffffffff82b08df0; node+0x00=next,+0x18=dev,
  +0x34=vendor(u16),+0x36=device(u16). Position-agnostic => any enumerated bus.

### PS5 PCI config = INDIRECT SFC proxy (ps5-linux common.c):
  sfc_read(domain,bus,rid,reg): busno==0|32 -> 0xd90=4,0xd80 addr,rd 0xf80 win;
  busno<32 -> 0xd10=(busno==1?4:5), 0xd00=(busno<<24)|(slot<<19)|(func<<16)|(reg&0xf80),
  rd (reg&0x7f)|0xf00. ARI BROKEN: next_ari_fn=fn+1 contiguous 0..44 (commit
  639992e). func field 3-bit; ARI func>7 -> (slot,func) proxy rid.
  titania-f0 already models 0xd00/0xd10/0xf00/0xf80 windows.

### CONFIRMED device map (psdevwiki):
  pci1 Titania/Salina ARI func0x00-0x19: 0 nvme0 90eb,1 tpcie0 90ec,
    2-6 Salina 9104-9108, 0x10 bxe0, 0x17 apcie0=0x910d(HPET host), 0x19 deci_shm
  pci2 Ariel func0x00-0x06: 0 gc0 1002:13db,1 az0 13ea,2 sbl0 13ec,
    3 mp40 1022:13ef(BAR2 0xe0400000!),4/5 xhci,6 ajm0
  bridges: 1022:13df=SoCPCIbridge 13e0=ArielRC 13e5/e6=GPP

### THE CRUX (single-bus limit):
  kernel enumerates ONLY pci0(pcic.0)+pci1(trc secondary). pad/arl/nested
  bridges -> 'no driver attached' = NO kernel pciN. So ALL devices must sit on
  trc secondary (pci1) OR a 2nd bus that gets a pciN. dev0fn0 conflict:
  titania-f0(0x90eb) anchors the Titania ARI device at func0, but pcist wants
  0x910d at dev0fn0 of a bus1-31 -> needs a SECOND enumerated bus (USP/SoC
  domain) whose dev0fn0=0x910d. => need a bridge the kernel recurses: the
  SoC PCI bridge 0x13df as a real downstream/secondary-bus device is the
  architecturally-correct host for that 2nd domain.

## SESSION UPDATE 25 - pcist/bus-map UN-REFUSED + 2-domain topology wired  (2026-11-26)

### Serial-log proof of single-bus limit (session157r6-serial.log):
  pcib0=ACPI host-bridge -> pci0(pcic.0); pci0 sees pad@dev23 '<bridge,PCI-PCI>
  (no driver attached)' = NO child bus; trc@dev24 -> pcib1 -> pci1 ONLY.
  Titania drivers (nvme0/tpcie0/fcram0/hpet_pci0) DO attach on pci1.
  => pcib attaches to trc but NOT pad. pad differs by bus-reserve=0x3e.
  HYPOTHESIS: clean 2nd root-port (no bus-reserve) may get pcib->pci2.

### pcist_load PANICS (not graceful) if any device missing:
  0x13df/13e4->'Not found soc pci bridge'; 0x90eb->panic; helper_A 0x910d@bus1-31
  dev0fn0->'Not find salina usp'. So un-refusing P41 with incomplete topology =
  kernel PANIC (hard stop), but the panic STRING pinpoints which device is missing.

### UN-REFUSE mechanism (patch table = dd off/dd len/db expect[len]/db new[len]):
  P41 modevent @fileoff 0x4c9e20: expect=prologue 85,72,137,229,83; new was
  e9->refuse-stub. UN-REFUSE = set new[]=expect[] (no-op write) -> real modevent
  -> real pcist_load. Created:
    harness/trampoline/patches_1422_pcist.inc  (P41 new[]=prologue)
    harness/trampoline/tramp1422_pcist.asm     (%include pcist.inc)
    -> tramp1422_pcist.elf  BUILT (nasm+ld OK)
  PATCH_COUNT stays 62; stub-body @0x9f2f00 left (dead space, unused).

### session_mp4dev.sh now = GENUINE pcist experiment:
  -kernel wp3_boot/tramp1422_pcist.elf (P41 un-refused)
  trc=pci1: titania-f0@0.0(0x90eb) belize@0.1(0x90ec) ari-stubs 0x90c8-cb@1.5-2.0
    + ari-stub 0x13df@2.1 (SoC bridge) + ari-stub 0x13ef@0.3 (mp40, NOT ps5-mp4
    because ps5-mp4 needs QEMU rebuild; ari-stub satisfies find_device_by_pci_id)
  usp=NEW clean pcie-root-port@pcie.0:0x19 (no bus-reserve): 0x910d@0.0 + 0x13e0@0.1
  wp3_boot fixed: was a 13-byte text file '../trampoline', now a real symlink.

### RUN: needs PS5_KERNEL_RAW + QEMU(with ari-stub/titania/belize). Watch serial:
  2nd 'pciN: <PCI bus>' (usp->pci2?), 'Not find salina usp' clears?, pcist_load
  progress, mp40 nameunit, a53mm/a53io. If panic 'Not find salina usp' -> usp did
  NOT enumerate (single-bus is a hard kernel limit) -> next: try 0x910d at pci1
  dev0fn0 by relocating titania-f0, OR investigate pcib attach criteria.

### FINAL session_mp4dev.sh topology (post-fix):
  trc=pci1: titania-f0 0x90eb@0.0 | belize 0x90ec@0.1 | Belize 0x90c8-cb@1.5-2.0
    | SoC-bridge 0x13df@2.1(devfn0x11) | mp40 0x13ef@2.2(devfn0x12)
  usp=clean root-port@pcie.0:0x19: 0x910d@0.0(dev0fn0) | 0x13e0@0.1
  FIXES applied: (a) ari-stub classid is UINT16 -> dropped invalid 0x060400/0x088000;
    (b) mp40 moved 0.3(dev0fn3=dead zone func2-7)->2.2 high devfn; (c) wp3_boot
    text-file->symlink ../trampoline; (d) ps5-mp4->ari-stub (needs QEMU rebuild).
  devfn->func: addr=D.F => devfn byte (D<<3)|F = ARI func no. High devfn (dev1/2/3)
  enumerates; device0 func2-7 do NOT.

## === SESSION 2026-11-27: GENUINE pcist RUNS + mp40 PCI-ENUMERATED (session_mp4f) ===
NOTE: worked in /root/ps5-1422 (the REAL runnable env; the Windows
Desktop\...\PS5-1422-REHOST copy is a STALE divergent branch - its r6.inc has
62 patches vs /root 63, no P47, no bios/kernel). /root QEMU-8.2.2 build has
mp4/ari-stub/belize-glue/titania-f0/aeolia-hpet devices.

- Built tramp1422_pcist.elf from /root 63-patch r6.inc: P41 modevent new[]=prologue
  (expect==new no-op) -> REAL pcist_load FUN_806c9e70 runs; P47 salina-bypass KEPT.
- session_mp4f.sh = session_mp4e topology (real mp4@trc:0.3 1022:13ef,
  0x13df@pcie.0:0x1a, 0x910d@pad+slbr, titania/belize/ari-stubs) + pcist kernel.
- RESULT (serial_mp4f.log): 'MOD_LOAD (pcist) error 6' GONE -> pcist_load ran.
  qemu_err_mp4f.txt: kernel ECAM/CF8 reads mp4 devfn=0x03 -> 0x13ef1022 on
  bus64 (=pci1/trc). pcist_load enumerated the SoC devices. 504 cfg accesses.
- STILL FAILING (unchanged): 'fake a53io ctrlr' (GDB A53-INJECT still armed),
  ariel_init_bc()=0x6, a53ring_map_mp4()=6 x4, a53mm error 16, double-fault.

### WHY mp40 still not bound (matches VERIFIED root-cause above):
- mp40 PCI fn IS in config space but NO 'mp40' device_t/nameunit -> mp4 driver
  probe never invoked -> softc 0xffffffff8402eb88 stays NULL -> a53mm err16.
- mp40 sits on bus64 = TITANIA complex (trc). Real MP4 = pci2 = ARIEL complex
  dev0 func3 (bus 0x20) beside gc/az/sbl/xhci/acp. The Sony fn_loop that maps
  func->device-type runs PER-COMPLEX; the Ariel complex is never built because
  only pci0(bus0)+pci1(bus64) enumerate (single-bus limit) and the Ariel
  RC/bridges (1022:13e0/13df/13e2/13e5) are not on an enumerated bus.

### NEXT concrete step:
Get the ARIEL complex onto the enumerated bus(es) so fn_loop classifies
func3->'mp4'->'mp40': either (a) place full Ariel dev0 ARI func set
(gc 1002:13db,az 1002:13ea,sbl 1022:13ec,mp4 1022:13ef@f3,xhci 1022:13ed/ee,
acp 1022:13eb) contiguously on bus64 device0 (mixed w/ Titania - risky), or
(b) get a SECOND kernel bus for Ariel (the single-bus wall - needs pcib to
attach a 2nd bridge; investigate WHY pad/arl/slbr get 'no driver attached').

## === SESSION 2026-11-27 (cont): ARIEL TOPOLGY + pcist - device_t wall ===
- session_mp4f.sh: mp4e topo (mp4@trc:0.3) + tramp1422_pcist.elf -> real pcist_load,
  mp40 PCI-fn read on bus64. But WRONG bus (Titania).
- session_mp4h.sh = session_mp4g ARIEL topo (pad bus: belize-glue 0x1002:13db@f0,
  ari-stub 13ea@f1,13ec@f2, mp4 0x13ef@f3,13ed@f4,13ee@f5,13eb@f6) + pcist kernel.
  FIXED count-assert 62->63 (mp4g expected old count).
- RESULT (mp4h): kernel/pcist reads ALL 7 Ariel funcs via [cfg] path on pad bus1.
  info pci: pad dev23 secondary=bus1 sub=63 holds gc/az/sbl/mp40/xhci/acp.
  mp40 BAR0@0xfe940000 BAR2@0xfe800000 present. BUT bus_data_devices STILL has
  NO mp40/mp4 node; [0xffffffff8402eb88]=0 -> mp4 attach never ran -> a53mm err16.
- ROOT CAUSE (verified): device_t creation needs a KERNEL-ENUMERATED pciN bus.
  Kernel makes ONLY pci0(bus0)+pci1(bus64=trc). pad(dev23 'no driver attached')
  never gets pcib -> bus1 never scanned -> no device_t -> mp4 probe never called.
  pcist SFC reads reach bus1 funcs but do NOT create device_t (different layer).
- bus-reserve is LOAD-BEARING: pad bus-reserve=0x3e -> pad claims buses1-63,
  trc=bus64 (needed for HPET/timing). Removing it (mp4i) or =1 (mp4j) shifts
  trc to bus2/bus3 and PANICS 'failed to find a polling timer' early.
- NEXT: get pcib to attach pad (dev23) -> pci2(bus1). Investigate WHY pcib
  skips it: identical bridge ID 1b36:000c as trc(dev24, attaches). Hypotheses:
  (a) kernel PCI-enum limit/ordering, (b) pad subordinate=63 too large,
  (c) ACPI DSDT only describes one downstream bus, (d) need bus1->0x20 rename.
  mp40 must land at bus 0x20 dev0 fn3 per IOMMU devid 0x2003 for full match.

## === SESSION cont2: SINGLE-BUS WALL ROOT-CAUSE + pad->bus0x20 achieved ===
- session_mp4k.sh: filler root-ports fllA@0x16(res0x1e), pad@0x17(NO reserve),
  fllB@0x18(res0x1e), trc@0x19. info pci CONFIRMED pad=Bus32 single-bus (0x20!)
  holding all 7 Ariel funcs; trc=Bus64. Bus math: reserve=N -> sub=sec+N;
  no-reserve -> single bus.
- BUT kernel pci_attach picked busno=33 = fllB(@0x18), NOT pad(@0x17)/trc(@0x19).
  pcist then panicked 'Not found titania f0' (trc not enumerated).
- RULE DISCOVERED: kernel attaches pcib to EXACTLY ONE downstream bridge = the
  one at SLOT 0x18 (dev24). mp4h: dev24=trc->bus64. mp4k: dev24=fllB->bus33.
  pad@0x17 and trc@0x19 both 'no driver attached'. So slot 0x18 is special -
  likely QEMU/SeaBIOS marks it as the primary downstream, or kernel ACPI _BBN.
- CONSEQUENCE: only ONE pciN bus ever exists -> cannot have BOTH Titania(0x90eb,
  needed by pcist+HPET) AND Ariel(0x13ef->mp40) as device_t. Single-bus wall.
- mp40 device_t needs kernel-enumerated bus; pcist SFC reads reach bus32 funcs
  but do NOT create device_t (verified: softc 0x8402eb88 still NULL).
- NEXT OPTIONS: (a) put pad@0x18 so ITS bus enumerates - but then Titania lost
  -> pcist panic; need BOTH. (b) kernel-patch PCI enum for 2 buses. (c) find
  why slot0x18 is special (QEMU ACPI/DSDT or kernel pcib match) and whether a
  2nd slot can be enabled. (d) Re-examine if Titania+Ariel can share one bus.

## === SESSION cont3: pcist domain-build RE + softc inspection ===
- Re-read full notes: AUTHORITATIVE = mp4 AMD 0x1022:0x13ef (Sony-0x90XX theory
  was WRONG, reverted at end). mp40 needs find_device_by_pci_id(0x13ef)+
  find_device_by_nameunit(\ mp40\) SAME device_t.
- pcist_load disasm (0x806c9e70): finds bridge(13df/13e4)->slot0@+0x10,
  titania(90eb)->slot1@+0x30, P47 skips salina->bus2@+0x98. Iterates 6 slots
  (0x20 stride) -> FUN_806ca2d0 resource-alloc + kthread FUN_806ca140.
  NO explicit find for 13e0/13e2/13e5 in load.
- kthread FUN_806ca140 iterates slots to 0xc0, calls FUN_804ed7f0 (SFC cfg read)
  = per-domain subordinate-bus scan. Domains defined by BRIDGE secondary bus.
- session_mp4l.sh: added ari-stub 13e0/13e2/13e5 on bus0 -> NO CHANGE (fake
  a53io, ariel_init_bc=6, a53mm err16). ari-stub is NOT a bridge (no secondary
  bus) so pcist cannot route/scan a domain through it.
- pcist softc @0xffffafe10c8f7100 (global 0x83778790): +0x10=0x..c84c400 (13df
  dev), +0x30=0x..c84fe00 (90eb dev), +0x98=0x200(bus2). Other slots EMPTY ->
  only Titania/salina domains built, Ariel domain NOT populated.
- REAL GAP: pcist builds a domain per BRIDGE (reads its secondary bus via SFC).
  Need the Ariel RC/bridge to be a REAL PCIe bridge (secondary bus -> endpoint
  bus) so pcist scans it and registers the funcs -> fn_loop -> mp40 device_t.
  ari-stub lacks bridge semantics. Next: model 13e0/13df as pcie bridges with
  correct secondary bus, OR find which device pcist treats as the domain root.

## === SESSION cont4: bridge-mode ari-stub built + tested (option 1) ===
- EXTENDED ari-stub (ps5_belize.c): added pri-bus/sec-bus/sub-bus int props that
  override config 0x18/0x19/0x1a in config_read -> ari-stub can now masquerade
  as a PCI-PCI bridge with a real secondary bus. ninja build clean.
- session_mp4m.sh = mp4h + 13df(classid=0x0604,pri=0,sec=1,sub=63). RESULT:
  kernel READ 13df bus regs (sec=0x1 sub=0x3f confirmed in qemu_err cfg log)
  and read Ariel stub configs (devfn 0x01-0x06 off=0x18). pcist DID scan bus1.
  BUT: pcist softc still only bridge+titania+bus2 slots; NO Ariel domain slot;
  mp40 still absent; a53mm err16; double fault. UNCHANGED outcome.
- CONCLUSION: pcist SFC config-scan reaches bus1 endpoints but does NOT create
  device_t/nameunit. device_t + fn_loop classification REQUIRE the bus to be
  KERNEL-ENUMERATED (pciN). Single-downstream-bus limit is the hard wall.
- Registry DAT_830a8df0 entries pack vendor/dev @+0x30 (e.g. 0x104d:0x90c8).
- REMAINING IDEAS for REAL enumeration: (a) consolidate ALL needed devices onto
  bus0 + make pad@0x18 the single enumerated downstream bus hosting ONLY Ariel
  endpoints (titania/belize move to bus0) - risky, may break HPET/Titania.
  (b) break single-bus limit via kernel PCI-enum RE/patch or QEMU ACPI fix.
  (c) inject mp40 device-registry entry (make-it-exist) to unblock a53io/a53mm
  bridge testing without real enumeration.

## === SESSION cont5: QEMU<->Unicorn BRIDGE (option: build transport) ===

### Built: a53_bridge.py (Python daemon, WORKING)
- Owns the Unicorn A53 emulator (reuses _a53emu.py A53Emu: delay-loop NOP +
  C2PMSG_0/1 model). Boots fw to steady service loop, serves a Unix socket
  /tmp/a53_bridge.sock. JSON cmds: ping/regs/deci5s. Verified: ping returns
  live pc (~0x6000d04). This is the Phase2 transport PLUMBING skeleton.

### Firmware protocol MAP (from mm_mdsr.txt real-HW boot log + emu traces)
- mm4p header (size 0x290, magic 0x113cb553): msi_address=0xfee00000,
  msi vectors loader0=0x68 loader1=0x6b io=0x69 mm=0x6a, pasid_kernel=1,
  mm_rings_ioma=0x50c00000, mapper_page_table_ioma=0x54000000,
  iommu_command_buffer_pa=0x1ab0000.
- IOMMU map: g6d5_fix PA 0x60000000->IOMA 0x50000000; iommu_mmio
  PA 0xfdd88000->IOMA 0x50e00000; sdma mmio/rb -> 0x51000000/0x51200000/
  0x51400000/0x51600000.
- deci5s/SDBGP handlers (name strings @VA): deci5s_context_handle_sdbgp_packet
  0x1190da, deci5s_context_init 0x11978c, msi_read/write_p2c_command
  0x119d6b/0x119d55, msi_write_p2c_arg1-3, msi_send_command_sync 0x119f44,
  handle_get_conf 0x1185df, handle_set_reg 0x11945d, panic_and_loop 0x118737.
- deci5s cmds: READ_MEMORY 0x01040021, WRITE 0x01040031, GET_CONF 0x01010010.
  SDBGP hdr magic 0x73354450 PD5s, proto 0x20000201, src 0x80ff0180/0x80ff0200,
  dst 0x80ff0201/0x80ff0180.

### CRITICAL FINDING: command intake is INTERRUPT/MSI-driven, NOT polled
- Steady-state emu trace: fw ONLY touches C2PMSG heartbeat (0x3010500 kick /
  0x3010504 ack @pc 0x6000e5c/0x6000ed8), shared-mem magic 0x88000000
  (@pc 0x6000bd8/0xbdc), and hw-cmd port 0xa1010104/0xa101010c (@0x6000020).
- Injecting a deci5s pkt into shared mem 0x88000100 + C2PMSG kick => fw NEVER
  reads it (stays in heartbeat). Commands need the MSI->GIC->ISR->task->handler
  path, which the emulator does NOT model (no GIC/ITS/MSI).
- Exception path: VBAR_EL3=0x1000 -> common dispatcher 0x2214 -> context dump
  0x6000f44 (prints regs on EVERY exception). Real dispatch is RTOS-internal.

### BLOCKER for a WORKING command path
Need ONE of: (a) model GIC/ITS MSI->interrupt->ISR in Unicorn, (b) find+call
the deci5s/ring-dequeue dispatch fn directly with a crafted pkt, or (c) find
the fw task-queue submit API. String-name refs are via adrp+add (no ptr table);
stripped RTOS makes dispatch-fn discovery slow.

### NEXT concrete steps
1. Find fw command-dispatch/ring-dequeue fn addr (scan adrp+add to handler-name
   strings OR trace MSI-vector ISR). Then inject pkt + call fn directly =
   proves fw processes deci5s WITHOUT modeling interrupts.
2. Model rings at fw-VA for IOMA 0x50c00000 + doorbell; or shortcut via (1).
3. QEMU mp4 BAR2 cmd -> socket to a53_bridge -> inject -> resp -> status reg.
4. Kernel enum (mp40) still blocked by single-bus wall (separate problem).

## === SESSION cont5b: pxb DOUBLE-FAULT root cause (page-table walk) ===
- session_mp4_pxb.sh reached \ Device configuration finished.\ (P95-DEVCONF=2)
  via runtime GDB patches: PCIST-UNDO-P41 @0x806c9e20, A53 NAPS-tag inject,
  S-61 ariel_init_bc jne->nop, S-62 ENXIO(6)->0, S-63 a53mm EBUSY(16)->0,
  S-64 kern_execve skip (call->mov eax,2). Then double fault.
- DOUBLE FAULT @rip 0xffffffff8045c167 (exception-handler prologue pushing
  trap frame). CR2=0xffffff8094dfbf28 = faulting kernel-half VA.
- VA = DMAP_base 0xffffff8000000000 + PA 0x94dfbf28 (~2.4GB, valid RAM).
  Walk under kernel CR3=0x94e9000: PML4[511]->PDPT_KVA[2]->PD[166]->PT[507]
  =0x80000004443e3163 PRESENT -> PA 0x4443e3000 (inside above-4G RAM
  0x100000000-0x480000000). MAPPING IS FINE IN KERNEL PMAP.
- ROOT CAUSE: execve/pmap_pinit switches to NEW process pmap which LACKS the
  kernel-half DMAP mapping (PDPT[2] / 0xffffff80.. window). Kernel stack/DMAP
  access faults -> handler cant push frame -> double fault.
- NOTE: tramp maps PD_DMAP at PDPT_KVA[0x1C0]=448 (0xffffff8000000000 window)
  but the faulting stack uses PDPT[2] (0xffffff8080000000-0xffffff80c0000000);
  PDPT[2] is populated by KERNEL pmap bootstrap, and user-pmap pmap_pinit is
  NOT propagating it. = pmap kernel-half propagation bug, NOT device enum.
- NEXT: instrument pmap_pinit / CR3-switch during execve; dump new-pmap PML4
  vs kernel-pmap PML4[511] to see which kernel-half slots are dropped; then
  patch pmap_pinit copy-range or tramp page-table layout.

## DOUBLE-FAULT ROOT-CAUSE DEEP-DIVE (session_mp4_pxb, graft experiments)

Reproduced the late `panic: double fault` after `start_init: trying /mini-syscore.elf`.
Method: GDB inject at devconf reads guest CR3, walks PML4->PDPT->PD->PT via
`monitor xp` (physical), writes PTEs through the DMAP VA `0xffffafe100000000+PA`
(`write_memory`), verified by read-back.

CONFIRMED FACTS:
- Fault cr3 = 0x94e9000. Inject-time cr3 = 0x9133000. BOTH PML4[511] resolve to
  the SAME kernel-half PDPT page PA 0x9134000 -> kernel-half is SHARED, so this
  is NOT a pmap_pinit propagation bug (earlier hypothesis revised).
- The faulting stack VA region (0xffffff8092..0xffffff8095..) is a LARGE
  kernel-map allocation that is SPARSELY WIRED: alternating mapped 16KB blocks
  and unmapped holes across many PT pages.
- DMAP base verified = 0xffffafe100000000 (read PT[500] correctly via
  0xffffafe10949efa0). Free RAM verified zeros/readable to ~0x47c000000
  (~890MB pool above 0x4443e8000).
- GRAFT WORKS mechanically: wrote 4KB PTEs (0x8000000000000000|pa|0x163) and
  2MB huge pages (PD entry, flags 0x1e3, PS bit) -- read-back confirmed. Each
  graft advances the fault to the next lower hole.

RUNAWAY FINDING (the real blocker):
- Grafted 60732 4KB PTEs + 6 huge pages (~243MB window 0x..90000000-0x..a0000000)
  and the thread STILL descended: rsp went 0x..94dfbf -> 0x..94bf -> 0x..92ff ->
  0x..8fffff (below window). The "stack" consumption is effectively UNBOUNDED --
  not a normal 16KB kernel stack. This is a runaway/pathological descent, almost
  certainly infinite recursion or a broken loop during init's execve/imgact of
  mini-syscore, NOT a bounded allocation that grafting can satisfy.
- Last real faulting rip seen = 0xffffffff805f7080: a dispatcher that reads
  gs:0(curthread), compares opcodes r15d in {0x13,0x1c,0x1f,0x1e}, calls
  0x80a2ddd0/0x80d2f990/0x80233470/0x805f7aa0/0x80b865f0/0x806b66b0 -- consistent
  with kern_execve/imgact/sysent territory.
- Panic stack contained the string "unable to allocate application memory"
  (P27 path returns -1 instead of panic). HYPOTHESIS: the invented -1 app-memory
  result (or a code-absent P33 process_fork-cluster stub 0x8023e000-0x8023fa30
  returning 0) leaves imgact/exec in a state that loops/recurses -> stack
  exhaustion -> #PF on kernel stack -> #DF (kernel-mode fault uses same stack,
  so #PF cannot self-heal).

P33 STUB LIST (26x xor eax,eax;ret, file off +0x80200000):
0x8023e000 e160 e180 e1a0 e420 e440 e460 e4a0 e5a0 e650 e6d0 e7c0 ec80 ed40
edf0 ee40 ef10 f030 f140 f210 f2e0 f3b0 f4a0 f550 f970 fa30
(CONSUMED/NOT-stubbed per audit: 0x8023e4c0 e9b0 f5f0 f6a0)

NEXT STEPS (real fix, not more grafting):
1. Identify WHICH P33 stub (or P27 -1 path) is hit during init execve and what
   it should return. Arm software breakpoints on the 26 stub VAs at the devconf
   inject (they fire when init's execve calls them) and log the caller return
   address. The runaway is likely ONE audited-void function that actually
   returns a value.
2. Alternatively catch the recursion: break at 0x805f7080 entry repeatedly and
   dump the return-address chain on the mapped stack-top to find the looping fn.
3. Consider whether P27's invented -1 for "application memory" causes an
   imgact retry loop -- if so the fix is to let the allocation succeed (there is
   ~890MB free RAM) rather than stub the failure.
4. The graft code is a diagnostic hack, NOT a fix -- do not ship the 243MB
   kernel_map pollution as a solution; it also risks the kernel finding those
   VAs "already mapped" at alloc time.

---

## SESSION: DOUBLE FAULT ROOT-CAUSED + FIXED; BOOT REACHES INIT EXEC (2025-11-28)

### Root cause of the "late double fault" — NOT stack mapping
The runaway stack descent was a SYMPTOM. Real cause: **GS_BASE = 0**.
- `cpu_fork` is a stubbed (code-absent) function, so the init thread's PCB has
  `pcb+0x48` (GS_BASE) and `pcb+0x50` (KERNEL_GS_BASE) = 0.
- `restorectx` (VA `0xffffffff8045a520`, file `0x25a550`) loaded GS_BASE /
  KERNEL_GS_BASE from those zeroed PCB fields -> GS base = 0.
- Any `mov reg, gs:[x]` (curthread access, e.g. RIP `0xffffffff805f70a5`)
  then read `[0]` -> #PF -> the #PF handler ALSO touches gs:0 -> recursive
  #PF -> stack exhaustion -> #DF at rsp `0xffffff8094dfbf30`.
- QEMU TCG caches translated blocks, so GDB `write_memory` patches to guest
  CODE never take effect — fixes MUST be baked into `kernel_raw_1422.bin`.

### Kernel fixes applied to kernel_raw_1422.bin (= .preauth + 4 patches, 38 diff bytes)
Applied via `/root/ps5-1422/harness/trampoline/_apply_fixes.py` (reconstructed;
the earlier patched image was lost):
1. **restorectx** file `0x25a550` (26 bytes): hardcode `GS_BASE = KERNEL_GS_BASE
   = 0xffffffff83e08f80` (pcpu) instead of reading zeroed PCB+0x48/+0x50.
   (`mov ecx,0xc0000101; mov eax,0x83e08f80; mov edx,0xffffffff; wrmsr;
    inc ecx; wrmsr; nops`)
2. **site2** file `0xa1b7f5` (11 bytes): CPU-init KERNEL_GS_BASE writer was
   `xor eax,eax;xor edx,edx;mov ecx,0xc0000102;wrmsr` (=0). Now `inc ecx;wrmsr`
   so KERNEL_GS_BASE = pcpu (eax/edx still hold pcpu from prior GS_BASE wrmsr).
3. **INT3 stub** file `0x33780` (VA `0xffffffff80233780`): `31 c0 c3`
   (xor eax,eax;ret) — was `cc cc cc`, caused recursive int3 -> stack eat.
4. **INT3 stub** file `0xb7930` (VA `0xffffffff802b7930`): `31 c0 c3`.

NOTE: none of these 4 offsets are in the trampoline `patch_table` (63 entries,
verified against `trampoline1422_16g_q35s144r6.elf` @ file 0x1010), so they do
NOT trip the patch-verify. The earlier "patch mismatch" was from a *mass*
338-target int3 pre-stub that DID hit patch_table sites — reverted.

### Verified result (session_mp4m.sh, tramp1422_pcist.elf)
- GS base stays `0xffffffff83e08f80` throughout (was 0).
- Boot now reaches: `Device configuration finished.` ->
  `start_init: trying /mini-syscore.elf` -> `exec error 8` ->
  `start_init: trying /orbis-itf-204.elf` -> **NEW crash**.
- `a53mm` module loads (MOD_LOAD error 16) — relevant to the A53 goal.

### NEW blocker: exec/imgact path (was masked by the double fault)
- `mini-syscore.elf` exec -> error 8 = ENOEXEC from `_exec_self_imgact`
  (file `0x397f50`, VA `0xffffffff80597f50`; `[rtld] ERROR _exec_self_imgact:1364
  dobj res 46`). The OTHER AI's `bisect_imgact.py` was mid-dissection of this
  ~3000-insn function (default ret r15d=8 @ file `0x3980d3`).
- `orbis-itf-204.elf` exec -> **Fatal trap 12 page fault**: RIP
  `0xffffffff80a41ba8` = `mov rax,[rcx]` inside `strnlen`/`strlen` (fn @
  `0xffffffff80a41b80`), reading USER VA `0x7efffbfe8` -> SMAP supervisor-read
  fault. A user pointer reached a kernel strlen without SMAP-safe access —
  likely a code-absent copyinstr/imgact helper or a user-ptr leak. 382 callers
  of strnlen; imgact-region callers @ `0x80493d9d..0x804ac107` pass kernel
  strings (ruled out the obvious ones).

### session_mp4_pxb.sh SEPARATE issue (unresolved)
`pxb` uses `trampoline1422_16g_q35s144r6.elf` and fails IMMEDIATELY under the
-S+GDB harness with `PS5-TRAMP-1422: patch mismatch at 002C0408`. The SAME
trampoline+kernel boots FINE standalone (no -S/gdb) AND the .elf patch_table
(all 63 entries) verifies clean against kernel_raw offline — so `0x2C0408` is a
GARBAGE offset from a corrupted patch_table pointer/table, i.e. a GDB software
(int3) breakpoint write during real-mode lands on trampoline/kernel memory.
`session_mp4m.sh` (pcist trampoline) is NOT affected and is the working harness
for now. Fix = defer sw-breakpoint arming until long mode, or use pcist tramp.

### Next steps
1. Use session_mp4m.sh (works) for boot iteration; port needed pxb features later.
2. Continue `_exec_self_imgact` ENOEXEC dissection (OTHER AI's bisect scripts).
3. Find the strnlen caller on the orbis-itf path (need kernel-stack return addrs
   at the SMAP fault) — likely a stubbed copyin/imgact helper.

---

## BREAKTHROUGH (2026-11-28): USER MODE REACHED — mini-syscore.elf @ CPL=3

`session_inject_v5.sh` (the OTHER AI's advanced harness) + `kernel_raw_1422.bin.preauth`
+ `trampoline1422_16g_q35s144r6.elf` boots the genuine kernel ALL THE WAY INTO RING-3
USERSPACE. First confirmed userspace entry.

### Result (gdbstep1422s157r6.log)
```
ACTDSP-ELF: loading mini-syscore.elf  entry=0x400080 phnum=6
ACTDSP-IRETQ: frame SS=0x3b RSP=0x7fece0 CS=0x43 RIP=0x400080
=== V5: USER MODE REACHED @0x400080 ===
  CPL=3 (3=user mode PROVED)
  POST-SYSCALL: write result=0x0  getpid result=0x0
```
mini-syscore's real code ran: syscalls returned 0 (write, getpid). Then it
free-ran and looped on `ICC error: not available` (serial) — waiting for PS5
IPC/services (SBL/SysMail/ICC) that do not exist yet = expected fail-soft,
the A53/MP4 bridge's job later.

### How it works (IMPORTANT — synthetic exec, not real exec_elf64)
- inject_v5 stays GDB-attached PAST the sterile detach ("GS-WALL PROBE" path,
  ~line 2114) and arms imgact probes: IMGELF/IMGSELF/EXECVE/IMGLOOP/IMGCALL/
  IMGHDL/IMGRET/ACTDSP/ACTSKP/ACTCHK/FAULTX/ACTRET + 10 AUTHRET sites.
- It GDB-patches at RUNTIME (kernel self-relocates under q35s144r6 so kernel_raw
  file patches do NOT reach exec for these regions):
  - GSWALL-NOP swapgs @0x8045be7e/0x8045bf6e/0x8045c14e, KGSBASE-zero wrmsr NOP
    @0x80c1b7fe, KGSBASE MSR:=percpu via wrmsr trampoline @0x80210090.
  - Auth bypass: unsigned-ELF gate 0x80cf4bc0, AuthHeader/PSP 0x80540540,
    sceSblAuthMgrFinalize 0x80540270, auth wrapper 0x809d1f90 -> ret 0.
  - "ACTDSP-ABSENT-GLOBAL: stubbed 2820/2820 int3 targets" — the real imgact
    activator dispatch was replaced by a HARNESS-DRIVEN ELF loader (ACTDSP)
    that reads the ELF, maps PT_LOADs, builds stack/auxv, sets sysentvec, and
    IRETQs to user entry. THIS IS A SYNTHETIC EXEC PATH — proves the platform
    reaches ring-3 but is NOT the genuine kernel exec_elf64_imgact.
- int3-fill/stub handling: "AUTOSTUB" + "absent-function ret-0 stubs" applied.

### Fix needed to RUN inject_v5 (was refusing to boot)
`session_inject_v5.sh` IMGBUILD assert ~line 242 required the trampoline to
declare literally `'62 patches (s157r6'` but the current
`trampoline1422_16g_q35s144r6.elf` declares `'63 patches (s157r6'` (one patch
added after inject_v5 was written). RELAXED the assert to `[0-9]+ patches
(s157r6`. The 63-patch table is the same architecture mp4m's pcist trampoline
uses (which boots fine). NOTE: verify the extra 63rd patch is benign for inject_v5.

### Kernel choice for inject_v5
Use `kernel_raw_1422.bin.preauth` (CLEAN). inject_v5 does ALL fixes via GDB
write_memory (GS/auth/int3). Do NOT use the kernel_raw with baked-in GS/INT3
fixes — those regions self-relocate under q35s144r6 so file patches don't
reach AND can conflict with inject_v5's runtime byte-verify patches.

### Where this leaves "fix exec"
- REAL kernel exec_elf64_imgact still returns ENOEXEC for standard ELFs
  (mp4m/pcist path showed `exec /mini-syscore.elf: error 8` + orbis-itf SMAP
  strnlen fault). inject_v5 BYPASSES it with the synthetic ACTDSP loader.
- USER MODE IS PROVEN REACHABLE. Two paths forward:
  (a) KEEP synthetic ACTDSP as the userspace vehicle — extend it to safemode/
      orbis-itf (all standard ELF64 ET_EXEC in md0) and observe what services
      they need (ICC/SysMail/SBL -> the A53/MP4 bridge).
  (b) FIX the real exec_elf64_imgact ENOEXEC — now measurable: inject_v5's
      IMGLOOP/IMGCALL/IMGRET/AUTHRET probes show exactly which imgact/branch
      returns ENOEXEC. Auth bypass already works; remaining is post-auth ELF
      structural/brand validation.
- NEXT: re-run inject_v5 capturing IMGLOOP/IMGCALL/IMGRET/AUTHRET for the REAL
  imgact path to find the ENOEXEC site, OR extend ACTDSP to orbis-itf-204.elf.

---

## REAL-EXECve AUTOPSY via session_realexec.sh (inject_v5 + ACTDSP disabled)

Goal: find the REAL `execve` ENOEXEC site using inject_v5's imgact probes.
Method: `session_realexec.sh` = inject_v5 copy with (a) ACTDSP synthetic IRETQ
loader DISABLED (`return False` at ACTDSP -> real `call rbx` imgact runs) and
(b) renamed logs. Run with `kernel_raw_1422.bin.preauth` + q35s144r6 tramp.

### Trace (gdbstep_realexec.log)
```
ACTRET #1: handler rbx=0x80470500 -> tgt=0x80c124f0 ret eax=0xffffffff  (-1 = unclaimed)
ACTSKP: activator loop result rax=0x1
IMGHDL: self_pager_activate entry (0x8083bc80)
IMGRET: after pager-lookup rax=0xffffafe17fa05258 (non-NULL, ok)
IMGCALL/IMGELF: sceSblAuthMgrAuthHeader took ELF path (type=1)
AUTHRET f_af4bc0->1, f_260ce0->0xa93c000 (phys), ... all auth helpers ran
FAULTX rax=0xffffff800a93c000 (valid)
V5-EXECVE-RET: eax=8 (ENOEXEC)
```

### ROOT CAUSE #1 (found): exec ENOEXEC = sceSblAuthMgrAuthHeader failure
- `0x8049a9f0` is **`sceSblAuthMgrAuthHeader`** (SCE Secure Boot Loader auth
  orchestrator) — NOT exec_elf64. Error strings confirm:
  `sceSblAuthMgrAuthHeader:readHeader`, `elf header not found`, etc.
- Caller = `self_pager_activate` @`0x8083bc80`; it calls auth @`0x8083ccce`,
  then `test eax,eax; je 0x8083cd8c` (success) else prints
  "sceSblAuthMgrAuthHeader returned unexpected error" -> ENOEXEC.
- So real exec is gated by **SBL authentication** (needs the security
  processor / fused keys — absent in rehost).

### Bypass attempted (SBLBYP) — did NOT cure ENOEXEC
- Patched `@0x8083ccd9` `je 0x8083cd8c` (0f84ad000000) -> `jmp;nop`
  (e9ae00000090) = force auth-success, applied at IMGHDL entry.
- FIRST attempt failed silently: **TCG cached the translated block**
  (self_pager_activate ran during boot). Added `monitor tb_flush` after
  write_memory -> patch now confirmed live (`post=e9ae00000090`, tb_flush
  issued) — but execve STILL returns eax=8, IDENTICAL trace.
- CONCLUSION: ENOEXEC is NOT (only) the auth-return gate. It is DOWNSTREAM —
  the actual image activation / ELF-imgact claim still fails after auth.

### KEY STRUCTURAL FINDING
- `kernel_raw` has **NO `exec_elf64_imgact` / `exec_elf`** (0 string hits).
  PS5 exec is **SELF/SBL-based**, not stock FreeBSD ELF. Plain-ELF support is
  partial: `sceSblAuthMgrAuthHeader` recognizes ELF magic (0x464c457f) and
  takes an "ELF path", but no imgact cleanly claims+loads a bare ELF -> the
  activator loop result stays "unclaimed" -> ENOEXEC.
- The imgact that DID run (`0x80c124f0`, reached via jmp-stub `0x80470500`)
  is a VM/pmap-space function, returns -1 — NOT the ELF loader.
- ACTDSP's "INT3-FILL" label was a RANGE HEURISTIC (`0x80210090<=rbx<=0x804ffd3a`)
  that mislabels jmp-stub imgacts; the real imgact is behind `jmp` stubs.

### Where this leaves real execve
Two independent gaps remain:
  (a) SBL auth must be satisfied/bypassed (partially done — gate forced, but
      sceSblAuthMgrAuthHeader may also fill SelfContext/imgp the loader needs).
  (b) A genuine ELF imgact/loader that CLAIMS a bare ELF and populates imgp
      (entry/phdrs/vmspace) then iretqs — currently absent/refused.
The ACTDSP synthetic loader already does (b) manually; the kernel's own path
does not. Fixing (b) natively = reimplementing exec_elf64-equivalent inside
the SELF/pager framework — a substantial RE effort.

### Pragmatic recommendation
Keep ACTDSP synthetic exec as the userspace vehicle for the "distro" goal
(extend to safemode/orbis-itf), AND continue (b) as a separate deep-RE track.
The SBL-auth bypass (SBLBYP je->jmp + tb_flush) is a reusable patch for when
the native loader path is repaired.

---

## DISTRO PATH — custom userspace on the genuine PS5 kernel (BREAKTHROUGH)

Goal shifted from "run PS5's own userspace" (blocked: needs SCE services/SELF
keys) to "run OUR OWN binaries on the genuine kernel" — the real Hackintosh
analog. ACTDSP was upgraded from a one-shot init loader into a per-execve
synthetic ELF loader + the PS5 syscall ABI was fully extracted.

### 1. PS5 syscall ABI — FULLY MAPPED (syscallnames[] table)
Kernel embeds `syscallnames[]` (char*[]) at file off ~0x258c280; index =
syscall number, FreeBSD-amd64 numbering. Calling conv: rax=num,
rdi/rsi/rdx/r10/r8/r9=args, `syscall` insn. Key numbers:
```
1 exit   3 read   4 write   5 open   6 close   20 getpid   54 ioctl
59 execve  69 sbrk  73 munmap  74 mprotect  90 dup2  92 fcntl  95 fsync
116 gettimeofday  188 stat  189 fstat  196 getdirentries  209 poll
232 clock_gettime  240 nanosleep  272 getdents  340 sigprocmask
362 kqueue  363 kevent  416 sigaction  477 mmap  478 lseek  499 openat
628 mmap_dmem   (677 total; compat.* variants interleaved)
```
Syscall STUB pattern in binaries: `48 c7 c0 <num32> 49 89 ca 0f 05`
(mov rax,num; mov r10,rcx; syscall). Verified: num=20 getpid matches probes.

### 2. ACTDSP is now a DYNAMIC per-execve ELF loader
- Reads execve filename from imgp: `imgp+0x68 -> args -> +0x0` = path string
  (e.g. '/mini-syscore.elf'); imgp+0x20->+0x90 = the ':'-separated path LIST.
- Resolves kernel path -> host file `/root/ps5-1422/rootfs/<basename>`.
- `V5['iretq_done']` one-shot guard REPLACED by `actdsp_n` counter (cap 16)
  so EVERY execve is serviced -> process image replacement / exec chains work.
- ELF must be ET_EXEC in the VA 0x400000-0x600000 window (PD[2] code +
  PD[3] stack 0x600000-0x800000). Link with `ld -N -Ttext=0x400000`.

### 3. PROVEN on the genuine kernel (session_inject_v5.sh + .preauth)
- Custom hand-written asm init (open/write/execve raw syscalls) runs CPL=3.
- execve CHAIN works: init execve("/child.elf") -> ACTDSP loads child.elf
  -> runs. Verified exec_name='/child.elf' and '/opok.elf' in gdbstep log.
- open("/dev/console",O_RDWR) SUCCEEDS (devfs mounted, /dev/console exists).

### 4. Console I/O blocker (next concrete task)
write() to /dev/console produces NO serial output. Root cause: the ONLY
console is QEMU `isa-debugcon` (iobase 0x408) which the KERNEL printf uses
directly — it is NOT exposed as a user tty/cdev. There is NO UART/16550 or
-pci-serial in the QEMU cmdline, so userspace has no serial device to bind.
=> To get userland console: add a real UART (`-device pci-serial` or
   `-serial file:...`) + ensure kernel binds a tty (ttyu/cuau) + devfs node,
   OR find another user-writable path to the debugcon.

### 5. Toolchain / files
- `/root/ps5-1422/custom/*.S` -> `as --64` + `ld -N -Ttext=0x400000
  --oformat=elf64-x86-64 -e _start` -> flat single-PT_LOAD ELF @0x400000.
- `/root/ps5-1422/rootfs/` = synthetic rootfs (mini-syscore.elf=our init,
  child.elf, opok.elf, openfail.elf, safemode.elf, mini-syscore.elf.real).
- GOTCHA: `.set SYM,.-label` inside `mov edx,SYM` encodes a MEMORY load not
  immediate -> use literal `mov edx,N`. Also `b'\x00'` in the gdb-heredoc
  python gets mangled -> use `bytes.find(0)`.

---

## EXTERNAL REF — Neoexm/kyty-ps5-sysboot (fork of KytyPS5 that boots SYSTEM firmware)

Repo: github.com/Neoexm/kyty-ps5-sysboot — a full PS5 emulator (kyty, custom
CPU emulator NOT QEMU) that boots the console's OWN system software:
decrypted 13.60 `mini-syscore.elf` -> SysCore -> ShellCore -> services ->
ShellUI (plays initial_boot_movie). Directly relevant prior art.

### What it proves / confirms
- A full PS5 userspace boot IS achievable in an emulator — but requires a
  DECRYPTED userspace rootfs + emulation of the kernel/devices/services.
- They offload ONLY two ops to a real jailbroken console (provider on
  127.0.0.1, HMAC): **SBL envelope decrypt** and **RNPS bundle decrypt**.
  => Confirms our SBL-auth/exec blocker is fundamental (needs the security
     processor / fused keys), same wall we hit with sceSblAuthMgrAuthHeader.
- firmware/console/ = state captured from a LIVE console (fw 0x13600007):
  kernel-13.60-live.bin, devfs listings, iccnvs4 prefix, regmgr snapshots,
  capability/privilege observations. Copied to /root/ps5-1422/kyty_ref/.

### firmware/decrypted/ = FULL DECRYPTED USERSPACE (13.60)
- mini-syscore.elf, safemode.elf (same binaries we have in userland1360)
- system/{common/lib,priv/lib,sys,vsh} + system_ex/common_ex = every
  .self/.sprx decrypted to .elf. ~4GB total via git-LFS (sparse clone used).
- NOTE: 13.60 vs our 7.61/1422 kernel — syscall ABI/service ifaces may
  differ; binaries still need the SCE service framework to do real work.

### devfs_root.tsv = REAL /dev LAYOUT (huge for device models)
Key nodes userspace expects (type: 2=cdev,4=dir,10=fd,0=held):
- CONSOLE: /dev/console, stdin/stdout/stderr, fd/{0,1,2}, **/dev/ttyu0**
  (+ttyu0.init/.lock) => kernel HAS a UART driver -> adding a UART to QEMU
  gives a user tty (solves our console-I/O blocker).
- A53/MP4 (OUR BRIDGE TARGET): /dev/a53mm, /dev/a53io, /dev/a53mmsys,
  /dev/mp4 (+mp4/dump, mp4/dump_for_decid), /dev/mp3, /dev/mp1,
  /dev/deci_* (deci_stdin/stdout/stderr, deci_tty2-14, deci_ttya/b/c0,
  deci_mp4_mmc, deci_mp4_ioc, deci_coredump).
- SBL/CRYPTO: /dev/sbl_rp, /dev/sbl_srv, /dev/sbl_secreg, /dev/envelope,
  /dev/rnps, /dev/npdrm, /dev/driveauth, /dev/devact, /dev/encdec,
  /dev/pltauth0/1, /dev/authmgr.
- STORAGE: /dev/ssd0 + ssd0.{preinst,system,system_b,system_ex,system_ex_b,
swap,user,update,system_data,app_temp0,app_swap,hibernation,bd_rvlist,
swapx0-2}; /dev/md0,md32,swapdev0; /dev/pup_update0 (PUP update dev!);
  /dev/bfs(+bfs/ctl), /dev/pfsmgr, /dev/pfsctldev, /dev/nsfsctl.
- ICC/NVS: /dev/iccnvs1,2,4,6, icc_nvs, icc_thermal/fan/configuration/
  indicator/power/sc_config/device_power/floyd/crash_report/hdmi/bddrive/
  button; /dev/sflash0(+s0,s0x32,s0x32b,s0x41,s0x41b), icc_sc_config.
- MISC: /dev/gic, /dev/mbus, /dev/mbus_av, /dev/dmem(+cnt0-4), /dev/fcram,
  /dev/srtc, /dev/rng, /dev/notification0-9, /dev/hdmi, /dev/bt,
  /dev/bluetooth_hid, /dev/hid, /dev/camera, /dev/uvd_dec/enc/bgt,
  /dev/klog, /dev/metadbg, /dev/dln... etc (full list in kyty_ref/console/).

### Relevance / recommended use
1. IMMEDIATE: devfs map -> tells us exactly which /dev nodes our QEMU device
   models must back (a53mm/a53io/mp4/deci for the bridge; ttyu0 for console;
   ssd0.* for storage). Add a UART (-device pci-serial / -serial) so the
   kernel binds /dev/ttyu0 -> userland console.
2. decrypted/ = candidate real-userspace rootfs for ACTDSP — but 13.60 +
   service-dependent; defer until service emulation exists.
3. Their source (src/kernel bfsMount/capturedDirectory/etc) shows the scale
   of full service/fs emulation — validates our targeted QEMU-device approach.

---

## DISTRO PATH — syscall I/O status + two kernel blockers (2026-11-28 cont.)

Verified each syscall via the execve-marker channel (init branches on the
syscall result -> execve's a marker binary -> ACTDSP logs exec_name). Control
= init that does ZERO syscalls (infinite loop) -> NO panic, just ICC loop.

### Syscall status (genuine kernel, CPL=3, synthetic ACTDSP exec)
| num | name   | result |
|-----|--------|--------|
| 1   | exit   | works  |
| 3   | read   | **PANIC `__mtx_unlock_flags: td_locks -1`** |
| 4   | write  | works (open /dev/null + write -> writeok.elf) |
| 5   | open   | works (files AND /dev nodes) |
| 6   | close  | untested |
| 20  | getpid | works |
| 59  | execve | works (chains + image replace) |
| 477 | mmap   | untested |
| 499 | openat | untested |

- open("/mini-syscore.elf") on the exfatfs rootfs returns a valid fd.
- open("/dev/console"), open("/dev/null"), open("/dev/zero") all succeed.
- read() panics on BOTH a real file AND /dev/zero => NOT exfatfs-specific;
  the read() syscall path itself hits the mutex bug.
- Control (no syscalls) does NOT panic => read() is the trigger, not a
  coincidental kernel-service fault.

### read() panic — root-cause hypothesis
`panic: __mtx_unlock_flags: td_locks -1` = a mutex unlock drove the thread's
held-lock count negative (unlock without matching lock). Likely the synthetic
execve leaves the process/thread/filedesc in a state where read()'s extra
locking (file lock / fo_read / copyout path) unbalances td_locks. open() does
fewer/different locks so it survives; write() copyin works. NEXT: gdb
backtrace at the panic (breakpoint panic/__mtx_unlock_flags while still
attached past iretq) to find the exact mutex, OR fully init fd/filedesc state.

### Console I/O — deeper finding
- /dev/console OPENS but write produces NO serial output.
- Kernel has NO tty/console framework: syscons/vt/teken/cons25/cnputc strings
  ALL absent. Kernel printf -> isa-debugcon (port 0x408) via a custom
  low-level path, NOT a tty subsystem.
- /dev/console is a devfs cdev with no real serial backend -> user writes lost.
- PS5 UART = PCI UART (pci/uart module, uart_pci driver, 16550-compat,
  "Pericom PI7C9X7954" string). QEMU `-device pci-serial` IS detected as
  "<simple comms, UART> at device 2.0" but "(no driver attached)" => uart_pci
  needs a SPECIFIC vendor/device ID, not QEMU's generic 0x1b36.
- uart PCI ID not found as clean vendor:device pairs in kernel (searched
  Pericom/Oxford/MosChip/PLX/etc). NEXT: disasm uart_pci ID table OR build a
  custom QEMU UART device (project already has titania-f0/belize-glue/ari-stub
  custom devices in harness/qemu-device-models/ps5_belize.c) presenting the
  right PCI ID + 16550 regs.

### Toolchain gotcha (new)
`ch` is an x86 register name -> `lea rsi,[rip+ch]` fails "not a valid
base/index". Rename data labels that collide with register names (ch, ah, al,
dl, dh, bh, sil, dil, bpl, spl, r8b-r15b etc).

---

## read() PANIC FIXED — td_locks underflow NOP (2026-11-28)

`read()` was the ONLY broken syscall: `panic: __mtx_unlock_flags: td_locks -1`.
Isolated via execve-marker + zero-syscall control (control did NOT panic =>
read() is the trigger, not a kernel-service fault). read(-1) returned EBADF
cleanly => fd-validation fine; panic is in fo_read->copyout path. Buffer
location (.bss vs stack) irrelevant.

### Root cause (gdb backtrace at halted panic, port 1234)
sys_read(0xffffffff806f5030) -> ... -> __mtx_unlock_flags(0xffffffff806cfe70)
decrements `td->td_locks` (int16 @ thread+0x10a) at 0xffffffff806cff34-3d and
`js`->panic @0xffffffff806cff47 when it goes negative. The synthetic exec
leaves the thread's lockstat counters unbalanced (same class as the existing
ACTDSP-LOCKCHK "syscallret: N locks held" NOP @0x805f8c2c): the mutex's
fast-path lock did not bump td_locks but the slow-path unlock decrements it
=> -1. The REAL release (lock cmpxchg) already ran; only the debug counter
panicked.

### Fix
session_inject_v5.sh ACTDSP stage: `inf.write_memory(0xffffffff806cff47,
bytes([0x90])*2)` NOPs the 2-byte `js rel8` (78 3f) -> unlock falls through
to normal path; td_locks stays negative but harmless (debug counter only).
Logged as ACTDSP-TDLOCKS.

### Verified
- open("/dev/zero") + read(fd,buf,16) -> 16, readok.elf, NO panic
- open("/mini-syscore.elf") + read(fd,buf,4) -> 4, buf==0x464c457f (ELF magic),
  fileread_ok.elf, NO panic  => REAL FILE READ works end-to-end

### Syscall status NOW (all verified CPL=3 genuine kernel)
exit=1 read=3 write=4 open=5 execve=59 getpid=20 mmap/openat/close UNTESTED.
File+device I/O fully working. Console still needs UART (no tty framework).

---

## USERLAND CONSOLE SOLVED — IOPL=3 + outb(0x408) (2026-11-28)

The last userspace blocker (console OUTPUT) is FIXED. Kernel has NO tty
framework (syscons/vt/teken/cnputc all absent); kernel printf->isa-debugcon
(port 0x408) is a custom low-level path. /dev/console opens but writes vanish.
uart_pci/uart_acpi need UART HW the kernel's fn_loop won't devinfo (only Sony
vendor 0x104d IDs; Pericom 0x12d8 detected but no devinfo -> no ttyu0).

### Solution (SYNTHETIC, our-distro-only)
ACTDSP iretq frame RFLAGS gets IOPL=3 (0x3000|0x2=0x3002) instead of 0x2.
Gated by V5['user_iopl3'] (default True), logged iopl3=True. Real PS5
userspace runs IOPL=0; this is OUR console mechanism. IOPL PERSISTS across
syscalls (verified: getpid then outb still works).

session_inject_v5.sh ~line 2792: `_rflags = 0x2 | (0x3000 if
V5.get('user_iopl3',True) else 0)` pushed as the iretq RFLAGS.

### console.S library (custom/console.S)
kprint(rdi=NUL-term str), kputs(rdi=ptr,rsi=len), knewline, kexit(edi=code)
-> all output via `out dx,al` dx=0x408. Link with ld -o prog.elf prog.o
console.o. Syscall numbers documented in header.

### GOTCHA hit + fixed
`.set MSG_LEN,.-msg` then `mov ecx,MSG_LEN` encodes `mov ecx,[0x11]`
(absolute mem load) NOT an immediate -> #PF loop at entry. Use literal
immediates (mov ecx,17). Same class as earlier SYM gotcha.

### VERIFIED END-TO-END (custom/console.S + init.S demo)
```
=== PS5 DISTRO INIT ===
PID=0x00000033
FILE-READ: ELF-MAGIC-OK
# process pid=1, kernel calls exit() exit_value=0.
init died (signal 0, exit 0)
panic: Going nowhere without my init!
```
kprint banner, getpid->hex print, open+read /mini-syscore.elf->ELF magic,
kexit(0)->clean exit. "panic: Going nowhere" is EXPECTED: PID-1 init exited;
a real init must stay resident (loop / spawn children), not kexit.

### STATUS — userspace is now FUNCTIONAL
CPL=3 custom binaries + console + exit/read/write/open/execve/getpid +
file I/O (exfatfs rootfs) + clean exit. Remaining for a real distro:
- init that stays resident (PID1 loop, not exit)
- fork()/multi-process (process_fork cluster was int3-stubbed)
- write() to a real file (fd opened O_WRONLY) + more syscalls (mmap,
  openat, getdents, stat) untested
- UART/ttyu0 for a "real" console is OPTIONAL now (IOPL path suffices
  for our binaries); revisit if we need genuine-PS5-app console

---

## TECHNICAL REFERENCE — UART IDs, VA->file map, syscall addrs (2026-11-28)

### uart_pci device-match table (from kernel rodata, VA->file verified)
The uart_pci driver has a device table pairing PCI IDs with name strings.
Found via name-string xref ("Pericom PI7C9X7954" @file 0x1359e9a ->
table entry VA 0xffffffff810c5a08):
- **Titania UART0**: vendor 0x104d, device 0x90ec, subvendor 0x104d,
  subdevice 0x9103   (SONY vendor -> fn_loop WILL devinfo it)
- **Pericom PI7C9X7954**: vendor 0x12d8, device 0x7954, wildcard sub
  (non-Sony -> uart_pci sees it but fn_loop makes NO devinfo -> no ttyu0)
Other names present: "16550 or compatible", "16550A-compatible COM port".

### fn_loop / Sony device registry
Kernel's Sony device enumeration (fn_loop) only creates devinfo for
SONY-vendor (0x104d) PCI devices. Non-Sony UART IDs get detected by
uart_pci's scan but never become ttyu0. => For a REAL ttyu0, present the
UART as **0x104d:0x90ec** (Titania UART0) and satisfy sub 0x104d:0x9103.

### QEMU serial-pci.c mod (other session, qemu-8.2.2-src)
hw/char/serial-pci.c: added vendor_id/device_id/prog_if fields +
DEFINE_PROP_UINT16("vendor"/"device") + DEFINE_PROP_UINT8("prog_if") so
`-device pci-serial,...,vendor=0x104d,device=0x90ec` can spoof the ID.
(Rebuilt qemu-system-x86_64.) pci-serial on trc/secondary bus was seen by
the kernel as "<simple comms, UART> ... no driver attached" for generic ID.

### VA->file map (kernel_raw_1422.bin.preauth)
KBASE = 0xffffffff80200000 ; file_off = VA - 0xffffffff80200000.
Verified: "__mtx_unlock_flags" file 0x139d38e -> VA 0xffffffff8159d38e.

### Key kernel addrs (this kernel)
- panic()            = 0xffffffff80ec8050
- sys_read           = 0xffffffff806f5030 (thunk 0xffffffff8046db90)
- sys_write          = 0xffffffff806f5590 (thunk 0xffffffff8046db98)
- __mtx_unlock_flags = 0xffffffff806cfe70 ; td_locks panic js @0xffffffff806cff47
- sysentvec          = 0xffffffff81cddf48 ; sv_sysent=0xffffffff810a20c0 ; stride 0x30
- sysent[3].sy_call  = read thunk 0xffffffff8046db90
- isa-debugcon port  = 0x408 (kernel printf + our userland outb console)
