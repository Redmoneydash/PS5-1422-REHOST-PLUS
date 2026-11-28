/*
 * PS5 14.22 SoC PCIe device models (hardware-supply track).
 *
 * belize-glue : the Titania 0x90ec HPET function (synthetic-register S-57).
 *   vendor 0x104d / device 0x90ec / rev 1 / class 0. BAR4 (index 4) is a
 *   0x200000-byte region with QEMU's real HPET (PA 0xfed00000, 0x400) aliased
 *   at BAR4+0x111000; function-scoped 32-vector 64-bit MSI cap at cfg 0x50.
 *
 * ari-stub    : generic configurable PCIe endpoint stub (synthetic-register
 *   S-53). Per-instance vendor/device/classid/revid via -device properties;
 *   PCIe endpoint cap + ARI ext-cap @0x100; dummy 0x1000 BAR0. Used for the
 *   intermediate Belize ARI functions 0xd-0x10 (0x90c8-0x90cb).
 */
#include "qemu/osdep.h"
#include "qemu/module.h"
#include "hw/pci/pci.h"
#include "hw/pci/pci_device.h"
#include "hw/pci/pcie.h"
#include "hw/pci/msi.h"
#include "hw/pci/pci_ids.h"
#include "hw/qdev-properties.h"
#include "exec/address-spaces.h"
#include "qom/object.h"

/* ================= belize-glue : Titania 0x90ec HPET ================= */
#define TYPE_BELIZE_GLUE "belize-glue"
OBJECT_DECLARE_SIMPLE_TYPE(BelizeGlueState, BELIZE_GLUE)

struct BelizeGlueState {
    PCIDevice parent_obj;
    MemoryRegion bar0;
    MemoryRegion bar2;
    MemoryRegion bar4;
    MemoryRegion hpet_alias;
};

#define BELIZE_BAR0_SIZE  0x40000
#define BELIZE_BAR2_SIZE  0x200000
#define BELIZE_BAR4_SIZE  0x200000
#define BELIZE_HPET_OFF   0x111000
#define QEMU_HPET_BASE    0xfed00000
#define QEMU_HPET_SIZE    0x400

static void belize_glue_realize(PCIDevice *pci_dev, Error **errp)
{
    BelizeGlueState *s = BELIZE_GLUE(pci_dev);

    /* BAR0 / BAR2 : Titania glue register windows (S-51). */
    memory_region_init(&s->bar0, OBJECT(s), "belize-glue-bar0",
                       BELIZE_BAR0_SIZE);
    pci_register_bar(pci_dev, 0, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->bar0);
    memory_region_init(&s->bar2, OBJECT(s), "belize-glue-bar2",
                       BELIZE_BAR2_SIZE);
    pci_register_bar(pci_dev, 2, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->bar2);

    /* BAR4 : 0x200000 region, QEMU HPET aliased at +0x111000 (S-57). */
    memory_region_init(&s->bar4, OBJECT(s), "belize-glue-bar4",
                       BELIZE_BAR4_SIZE);
    memory_region_init_alias(&s->hpet_alias, OBJECT(s), "belize-glue-hpet",
                             get_system_memory(), QEMU_HPET_BASE,
                             QEMU_HPET_SIZE);
    memory_region_add_subregion(&s->bar4, BELIZE_HPET_OFF, &s->hpet_alias);
    pci_register_bar(pci_dev, 4, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->bar4);

    pcie_endpoint_cap_init(pci_dev, 0xa0);
    pcie_ari_init(pci_dev, 0x100);

    if (msi_init(pci_dev, 0x50, 32, true, false, errp)) {
        return;
    }
}

static void belize_glue_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    PCIDeviceClass *k = PCI_DEVICE_CLASS(klass);

    k->realize        = belize_glue_realize;
    k->vendor_id      = 0x104d;
    k->device_id      = 0x90ec;   /* Titania HPET (S-57) */
    k->revision       = 0x01;
    k->class_id       = PCI_CLASS_NOT_DEFINED;   /* class 0 */
    k->subsystem_vendor_id = 0x104d;
    k->subsystem_id        = 0x90ec;
    dc->desc = "PS5 Titania 0x90ec HPET (BAR4+0x111000 HPET alias, 32-vec MSI)";
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
}

static const TypeInfo belize_glue_info = {
    .name          = TYPE_BELIZE_GLUE,
    .parent        = TYPE_PCI_DEVICE,
    .instance_size = sizeof(BelizeGlueState),
    .class_init    = belize_glue_class_init,
    .interfaces    = (InterfaceInfo[]) {
        { INTERFACE_PCIE_DEVICE },
        { },
    },
};

/* ================= ari-stub : generic configurable PCIe stub ================= */
#define TYPE_ARI_STUB "ari-stub"
OBJECT_DECLARE_SIMPLE_TYPE(AriStubState, ARI_STUB)

struct AriStubState {
    PCIDevice parent_obj;
    MemoryRegion bar0;
    uint16_t vendor;
    uint16_t device;
    uint16_t classid;
    uint8_t  revid;
};

static void ari_stub_realize(PCIDevice *pci_dev, Error **errp)
{
    AriStubState *s = ARI_STUB(pci_dev);

    /* config IDs were set from class defaults; override per-instance. */
    pci_config_set_vendor_id(pci_dev->config, s->vendor);
    pci_config_set_device_id(pci_dev->config, s->device);
    pci_config_set_revision(pci_dev->config, s->revid);
    pci_config_set_class(pci_dev->config, s->classid);
    pci_set_word(pci_dev->config + PCI_SUBSYSTEM_VENDOR_ID, s->vendor);
    pci_set_word(pci_dev->config + PCI_SUBSYSTEM_ID, s->device);

    memory_region_init(&s->bar0, OBJECT(s), "ari-stub-bar0", 0x1000);
    pci_register_bar(pci_dev, 0, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->bar0);

    pcie_endpoint_cap_init(pci_dev, 0xa0);
    pcie_ari_init(pci_dev, 0x100);
}

static Property ari_stub_properties[] = {
    DEFINE_PROP_UINT16("vendor",  AriStubState, vendor,  0x104d),
    DEFINE_PROP_UINT16("device",  AriStubState, device,  0x0000),
    DEFINE_PROP_UINT16("classid", AriStubState, classid, PCI_CLASS_SYSTEM_OTHER),
    DEFINE_PROP_UINT8 ("revid",   AriStubState, revid,   0x00),
    DEFINE_PROP_END_OF_LIST(),
};

static void ari_stub_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    PCIDeviceClass *k = PCI_DEVICE_CLASS(klass);

    k->realize        = ari_stub_realize;
    k->vendor_id      = 0x104d;
    k->device_id      = 0x0000;   /* overridden per-instance via "device" prop */
    k->revision       = 0x00;
    k->class_id       = PCI_CLASS_SYSTEM_OTHER;
    k->subsystem_vendor_id = 0x104d;
    k->subsystem_id        = 0x0000;
    dc->desc = "PS5 generic ARI PCIe stub (per-instance ids; endpoint+ARI cap)";
    device_class_set_props(dc, ari_stub_properties);
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
}

static const TypeInfo ari_stub_info = {
    .name          = TYPE_ARI_STUB,
    .parent        = TYPE_PCI_DEVICE,
    .instance_size = sizeof(AriStubState),
    .class_init    = ari_stub_class_init,
    .interfaces    = (InterfaceInfo[]) {
        { INTERFACE_PCIE_DEVICE },
        { },
    },
};

/* ================= ps5-mp4 : MP4/A53 coprocessor endpoint =================
 *
 * Implements the register/doorbell/shared-memory contract recovered from the
 * 13.60 A53 firmware (a53-13.60-Senior-named.elf) + mm_mdsr boot log:
 *
 *   mm4p_msi_address        = 0xFEE00000  (x86 LAPIC MSI doorbell)
 *   mm4p_msi_vector_{loader0,io,mm,loader1} = 0x58,0x59,0x5a,0x5b
 *   mm4p_mm_rings_ioma      = 0x50c00000  (64 KiB command rings)
 *   mm4p_mapper_page_table_ioma = 0x54000000
 *   mm4p_iommu_command_buffer_pa  = 0x4130000
 *
 * A53-side register window (firmware absolute addrs, mirrored at BAR+off):
 *   status    : 0x02001000 / 0x02002000 / 0x02010058 / 0x0201005c
 *   doorbell  : 0x02021004 + qid*0x80  (A53 writes ring tail)
 *               0x02021008 + qid*0x80  (A53 reads completion head)
 *   misc blk  : 0x02290000 / 0x022902c0
 *   ctrl reg  : 0x2060000
 *
 * mp40 PCI identity (CONFIRMED, notes L1032): AMD 0x1022:0x13ef on the
 *   ARIEL bus func3 (devfn 0x03). The mp4 driver probe validates magic
 *   0x1022/0x13ef. Sony 0x90XX ids are OTHER functions (0x90cb=Belize SD/MMC).
 *
 * BAR0 = register/control window ; BAR1 = shared-memory aperture (rings).
 * MSI: 32 vectors; vectors 0x58-0x5b correspond to loader0/io/mm/loader1.
 * Doorbell writes are logged and can raise MSI so the host (a53mm) sees the
 * A53's completion doorbell; host->A53 submissions are tracked for the
 * Unicorn bridge to consume.
 *
 * NOTE: the kernel only reaches mp40 once pcist populates the Sony PCI
 * registry AND the Ariel domain is enumerated - until then this device
 * gets ZERO config reads (topology blocker, not a model bug).
 */
#define TYPE_PS5_MP4 "ps5-mp4"
OBJECT_DECLARE_SIMPLE_TYPE(Ps5Mp4State, PS5_MP4)

#define MP4_REG_BASE        0x02000000ULL   /* A53 view of reg window */
#define MP4_REG_SIZE        0x00400000ULL   /* covers 0x0200_0000-0x0240_0000 */
#define MP4_SHM_SIZE        0x00800000ULL   /* shared aperture (rings etc) */

/* register offsets (relative to BAR0 base) - from firmware disasm */
#define MP4R_STATUS0         0x001000       /* 0x02001000 */
#define MP4R_STATUS1         0x002000       /* 0x02002000 */
#define MP4R_CTRLSTAT_LO     0x010058       /* 0x02010058 */
#define MP4R_CTRLSTAT_HI     0x01005c       /* 0x0201005c */
#define MP4R_MISC0           0x290000       /* 0x02290000 */
#define MP4R_MISC1           0x2902c0       /* 0x022902c0 */
#define MP4R_CTRLREG         0x2060000     /* 0x2060000   (hw_register_setup) */
#define MP4R_DOORBELL_BASE   0x021004       /* 0x02021004 doorbell[qid] tail  */
#define MP4R_DOORBELL_STRIDE 0x80
#define MP4R_DOORBELL_MAXQ   0x80           /* qid*0x80 masked to 0x1f000 */

struct Ps5Mp4State {
    PCIDevice parent_obj;
    MemoryRegion bar0;      /* register/control window */
    MemoryRegion bar1;      /* shared-memory aperture (rings) */
    MemoryRegion *shm;      /* backing store for shared aperture */
    uint32_t    doorbell[MP4R_DOORBELL_MAXQ];  /* per-queue tail values */
    uint32_t    status[8];
    uint32_t    ctrlstat;
    uint16_t    vendor;
    uint16_t    device;
    uint32_t    classid;
    uint8_t     revid;
    bool        dbg;
};

static uint64_t mp4_reg_read(void *opaque, hwaddr addr, unsigned size)
{
    Ps5Mp4State *s = opaque;
    uint64_t v = 0;

    if (addr >= MP4R_DOORBELL_BASE &&
        addr < MP4R_DOORBELL_BASE + MP4R_DOORBELL_MAXQ * MP4R_DOORBELL_STRIDE) {
        hwaddr d = addr - MP4R_DOORBELL_BASE;
        unsigned q = d / MP4R_DOORBELL_STRIDE;
        unsigned sub = d % MP4R_DOORBELL_STRIDE;
        /* +0x00 tail (A53 writes), +0x04 completion head (host writes) */
        if (sub == 0x04) {
            v = s->doorbell[q];           /* completion head slot */
        } else {
            v = s->doorbell[q];           /* tail readback */
        }
        return v;
    }
    switch (addr) {
    case MP4R_STATUS0:   v = s->status[0]; break;
    case MP4R_STATUS1:   v = s->status[1]; break;
    case MP4R_CTRLSTAT_LO:
    case MP4R_CTRLSTAT_HI: v = s->ctrlstat; break;
    case MP4R_MISC0:     v = 0; break;
    case MP4R_MISC1:     v = 0; break;
    case MP4R_CTRLREG:   v = 0; break;
    default:
        if (s->dbg) {
            fprintf(stderr, "[ps5-mp4] reg read  @%#lx sz%u\n",
                    (unsigned long)addr, size);
        }
        break;
    }
    return v;
}

static void mp4_reg_write(void *opaque, hwaddr addr, uint64_t val,
                          unsigned size)
{
    Ps5Mp4State *s = opaque;

    if (addr >= MP4R_DOORBELL_BASE &&
        addr < MP4R_DOORBELL_BASE + MP4R_DOORBELL_MAXQ * MP4R_DOORBELL_STRIDE) {
        hwaddr d = addr - MP4R_DOORBELL_BASE;
        unsigned q = d / MP4R_DOORBELL_STRIDE;
        unsigned sub = d % MP4R_DOORBELL_STRIDE;
        if (sub == 0x00) {
            /* A53/host wrote a ring tail -> record + optionally raise MSI */
            s->doorbell[q] = (uint32_t)val;
            if (s->dbg) {
                fprintf(stderr, "[ps5-mp4] doorbell q%u tail=%#x\n",
                        q, (unsigned)val);
            }
            /* MSI doorbell to host: vector 0x58+ (loader0/io/mm/loader1) */
            if (msi_enabled(&s->parent_obj)) {
                msi_notify(&s->parent_obj, 0x58 + (q & 3), 0);
            }
        } else {
            /* completion-head write from host side */
            s->doorbell[q] = (uint32_t)val;
        }
        return;
    }
    switch (addr) {
    case MP4R_STATUS0:   s->status[0] = (uint32_t)val; break;
    case MP4R_STATUS1:   s->status[1] = (uint32_t)val; break;
    case MP4R_CTRLSTAT_LO:
    case MP4R_CTRLSTAT_HI: s->ctrlstat = (uint32_t)val; break;
    default:
        if (s->dbg) {
            fprintf(stderr, "[ps5-mp4] reg write @%#lx = %#lx sz%u\n",
                    (unsigned long)addr, (unsigned long)val, size);
        }
        break;
    }
}

static const MemoryRegionOps mp4_reg_ops = {
    .read  = mp4_reg_read,
    .write = mp4_reg_write,
    .endianness = DEVICE_LITTLE_ENDIAN,
    .valid = { .min_access_size = 1, .max_access_size = 8,
               .unaligned = true },
    .impl  = { .min_access_size = 1, .max_access_size = 8 },
};

static void ps5_mp4_realize(PCIDevice *pci_dev, Error **errp)
{
    Ps5Mp4State *s = PS5_MP4(pci_dev);

    /* per-instance PCI IDs (default = mp40 AMD 0x1022:0x13ef) */
    if (s->vendor)  pci_config_set_vendor_id(pci_dev->config, s->vendor);
    if (s->device)  pci_config_set_device_id(pci_dev->config, s->device);
    if (s->revid)   pci_config_set_revision(pci_dev->config, s->revid);
    if (s->classid) pci_config_set_class(pci_dev->config, s->classid);
    pci_set_word(pci_dev->config + PCI_SUBSYSTEM_VENDOR_ID,
                 s->vendor ? s->vendor : 0x1022);
    pci_set_word(pci_dev->config + PCI_SUBSYSTEM_ID,
                 s->device ? s->device : 0x13ef);

    pci_dev->config[PCI_INTERRUPT_PIN] = 1;

    /* BAR0 : register/control window */
    memory_region_init_io(&s->bar0, OBJECT(s), &mp4_reg_ops, s,
                          "ps5-mp4-regs", MP4_REG_SIZE);
    pci_register_bar(pci_dev, 0, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->bar0);

    /* BAR1 : shared-memory aperture backed by malloc (rings live here) */
    s->shm = g_malloc0(MP4_SHM_SIZE);
    memory_region_init_ram_ptr(&s->bar1, OBJECT(s), "ps5-mp4-shm",
                               MP4_SHM_SIZE, s->shm);
    pci_register_bar(pci_dev, 1, PCI_BASE_ADDRESS_SPACE_MEMORY, &s->bar1);

    pcie_endpoint_cap_init(pci_dev, 0xa0);
    pcie_ari_init(pci_dev, 0x100);

    if (msi_init(pci_dev, 0x50, 32, true, false, errp)) {
        return;
    }
}

static void ps5_mp4_unrealize(PCIDevice *pci_dev)
{
    Ps5Mp4State *s = PS5_MP4(pci_dev);
    g_free(s->shm);
    s->shm = NULL;
}

static Property ps5_mp4_properties[] = {
    DEFINE_PROP_UINT16("vendor",  Ps5Mp4State, vendor,  0x1022),
    DEFINE_PROP_UINT16("device",  Ps5Mp4State, device,  0x13ef),
    DEFINE_PROP_UINT32("classid", Ps5Mp4State, classid, PCI_CLASS_NOT_DEFINED),
    DEFINE_PROP_UINT8 ("revid",   Ps5Mp4State, revid,   0x01),
    DEFINE_PROP_BOOL ("dbg",      Ps5Mp4State, dbg,     false),
    DEFINE_PROP_END_OF_LIST(),
};

static void ps5_mp4_class_init(ObjectClass *klass, void *data)
{
    DeviceClass *dc = DEVICE_CLASS(klass);
    PCIDeviceClass *k = PCI_DEVICE_CLASS(klass);

    k->realize        = ps5_mp4_realize;
    k->unrealize      = ps5_mp4_unrealize;
    k->vendor_id      = 0x1022;
    k->device_id      = 0x13ef;   /* mp40 = AMD 0x1022:0x13ef (ARIEL func3) */
    k->revision       = 0x01;
    k->class_id       = PCI_CLASS_NOT_DEFINED;
    k->subsystem_vendor_id = 0x1022;
    k->subsystem_id        = 0x13ef;
    dc->desc = "PS5 MP4/A53 coprocessor mp40 (AMD 0x1022:0x13ef; reg window "
               "+ shm aperture, doorbell array, 32-vec MSI)";
    device_class_set_props(dc, ps5_mp4_properties);
    set_bit(DEVICE_CATEGORY_MISC, dc->categories);
}

static const TypeInfo ps5_mp4_info = {
    .name          = TYPE_PS5_MP4,
    .parent        = TYPE_PCI_DEVICE,
    .instance_size = sizeof(Ps5Mp4State),
    .class_init    = ps5_mp4_class_init,
    .interfaces    = (InterfaceInfo[]) {
        { INTERFACE_PCIE_DEVICE },
        { },
    },
};

static void ps5_belize_register_types(void)
{
    type_register_static(&belize_glue_info);
    type_register_static(&ari_stub_info);
    type_register_static(&ps5_mp4_info);
}
type_init(ps5_belize_register_types)
