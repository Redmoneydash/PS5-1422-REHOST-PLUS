#!/usr/bin/env python3
# A53 <-> QEMU MP4 bridge daemon.
# Owns the Unicorn A53 firmware emulator and exposes a command interface so the
# QEMU "mp4" PCI device can deliver BAR2/ZCN commands and the deci5s/SDBGP
# service protocol to the real firmware.
#
# Transport (Phase2): a Unix socket. QEMU connects per command batch:
#   QEMU -> daemon : CMD {op, args, payload}
#   daemon -> QEMU : RESP {status, data}
# The daemon writes the payload into the firmware's shared-memory command ring,
# rings the doorbell/MSI path, runs the firmware until it completes, then reads
# back the response buffer.
import sys, os, struct, socket, threading, time, json
sys.path.insert(0,"/mnt/c/Users/Owner/Desktop/Sony/ps5-jb/a53emu")
sys.path.insert(0,"/root/ps5-1422")
from _a53emu import A53Emu
from unicorn import *
from unicorn.arm64_const import *

SOCK = "/tmp/a53_bridge.sock"
# Firmware shared-memory / ring map (from mm_mdsr + notes)
SHARED_BASE   = 0x88000000      # deci_shm / KernelShared window (A53 view)
RINGS_IOMA    = 0x50c00000      # mm rings IOMMU device-addr
MSI_ADDR      = 0xfee00000      # mm4p_msi_address
C2PMSG0       = 0x3010500       # firmware -> host mailbox kick
C2PMSG1       = 0x3010504       # host ack / response

class Bridge:
    def __init__(self):
        self.emu = A53Emu()
        self.mu  = self.emu.mu
        self._stop = False
        self._cmdq = []
        self._lock = threading.Lock()
        # Boot the firmware to its steady service loop.
        self._boot()

    # ---------- firmware boot ----------
    def _boot(self):
        # Run until the periodic C2PMSG heartbeat is established (steady state).
        # _a53emu already NOPs the delay loop and models C2PMSG_0/1.
        self.mu.emu_start(0x0, 0x7fffffffffff, timeout=0, count=2500000)
        print("[bridge] firmware booted, pc=%#x" % self.mu.reg_read(UC_ARM64_REG_PC))

    # ---------- MMIO helpers ----------
    def r32(self,a): return struct.unpack("<I",self.mu.mem_read(a,4))[0]
    def w32(self,a,v): self.mu.mem_write(a,struct.pack("<I",v&0xffffffff))
    def r64(self,a): return struct.unpack("<Q",self.mu.mem_read(a,8))[0]
    def w64(self,a,v): self.mu.mem_write(a,struct.pack("<Q",v&0xffffffffffffffff))

    # ---------- deci5s packet builder ----------
    @staticmethod
    def deci5s_pkt(cmd, src, dst, args=b""):
        # SDBGP header: magic 'PD5s'=0x73354450, self_size, packet_size,
        # src, dst, protocol_id=0x20000201. (layout per A53_NOTES)
        body = args
        pkt_size = 0x20 + len(body)
        hdr = struct.pack("<IIIIII",
                          0x73354450,   # magic PD5s
                          0x20,         # self/header size
                          pkt_size,     # total packet size
                          src, dst, 0x20000201, cmd)
        return hdr + body

    # ---------- command injection ----------
    def inject_deci5s(self, pkt, ring_off=0x0):
        """Write a deci5s packet into the shared ring and kick the firmware.
        Returns when the firmware has had a bounded run to process it."""
        dst = SHARED_BASE + ring_off
        self.mu.mem_write(dst, pkt)
        # Ring the host->firmware doorbell: kick C2PMSG path then run firmware.
        # (Exact doorbell semantics TBD; writing the kick value mirrors the
        #  firmware's own heartbeat and nudges its command poll.)
        try:
            self.w32(C2PMSG0, 0x77777777)
        except UcError:
            pass
        # Bounded run so the firmware services the ring.
        self.mu.emu_start(self.mu.reg_read(UC_ARM64_REG_PC),
                          0x7fffffffffff, timeout=0, count=200000)
        return True

    # ---------- socket server ----------
    def serve(self):
        try: os.unlink(SOCK)
        except FileNotFoundError: pass
        s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        s.bind(SOCK); s.listen(4)
        print("[bridge] listening on", SOCK)
        while not self._stop:
            c,_ = s.accept()
            threading.Thread(target=self._handle, args=(c,), daemon=True).start()

    def _handle(self, c):
        try:
            data = b""
            while True:
                chunk = c.recv(65536)
                if not chunk: break
                data += chunk
                if len(data) >= 4:
                    n = struct.unpack("<I", data[:4])[0]
                    if len(data) >= 4+n: break
            if len(data) < 4: return
            n = struct.unpack("<I", data[:4])[0]
            body = data[4:4+n]
            resp = self._dispatch(body)
            c.sendall(struct.pack("<I", len(resp)) + resp)
        except Exception as e:
            print("[bridge] handler err", e)
        finally:
            c.close()

    def _dispatch(self, body):
        try:
            msg = json.loads(body.decode())
        except Exception:
            msg = {}
        op = msg.get("op","ping")
        if op == "ping":
            return json.dumps({"status":0,"pc":self.mu.reg_read(UC_ARM64_REG_PC)}).encode()
        if op == "deci5s":
            pkt = bytes.fromhex(msg.get("pkt",""))
            self.inject_deci5s(pkt)
            # read back the response area for now (protocol TBD)
            return json.dumps({"status":0,"note":"injected"}).encode()
        if op == "regs":
            return json.dumps({"status":0,"pc":self.mu.reg_read(UC_ARM64_REG_PC)}).encode()
        return json.dumps({"status":-1,"err":"unknown op"}).encode()

if __name__ == "__main__":
    b = Bridge()
    b.serve()
