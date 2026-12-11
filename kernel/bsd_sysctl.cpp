// SPDX-License-Identifier: GPL-3.0-or-later

// sysctl: the values an iPhone 14 (iPhone14,7, D27AP, A15) on iOS 27.2.1 (24B156) reports,
// with host counts for CPUs and memory.
#include <sys/sysinfo.h>
#include <sys/uio.h>
#include <unistd.h>

#include <arpa/inet.h>
#include <netinet/in.h>
#include <sys/socket.h>

#include <cstring>
#include <ctime>
#include <vector>

#include "darwin.h"
#include "log.h"
#include "memobj.h"
#include "proc.h"
#include "trap.h"
#include "vm.h"

namespace idroid::trap {
Sys resolve4(const uint64_t* a);
namespace {

namespace d = idroid::darwin;

enum class T { kStr, kI32, kI64, kOpaque };

struct Value {
  T type;
  const char* s = nullptr;
  int64_t i = 0;
  const void* p = nullptr;
  size_t len = 0;
};

using Getter = Value (*)();

struct Entry {
  const char* name;
  int oid[4];  // CTL_* numbers for the classic MIBs; {0} -> synthetic OID from the index
  Getter get;
};

int ncpu() { return static_cast<int>(sysconf(_SC_NPROCESSORS_CONF)); }
int64_t memsize() {
  struct sysinfo si;
  sysinfo(&si);
  return static_cast<int64_t>(si.totalram) * si.mem_unit;
}

Value str(const char* s) { return {T::kStr, s}; }
Value i32(int64_t v) { return {T::kI32, nullptr, v}; }
Value i64(int64_t v) { return {T::kI64, nullptr, v}; }

struct timeval32x { int64_t sec; int32_t usec; int32_t pad; };
timeval32x g_boottime;
const timeval32x kZeroTimeval{};

const Entry kEntries[] = {
    {"kern.ostype", {1, 1}, [] { return str("Darwin"); }},
    {"kern.osrelease", {1, 2}, [] { return str("27.2.0"); }},
    {"kern.osrevision", {1, 3}, [] { return i32(199506); }},
    {"kern.version", {1, 4}, [] { return str("Darwin Kernel Version 27.2.0: Tue Oct 13 21:26:30 PDT 2026; root:xnu-13432.42.3~28/RELEASE_ARM64_T8110"); }},
    {"kern.maxvnodes", {1, 5}, [] { return i32(150000); }},
    {"kern.maxproc", {1, 6}, [] { return i32(2000); }},
    {"kern.maxfiles", {1, 7}, [] { return i32(150000); }},
    {"kern.argmax", {1, 8}, [] { return i32(1048576); }},
    {"kern.securelevel", {1, 9}, [] { return i32(0); }},
    {"kern.hostname", {1, 10}, [] { return str("iPhone"); }},
    {"kern.boottime", {1, 21}, [] { return Value{T::kOpaque, nullptr, 0, &g_boottime, 16}; }},
    {"kern.waketime", {0}, [] { return Value{T::kOpaque, nullptr, 0, &kZeroTimeval, 16}; }},
    {"kern.maxfilesperproc", {1, 29}, [] { return i32(10240); }},
    {"kern.maxprocperuid", {1, 30}, [] { return i32(1000); }},
    {"kern.usrstack64", {1, 59}, [] { return i64(0x170000000); }},
    {"kern.osversion", {1, 65}, [] { return str("24B156"); }},
    {"kern.osproductversion", {0}, [] { return str("27.2.1"); }},
    {"kern.osproductversioncompat", {0}, [] { return str("27.2.1"); }},
    {"kern.osreleasetype", {0}, [] { return str("User"); }},
    {"kern.secure_kernel", {0}, [] { return i32(1); }},
    {"kern.hv_vmm_present", {0}, [] { return i32(0); }},
    {"kern.willshutdown", {0}, [] { return i32(0); }},
    {"kern.development", {0}, [] { return i32(0); }},
    {"kern.num_tasks", {0}, [] { return i32(4096); }},
    {"kern.num_threads", {0}, [] { return i32(20480); }},
    {"kern.uuid", {0}, [] { return str("2E2AB47B-9C29-3D5B-9F11-2F6E6C2C1A27"); }},
    {"kern.bootsessionuuid", {0}, [] { return str("6F1B2B7C-34A4-4E0C-9B0A-1D4D8E2A9C10"); }},
    {"kern.osvariant_status", {0}, [] { return i64(0); }},
    {"kern.dyld_system_flags", {0}, [] { return i64(0); }},
    {"kern.monotonicclock", {0}, [] { return i32(1); }},
    // The RTC's clock, as CoreTime reads it: microseconds, and its resolution.
    {"kern.monotonicclock_usecs", {0}, [] {
       struct timespec ts;
       clock_gettime(CLOCK_REALTIME, &ts);
       return i64(int64_t{ts.tv_sec} * 1000000 + ts.tv_nsec / 1000);
     }},
    {"kern.monotonicclock_rate_usecs", {0}, [] { return i32(1); }},
    {"kern.tcsm_available", {0}, [] { return i32(0); }},
    {"kern.exclaves_status", {0}, [] { return i32(0xFF); }},  // EXCLAVES_STATUS_NOT_SUPPORTED
    {"kern.exclaves_relaxed_requirements", {0}, [] { return i32(1); }},
    {"kern.initproc_spawned", {0}, [] { return i32(1); }},
    {"kern.minimalboot", {0}, [] { return i32(0); }},
    {"kern.bootargs", {0}, [] { return str(""); }},
    {"kern.osbuildconfig", {0}, [] { return str("user"); }},
    {"kern.dyld_flags", {0}, [] { return i64(0); }},
    {"hw.osenvironment", {0}, [] { return str(""); }},
    {"hw.target", {0}, [] { return str("D27AP"); }},
    {"hw.jetsam_properties_product_type", {0}, [] { return str("D27"); }},
    {"hw.ephemeral_storage", {0}, [] { return i32(0); }},
    {"hw.features.allows_security_research", {0}, [] { return i32(0); }},
    {"security.mac.lockdown_mode_state", {0}, [] { return i32(0); }},
    {"security.mac.lockdown_mode_state_public", {0}, [] { return i32(0); }},
    {"kern.prng.user_reseed_count", {0}, [] { return i64(0); }},
    {"vm.ecc.enabled", {0}, [] { return i32(0); }},
    {"kern.bootobjectspath", {0}, [] { return str(""); }},
    {"kern.memorystatus_level", {0}, [] { return i32(80); }},
    {"hw.machine", {6, 1}, [] { return str("iPhone14,7"); }},
    {"hw.model", {6, 2}, [] { return str("D27AP"); }},
    {"hw.ncpu", {6, 3}, [] { return i32(ncpu()); }},
    {"hw.byteorder", {6, 4}, [] { return i32(1234); }},
    {"hw.physmem", {6, 5}, [] { return i32(memsize() > 0x7fffffff ? 0x7fffffff : memsize()); }},
    {"hw.usermem", {6, 6}, [] { return i32(memsize() > 0x7fffffff ? 0x7fffffff : memsize()); }},
    {"hw.pagesize", {6, 7}, [] { return i64(16384); }},
    {"hw.memsize", {6, 24}, [] { return i64(memsize()); }},
    {"hw.availcpu", {6, 25}, [] { return i32(ncpu()); }},
    {"hw.activecpu", {0}, [] { return i32(ncpu()); }},
    {"hw.physicalcpu", {0}, [] { return i32(ncpu()); }},
    {"hw.physicalcpu_max", {0}, [] { return i32(ncpu()); }},
    {"hw.logicalcpu", {0}, [] { return i32(ncpu()); }},
    {"hw.logicalcpu_max", {0}, [] { return i32(ncpu()); }},
    {"hw.cputype", {0}, [] { return i32(0x0100000C); }},
    {"hw.cpusubtype", {0}, [] { return i32(2); }},
    {"hw.cpu64bit_capable", {0}, [] { return i32(1); }},
    {"hw.cpufamily", {0}, [] { return i32(static_cast<int32_t>(0xda33d83du)); }},
    {"hw.cpusubfamily", {0}, [] { return i32(2); }},
    {"hw.cachelinesize", {0}, [] { return i64(128); }},
    {"hw.l1icachesize", {0}, [] { return i64(131072); }},
    {"hw.l1dcachesize", {0}, [] { return i64(65536); }},
    {"hw.l2cachesize", {0}, [] { return i64(4194304); }},
    {"hw.tbfrequency", {0}, [] { uint64_t f; asm volatile("mrs %0, cntfrq_el0" : "=r"(f)); return i64(static_cast<int64_t>(f)); }},
    {"hw.pagesize32", {0}, [] { return i64(16384); }},
    {"hw.targettype", {0}, [] { return str("D27"); }},
    {"hw.product", {0}, [] { return str("iPhone14,7"); }},
    {"hw.nperflevels", {0}, [] { return i32(1); }},
    {"hw.perflevel0.physicalcpu", {0}, [] { return i32(ncpu()); }},
    {"hw.perflevel0.logicalcpu", {0}, [] { return i32(ncpu()); }},
    {"hw.perflevel0.physicalcpu_max", {0}, [] { return i32(ncpu()); }},
    {"hw.perflevel0.logicalcpu_max", {0}, [] { return i32(ncpu()); }},
    {"hw.optional.arm64", {0}, [] { return i32(1); }},
    {"hw.optional.neon", {0}, [] { return i32(1); }},
    {"hw.optional.floatingpoint", {0}, [] { return i32(1); }},
    {"hw.optional.armv8_crc32", {0}, [] { return i32(1); }},
    {"hw.optional.arm.FEAT_LSE", {0}, [] { return i32(1); }},
    {"hw.optional.arm.FEAT_SME", {0}, [] { return i32(0); }},
    {"hw.optional.arm.FEAT_SME2", {0}, [] { return i32(0); }},
    {"hw.optional.arm.FEAT_PAuth", {0}, [] { return i32(1); }},
    {"hw.optional.amx_version", {0}, [] { return i32(0); }},
    {"vm.memory_pressure", {0}, [] { return i32(0); }},
    {"vm.page_free_count", {0}, [] { return i32(100000); }},
    {"vm.vm_page_free_target", {0}, [] { return i32(4000); }},
    {"vm.shared_region_pager_reclaimed", {0}, [] { return i32(0); }},
    {"vm.malloc_ranges", {0}, [] { return str("0x400000000:0x500000000 0x780000000:0xfc0000000"); }},
    {"machdep.wake_abstime", {0}, [] { return i64(0); }},
    {"machdep.wake_conttime", {0}, [] { return i64(0); }},
    {"security.mac.amfi.developer_mode_status", {0}, [] { return i32(1); }},
    {"security.mac.sandbox.sentinel", {0}, [] { return str(".sb-00000000"); }},
};
constexpr int kCount = sizeof kEntries / sizeof kEntries[0];
constexpr int kSyntheticBase = 0x1000;  // OIDs {kSyntheticBase + index}

const Entry* by_name(const char* n, size_t len) {
  for (const auto& e : kEntries)
    if (strlen(e.name) == len && memcmp(e.name, n, len) == 0) return &e;
  return nullptr;
}

const Entry* by_oid(const int* oid, unsigned n) {
  if (n == 1 && oid[0] >= kSyntheticBase && oid[0] < kSyntheticBase + kCount)
    return &kEntries[oid[0] - kSyntheticBase];
  if (n != 2) return nullptr;
  for (const auto& e : kEntries)
    if (e.oid[0] == oid[0] && e.oid[1] == oid[1]) return &e;
  return nullptr;
}

Sys read_value(const Entry& e, uint64_t oldp, uint64_t oldlenp) {
  Value v = e.get();
  int32_t i32v = static_cast<int32_t>(v.i);
  const void* src;
  size_t len;
  switch (v.type) {
    case T::kStr: src = v.s; len = strlen(v.s) + 1; break;
    case T::kI32: src = &i32v; len = 4; break;
    case T::kI64: src = &v.i; len = 8; break;
    default: src = v.p; len = v.len; break;
  }
  if (!oldlenp) return Sys::ok();
  uint64_t cap;
  memcpy(&cap, reinterpret_cast<void*>(oldlenp), 8);
  // XNU's sysctl_io_number: a 64-bit number read into an int when it fits in one
  // (getpagesize reads hw.pagesize that way).
  if (v.type == T::kI64 && oldp && cap == 4 && v.i == static_cast<int64_t>(i32v)) {
    src = &i32v;
    len = 4;
  }
  if (oldp) {
    if (cap < len && v.type != T::kStr) return Sys::fail(d::ENOMEM_);
    size_t n = cap < len ? cap : len;
    memcpy(reinterpret_cast<void*>(oldp), src, n);
    if (cap < len) {
      memcpy(reinterpret_cast<void*>(oldlenp), &n, 8);
      return Sys::fail(d::ENOMEM_);
    }
  }
  uint64_t l = len;
  memcpy(reinterpret_cast<void*>(oldlenp), &l, 8);
  return Sys::ok();
}

// Values the guest sets for names this table does not know (hw.mempath, ...): kept so
// that a later read returns them.
struct Dyn { char name[96]; uint8_t val[256]; uint32_t len; bool set; };
constexpr int kDynBase = 0x2000;  // OIDs {kDynBase + index} for these
constexpr int kResolve4Oid = 0x1fff;  // net.idroid.resolve4 (bypassing g_dyn)
constexpr char kResolve4Name[] = "net.idroid.resolve4";
Dyn g_dyn[64];
int g_ndyn;

Dyn* dyn_find(const char* n, size_t len) {
  for (int i = 0; i < g_ndyn; ++i)
    if (strlen(g_dyn[i].name) == len && memcmp(g_dyn[i].name, n, len) == 0) return &g_dyn[i];
  return nullptr;
}

Sys dyn_read(const Dyn& dv, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return Sys::ok();
  uint64_t cap;
  memcpy(&cap, reinterpret_cast<void*>(oldlenp), 8);
  if (oldp) {
    if (cap < dv.len) return Sys::fail(d::ENOMEM_);
    memcpy(reinterpret_cast<void*>(oldp), dv.val, dv.len);
  }
  uint64_t l = dv.len;
  memcpy(reinterpret_cast<void*>(oldlenp), &l, 8);
  return Sys::ok();
}

// KERN_PROC_PID: struct kinfo_proc (LP64, 648 bytes on arm64).
// Layout: XNU bsd/sys/sysctl.h (kinfo_proc, eproc) and bsd/sys/proc.h (extern_proc),
// as used by the Darwin 27.2 (xnu-13432.42.3) guest. Fill the fields programs read:
// the pid, the name (powerlogd runs only if its parent's is launchd's), the parent, the ids.
// A pid not in the table reads as no process: length 0.
// The guest's memory as XNU's copyin/copyout reach it: an address not mapped (writable, for
// a write) is EFAULT for the caller, not a fault in ikernel. A copy-on-write snapshot is
// write-protected until written (memobj::prepare_write).
// Only the guest's range counts: ikernel's own memory is mapped in the same process.
bool copy_in(void* dst, uint64_t src, size_t n) {
  if (!vm::range_in_guest(src, n)) return false;
  iovec local{dst, n}, remote{reinterpret_cast<void*>(src), n};
  return process_vm_readv(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n);
}

bool copy_out(uint64_t dst, const void* src, size_t n) {
  if (!vm::range_in_guest(dst, n)) return false;
  iovec local{const_cast<void*>(src), n}, remote{reinterpret_cast<void*>(dst), n};
  auto write = [&] { return process_vm_writev(getpid(), &local, 1, &remote, 1, 0) == static_cast<ssize_t>(n); };
  return write() || (memobj::prepare_write(dst, n) && write());
}


// The host's IPv4 address on the route to the internet (a UDP connect sends nothing), 0 if none.
uint32_t local_ipv4() {
  int fd = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
  if (fd < 0) return 0;
  sockaddr_in dst{};
  dst.sin_family = AF_INET;
  dst.sin_port = htons(80);
  dst.sin_addr.s_addr = htonl(0xc0000201);
  uint32_t ip = 0;
  sockaddr_in me{};
  socklen_t ml = sizeof me;
  if (connect(fd, reinterpret_cast<sockaddr*>(&dst), sizeof dst) == 0 &&
      getsockname(fd, reinterpret_cast<sockaddr*>(&me), &ml) == 0)
    ip = me.sin_addr.s_addr;
  close(fd);
  return ip;
}

// sysctl({CTL_NET, PF_ROUTE, 0, 0, NET_RT_IFLIST, 0}): the interfaces and their addresses, which
// getifaddrs reads. Without it iOS finds no network interface at all and every "is there
// internet" check (App Store, Network.framework) says no. The same two interfaces as the NECP
// answers (bsd_net.cpp, kInterfaceIndex): lo0, and en0, the host's connection to the internet.
std::vector<uint8_t> iflist() {
  constexpr size_t kIfMsghdr = 112, kIfaMsghdr = 20;
  struct If { const char* name; uint16_t index; uint32_t flags; uint8_t type; uint32_t mtu; bool lo; };
  const If ifs[] = {{"lo0", 1, 0x8049, 24, 16384, true}, {"en0", 4, 0x8843, 6, 1500, false}};
  const uint32_t ip = local_ipv4();
  std::vector<uint8_t> v;
  auto put16 = [&](size_t at, uint16_t x) { memcpy(&v[at], &x, 2); };
  auto put32 = [&](size_t at, uint32_t x) { memcpy(&v[at], &x, 4); };
  auto sin = [&](uint32_t a) {  // a Darwin sockaddr_in
    uint8_t b[16] = {16, 2};
    memcpy(b + 4, &a, 4);
    v.insert(v.end(), b, b + 16);
  };
  for (const If& f : ifs) {
    uint8_t mac[6] = {0x02, 0x00, 0x00, 0x00, 0x00, 0x04};
    size_t nlen = strlen(f.name), alen = f.lo ? 0 : 6;
    size_t sdl = 8 + nlen + alen < 20 ? 20 : 8 + nlen + alen;
    size_t padded = (sdl + 3) & ~size_t{3};
    size_t at = v.size();
    v.resize(at + kIfMsghdr + padded);
    put16(at, static_cast<uint16_t>(kIfMsghdr + padded));
    v[at + 2] = 5;     // RTM_VERSION
    v[at + 3] = 0xe;   // RTM_IFINFO
    put32(at + 4, 0x10);  // RTA_IFP
    put32(at + 8, f.flags);
    put16(at + 12, f.index);
    uint8_t* dd = &v[at + 16];  // struct if_data
    dd[0] = f.type;
    dd[3] = static_cast<uint8_t>(alen);
    dd[4] = alen ? 14 : 0;
    memcpy(dd + 8, &f.mtu, 4);
    uint8_t* sd = &v[at + kIfMsghdr];  // struct sockaddr_dl
    sd[0] = static_cast<uint8_t>(sdl);
    sd[1] = 18;  // AF_LINK
    memcpy(sd + 2, &f.index, 2);
    sd[4] = f.type;
    sd[5] = static_cast<uint8_t>(nlen);
    sd[6] = static_cast<uint8_t>(alen);
    memcpy(sd + 8, f.name, nlen);
    if (alen) memcpy(sd + 8 + nlen, mac, 6);
    uint32_t addr = f.lo ? htonl(INADDR_LOOPBACK) : ip;
    if (!addr) continue;  // en0 with no address: the host has no connection
    uint32_t mask = htonl(f.lo ? 0xff000000u : 0xffffff00u), brd = addr | ~mask;
    size_t a0 = v.size();
    v.resize(a0 + kIfaMsghdr);
    put16(a0, static_cast<uint16_t>(kIfaMsghdr + 16 * (f.lo ? 2 : 3)));
    v[a0 + 2] = 5;
    v[a0 + 3] = 0xc;  // RTM_NEWADDR
    put32(a0 + 4, 0x4 | 0x20 | (f.lo ? 0 : 0x80));  // RTA_NETMASK, RTA_IFA, RTA_BRD
    put16(a0 + 12, f.index);
    sin(mask);
    sin(addr);
    if (!f.lo) sin(brd);
  }
  return v;
}

Sys net_iflist(uint64_t oldp, uint64_t oldlenp) {
  std::vector<uint8_t> list = iflist();
  uint64_t room = 0;
  if (oldlenp && !(vm::range_in_guest(oldlenp, 8) && (memcpy(&room, reinterpret_cast<void*>(oldlenp), 8), true))) return Sys::fail(d::EFAULT_);
  uint64_t need = list.size();
  if (!oldp) {
    if (oldlenp && !copy_out(oldlenp, &need, 8)) return Sys::fail(d::EFAULT_);
    return Sys::ok();
  }
  if (need > room) {
    if (oldlenp) copy_out(oldlenp, &need, 8);
    return Sys::fail(d::ENOMEM_);
  }
  if (!copy_out(oldp, list.data(), list.size())) return Sys::fail(d::EFAULT_);
  if (oldlenp && !copy_out(oldlenp, &need, 8)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

Sys kern_proc_pid(int32_t pid, uint64_t oldp, uint64_t oldlenp) {
  if (!oldlenp) return oldp ? Sys::fail(d::EFAULT_) : Sys::ok();
  constexpr size_t kSize = 648;
  proc::Info info;
  uint64_t len = proc::info_of_pid(pid, &info) ? kSize : 0;
  if (oldp && len) {
    uint64_t cap;
    if (!copy_in(&cap, oldlenp, sizeof cap)) return Sys::fail(d::EFAULT_);
    if (cap < kSize) {
      len = 0;
      if (!copy_out(oldlenp, &len, sizeof len)) return Sys::fail(d::EFAULT_);
      return Sys::fail(d::ENOMEM_);
    }
    uint8_t b[kSize] = {};
    auto put = [&](size_t off, uint32_t v) { memcpy(b + off, &v, 4); };
    put(32, 0x4);                   // p_flag: P_LP64
    b[36] = info.exited ? 5 : 2;    // p_stat: SZOMB until its parent reaps it, else SRUN
    put(40, static_cast<uint32_t>(pid));
    memcpy(b + 243, info.comm, sizeof info.comm);  // p_comm
    const proc::Cred& cr = info.cred;
    put(392, cr.ruid);  // e_pcred
    put(396, cr.svuid);
    put(400, cr.rgid);
    put(404, cr.svgid);
    put(420, cr.euid);  // e_ucred.cr_uid
    const uint16_t group_count = 1;
    memcpy(b + 424, &group_count, sizeof group_count);  // e_ucred.cr_ngroups
    put(428, cr.egid);  // e_ucred.cr_groups[0]
    put(560, static_cast<uint32_t>(info.ppid));  // e_ppid
    put(564, proc::kProcessGroup);              // e_pgid
    if (!copy_out(oldp, b, kSize)) return Sys::fail(d::EFAULT_);
  }
  if (!copy_out(oldlenp, &len, sizeof len)) return Sys::fail(d::EFAULT_);
  return Sys::ok();
}

}  // namespace

// sysctl(int* name, u_int namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen)
Sys sysctl(Ctx&, const uint64_t* a) {
  if (!g_boottime.sec) g_boottime.sec = time(nullptr) - 60;
  const int* name = reinterpret_cast<const int*>(a[0]);
  unsigned n = static_cast<unsigned>(a[1]);
  if (n >= 2 && name[0] == 0 && name[1] == 3) {
    // sysctl.name2oid: newp = name, oldp = int[]
    const char* nm = reinterpret_cast<const char*>(a[4]);
    size_t nl = a[5];
    while (nl && nm[nl - 1] == 0) --nl;
    if (nl == sizeof(kResolve4Name) - 1 && !memcmp(nm, kResolve4Name, nl)) {
      int oid = kResolve4Oid;
      memcpy(reinterpret_cast<void*>(a[2]), &oid, 4);
      uint64_t l = 4;
      memcpy(reinterpret_cast<void*>(a[3]), &l, 8);
      return Sys::ok();
    }
    const Entry* e = by_name(nm, nl);
    ILOG(kTrap, "  name2oid %.*s", static_cast<int>(nl), nm);
    if (!e && nl < sizeof g_dyn[0].name) {
      // Unknown: an OID that reads ENOENT until the guest writes a value.
      Dyn* dv = dyn_find(nm, nl);
      if (!dv && g_ndyn < 64) {
        dv = &g_dyn[g_ndyn++];
        memcpy(dv->name, nm, nl);
        dv->name[nl] = 0;
      }
      if (dv) {
        int oid = kDynBase + static_cast<int>(dv - g_dyn);
        memcpy(reinterpret_cast<void*>(a[2]), &oid, 4);
        uint64_t l = 4;
        memcpy(reinterpret_cast<void*>(a[3]), &l, 8);
        ILOG(kMissing, "sysctl name2oid %.*s (unknown: settable)", static_cast<int>(nl), nm);
        return Sys::ok();
      }
    }
    if (!e) {
      ILOG(kMissing, "sysctl name2oid %.*s", static_cast<int>(nl), nm);
      return Sys::fail(d::ENOENT_);
    }
    int oid[2];
    unsigned on = e->oid[0] ? 2 : 1;
    if (e->oid[0]) { oid[0] = e->oid[0]; oid[1] = e->oid[1]; }
    else oid[0] = kSyntheticBase + static_cast<int>(e - kEntries);
    memcpy(reinterpret_cast<void*>(a[2]), oid, on * 4);
    uint64_t l = on * 4;
    memcpy(reinterpret_cast<void*>(a[3]), &l, 8);
    return Sys::ok();
  }
  if (n == 1 && name[0] == kResolve4Oid) return resolve4(a);
  if (n == 1 && name[0] >= kDynBase && name[0] < kDynBase + g_ndyn) {
    Dyn& dv = g_dyn[name[0] - kDynBase];
    if (a[4]) {
      dv.len = static_cast<uint32_t>(a[5] < sizeof dv.val ? a[5] : sizeof dv.val);
      memcpy(dv.val, reinterpret_cast<void*>(a[4]), dv.len);
      dv.set = true;
      return Sys::ok();
    }
    if (!dv.set) return Sys::fail(d::ENOENT_);
    return dyn_read(dv, a[2], a[3]);
  }
  if (n >= 5 && name[0] == 4 && name[1] == 17 && name[4] == 3 && !a[4]) return net_iflist(a[2], a[3]);
  const Entry* e = by_oid(name, n);
  if (!e) {
    if (n == 4 && name[0] == 1 && name[1] == 14 && name[2] == 1)  // KERN_PROC, KERN_PROC_PID
      return kern_proc_pid(name[3], a[2], a[3]);
    if (n >= 2 && name[0] == 1 && name[1] == 14) {  // KERN_PROC: no process list yet
      ILOG(kMissing, "sysctl kern.proc %d", n > 2 ? name[2] : -1);
      if (a[3]) { uint64_t z = 0; memcpy(reinterpret_cast<void*>(a[3]), &z, 8); }
      return Sys::ok();
    }
    ILOG(kMissing, "sysctl oid %d.%d (%u)", n > 0 ? name[0] : -1, n > 1 ? name[1] : -1, n);
    return Sys::fail(d::ENOENT_);
  }
  if (a[4]) return Sys::ok();  // writes are accepted and ignored
  return read_value(*e, a[2], a[3]);
}

// sysctlbyname(const char* name, size_t namelen, void* oldp, size_t* oldlenp, void* newp, size_t newlen)
Sys sysctlbyname(Ctx&, const uint64_t* a) {
  if (!g_boottime.sec) g_boottime.sec = time(nullptr) - 60;
  const char* nm = reinterpret_cast<const char*>(a[0]);
  if (a[1] == sizeof(kResolve4Name) - 1 && !memcmp(nm, kResolve4Name, a[1])) return resolve4(a);
  const Entry* e = by_name(nm, a[1]);
  if (!e) {
    Dyn* dv = dyn_find(nm, a[1]);
    if (a[4] && a[1] < sizeof g_dyn[0].name) {  // a write: remember it
      if (!dv && g_ndyn < 64) {
        dv = &g_dyn[g_ndyn++];
        memcpy(dv->name, nm, a[1]);
        dv->name[a[1]] = 0;
      }
      if (dv) {
        dv->len = static_cast<uint32_t>(a[5] < sizeof dv->val ? a[5] : sizeof dv->val);
        memcpy(dv->val, reinterpret_cast<void*>(a[4]), dv->len);
        dv->set = true;
      }
      ILOG(kMissing, "sysctlbyname %.*s set (kept)", static_cast<int>(a[1]), nm);
      return Sys::ok();
    }
    if (dv && dv->set) return dyn_read(*dv, a[2], a[3]);
    ILOG(kMissing, "sysctlbyname %.*s", static_cast<int>(a[1]), nm);
    return Sys::fail(d::ENOENT_);
  }
  if (a[4]) return Sys::ok();
  return read_value(*e, a[2], a[3]);
}

}  // namespace idroid::trap
