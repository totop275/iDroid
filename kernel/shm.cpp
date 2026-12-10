// SPDX-License-Identifier: GPL-3.0-or-later

#include "shm.h"

#include <fcntl.h>
#include <linux/futex.h>
#include <sys/mman.h>
#include <sys/syscall.h>
#include <unistd.h>

#include <cerrno>
#include <cstdio>
#include <cstddef>
#include <climits>
#include <cstring>
#include <new>
#include <ctime>

#include "log.h"

namespace idroid::shm {
namespace {

// Arena: a header, then memory handed out in size classes (four steps per power of two,
// from 32 bytes to 1 MiB, each with a free list: at most 25% is lost to rounding) and,
// above that, whole runs of pages. Free runs are kept in address order, split to fit the
// best-fitting request, merged with their neighbours, and given back to the bump pointer
// when they end at it, so the arena does not run out of address space as sizes vary.
constexpr uint64_t kArenaSize = 8ull << 30;  // virtual; pages are allocated on touch
constexpr int kClasses = 64;
constexpr uint64_t kMaxClass = 1ull << 20;

struct ClassTable {
  uint32_t size[kClasses];
  int n;
};
constexpr ClassTable make_classes() {
  ClassTable t{};
  t.size[t.n++] = 32;
  t.size[t.n++] = 48;
  t.size[t.n++] = 64;
  for (uint64_t p = 64; p < kMaxClass; p <<= 1)
    for (uint64_t k = 1; k <= 4; ++k) t.size[t.n++] = static_cast<uint32_t>(p + k * p / 4);
  return t;
}
constexpr ClassTable kTab = make_classes();
static_assert(kTab.n <= kClasses && kTab.size[kTab.n - 1] == kMaxClass, "class table");

struct Block {  // header in front of every allocation
  uint64_t size;  // class size or page-run size
  Block* next;    // free list link
};

struct Header {
  Lock lock;
  uint64_t bump;  // offset of the first unused byte
  Block* free_class[kClasses];
  Block* free_large;  // free page runs, in address order; zero except their header
};

Header* g_hdr;
uint8_t* g_base;

// Smallest class that holds n bytes, or -1.
int class_of(size_t n) {
  if (n > kMaxClass) return -1;
  int lo = 0, hi = kTab.n - 1;
  while (lo < hi) {
    int mid = (lo + hi) / 2;
    if (kTab.size[mid] >= n) hi = mid;
    else lo = mid + 1;
  }
  return lo;
}

}  // namespace

namespace {

constexpr uint32_t kWaiters = FUTEX_WAITERS, kTid = FUTEX_TID_MASK;
// How long a locker sleeps before it looks whether the owner still exists.
constexpr long kOwnerCheckNs = 100 * 1000 * 1000;
constexpr uint64_t kLookUs = 4;  // brief spin for short critical sections without starving preempted holders

inline uint64_t ticks() {
  uint64_t t;
  asm volatile("mrs %0, cntvct_el0" : "=r"(t));
  return t;
}
inline uint64_t tick_rate() {
  uint64_t f;
  asm volatile("mrs %0, cntfrq_el0" : "=r"(f));
  return f;
}

// Does thread `tid` (of any process) still run? /proc/<tid>/stat: "pid (comm) state ...";
// a zombie (a main thread that ended, a process nobody has reaped yet) holds nothing.
bool thread_alive(uint32_t tid) {
  char path[40], buf[256];
  snprintf(path, sizeof path, "/proc/%u/stat", tid);
  int fd = open(path, O_RDONLY | O_CLOEXEC);
  if (fd < 0) return errno != ENOENT && errno != ESRCH;  // cannot tell: assume it runs
  ssize_t n = read(fd, buf, sizeof buf - 1);
  close(fd);
  if (n <= 0) return false;
  buf[n] = 0;
  const char* paren = strrchr(buf, ')');
  return !(paren && paren[1] == ' ' && (paren[2] == 'Z' || paren[2] == 'X'));
}

}  // namespace

void Lock::lock() {
  uint32_t tid = static_cast<uint32_t>(gettid());
  bool waited = false, looked = false;
  while (true) {
    uint32_t v = s_.load(std::memory_order_relaxed);
    if ((v & kTid) == 0) {
      // Free: take it. After a wait keep the waiters bit, others may still sleep on it.
      uint32_t nv = tid | (waited || (v & kWaiters) ? kWaiters : 0);
      if (s_.compare_exchange_weak(v, nv, std::memory_order_acquire)) return;
      continue;
    }
    if (!looked) {
      // Short spin for uncontended-microsecond critical sections; sleep quickly if the
      // holder is preempted or doing heavier work.
      looked = true;
      static const uint64_t kLimit = [] {
        uint64_t l = tick_rate() * kLookUs / 1000000;
        return l ? l : 1;
      }();
      uint64_t t0 = ticks();
      do {
        asm volatile("yield");
        v = s_.load(std::memory_order_relaxed);
      } while ((v & kTid) != 0 && ticks() - t0 < kLimit);
      continue;
    }
    if (!(v & kWaiters)) {
      if (!s_.compare_exchange_weak(v, v | kWaiters, std::memory_order_relaxed)) continue;
      v |= kWaiters;
    }
    struct timespec ts = {0, kOwnerCheckNs};
    long r = syscall(SYS_futex, &s_, FUTEX_WAIT, v, &ts, nullptr, 0);
    waited = true;
    if (r < 0 && errno == ETIMEDOUT && !thread_alive(v & kTid)) {
      // The owner died holding it (SIGKILL from launchd, a crash inside the kernel):
      // whoever replaces the dead owner's word has the lock.
      if (s_.compare_exchange_strong(v, tid | kWaiters, std::memory_order_acquire)) {
        logf("ikernel: recovered a lock whose owner (thread %u) died", v & kTid);
        return;
      }
    }
  }
}

void Lock::unlock() {
  uint32_t v = s_.exchange(0, std::memory_order_release);
  if (v & kWaiters) syscall(SYS_futex, &s_, FUTEX_WAKE, 1, nullptr, nullptr, 0);
}

void futex_wake_one(std::atomic<uint32_t>* w) {
  syscall(SYS_futex, w, FUTEX_WAKE, 1, nullptr, nullptr, 0);
}

void futex_wake_all(std::atomic<uint32_t>* w) {
  syscall(SYS_futex, w, FUTEX_WAKE, INT_MAX, nullptr, nullptr, 0);
}

void wake_all(std::atomic<uint32_t>* w) {
  w->fetch_add(1, std::memory_order_release);
  futex_wake_all(w);
}

bool wait(std::atomic<uint32_t>* w, uint32_t expect, int64_t timeout_ns) {
  struct timespec ts, *tp = nullptr;
  if (timeout_ns >= 0) {
    ts = {static_cast<time_t>(timeout_ns / 1000000000), static_cast<long>(timeout_ns % 1000000000)};
    tp = &ts;
  }
  long r = syscall(SYS_futex, w, FUTEX_WAIT, expect, tp, nullptr, 0);
  return !(r < 0 && errno == ETIMEDOUT);
}

void init() {
  int fd = static_cast<int>(syscall(SYS_memfd_create, "ikernel-shared", 1 /*MFD_CLOEXEC*/));
  if (fd < 0 || ftruncate(fd, static_cast<off_t>(kArenaSize)) != 0) fatal("shared arena: memfd");
  void* p = mmap(nullptr, kArenaSize, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_NORESERVE, fd, 0);
  if (p == MAP_FAILED) fatal("shared arena: mmap");
  close(fd);
  g_base = static_cast<uint8_t*>(p);
  g_hdr = reinterpret_cast<Header*>(g_base);
  new (g_hdr) Header();
  g_hdr->bump = (sizeof(Header) + 63) & ~63ull;
}

void* try_alloc(size_t n) {
  if (n > kArenaSize) return nullptr;
  int c = class_of(n + sizeof(Block));
  Block* b = nullptr;
  bool clean = false;  // memory already zero: fresh arena memory (memfd pages) or a free page run
  {
    Hold h(g_hdr->lock);
    if (c >= 0) {
      uint64_t size = kTab.size[c];
      if ((b = g_hdr->free_class[c])) {
        g_hdr->free_class[c] = b->next;
      } else {
        if (g_hdr->bump + size > kArenaSize) return nullptr;
        clean = true;
        b = reinterpret_cast<Block*>(g_base + g_hdr->bump);
        g_hdr->bump += size;
      }
      b->size = size;
    } else {
      uint64_t size = (n + sizeof(Block) + 4095) & ~4095ull;
      // Best fit among the free runs; the rest of a larger run stays free.
      Block **best = nullptr, **prev = &g_hdr->free_large;
      for (Block* f = g_hdr->free_large; f; prev = &f->next, f = f->next)
        if (f->size >= size && (!best || f->size < (*best)->size)) {
          best = prev;
          if (f->size == size) break;
        }
      if (best) {
        b = *best;
        if (b->size > size) {
          Block* rest = reinterpret_cast<Block*>(reinterpret_cast<uint8_t*>(b) + size);
          rest->size = b->size - size;
          rest->next = b->next;
          *best = rest;
        } else {
          *best = b->next;
        }
      } else {
        g_hdr->bump = (g_hdr->bump + 4095) & ~4095ull;
        if (g_hdr->bump + size > kArenaSize) return nullptr;
        b = reinterpret_cast<Block*>(g_base + g_hdr->bump);
        g_hdr->bump += size;
      }
      clean = true;
      b->size = size;
    }
  }
  // The block is the caller's alone by now: cleared without the arena's lock, which every
  // message of every process takes.
  b->next = nullptr;
  void* r = b + 1;
  if (!clean) memset(r, 0, b->size - sizeof(Block));
  return r;
}

void* alloc(size_t n) {
  void* p = try_alloc(n);
  if (!p) fatal("shared arena exhausted (asked for %zu bytes, %llu of %llu used)", n,
                static_cast<unsigned long long>(g_hdr->bump), static_cast<unsigned long long>(kArenaSize));
  return p;
}

Stats stats() {
  Hold h(g_hdr->lock);
  Stats s{kArenaSize, g_hdr->bump, 0};
  for (Block* f = g_hdr->free_large; f; f = f->next) s.free_runs += f->size;
  return s;
}

void zero(void* p, size_t len) {
  uintptr_t a = reinterpret_cast<uintptr_t>(p), e = a + len;
  uintptr_t pa = (a + 4095) & ~uintptr_t{4095}, pe = e & ~uintptr_t{4095};
  if (pe <= pa) { memset(p, 0, len); return; }
  memset(p, 0, pa - a);
  if (madvise(reinterpret_cast<void*>(pa), pe - pa, MADV_REMOVE) != 0)
    memset(reinterpret_cast<void*>(pa), 0, pe - pa);
  memset(reinterpret_cast<void*>(pe), 0, e - pe);
}

void free(void* p) {
  if (!p) return;
  Block* b = static_cast<Block*>(p) - 1;
  int c = class_of(b->size);
  const bool small = c >= 0 && kTab.size[c] == b->size;
  if (small) {
    Hold h(g_hdr->lock);
    b->next = g_hdr->free_class[c];
    g_hdr->free_class[c] = b;
    return;
  }
  // A page run goes back zeroed (free runs are never cleared again): the first page by
  // hand, the rest returned to the memfd (before the lock: the run is still the caller's
  // alone). If the system will not take the pages back they are cleared by hand.
  uint8_t* base = reinterpret_cast<uint8_t*>(b);
  const uint64_t size = b->size;
  memset(base + sizeof(Block), 0, 4096 - sizeof(Block));
  if (madvise(base + 4096, size - 4096, MADV_REMOVE) != 0) memset(base + 4096, 0, size - 4096);
  Hold h(g_hdr->lock);
  // Insert in address order, merging with the neighbours that touch it.
  Block** link = &g_hdr->free_large;
  Block* prev = nullptr;
  while (*link && reinterpret_cast<uint8_t*>(*link) < base) {
    prev = *link;
    link = &prev->next;
  }
  Block* next = *link;
  b->next = next;
  if (next && base + b->size == reinterpret_cast<uint8_t*>(next)) {
    b->size += next->size;
    b->next = next->next;
    next->size = 0;
    next->next = nullptr;
  }
  if (prev && reinterpret_cast<uint8_t*>(prev) + prev->size == base) {
    prev->size += b->size;
    prev->next = b->next;
    b->size = 0;
    b->next = nullptr;
    b = prev;
  } else {
    *link = b;
  }
  // A run that ends at the bump pointer is the last one: the address space goes back.
  if (reinterpret_cast<uint8_t*>(b) + b->size == g_base + g_hdr->bump) {
    Block** last = &g_hdr->free_large;
    while (*last != b) last = &(*last)->next;
    *last = nullptr;
    g_hdr->bump = static_cast<uint64_t>(reinterpret_cast<uint8_t*>(b) - g_base);
    b->size = 0;
    b->next = nullptr;
  }
}

}  // namespace idroid::shm
