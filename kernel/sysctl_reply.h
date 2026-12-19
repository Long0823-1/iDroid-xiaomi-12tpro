// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cstddef>
#include <cstdint>

#include "darwin.h"

namespace idroid::trap::sysctl_detail {

// Writes a sysctl.name2oid reply (an int[] OID) into the guest's oldp/oldlenp
// buffers, matching XNU's copyin/copyout and ENOMEM/EFAULT semantics.
// Returns 0 on success or a Darwin errno (EFAULT_ / ENOMEM_) on failure.
template <typename CopyIn, typename CopyOut>
int write_oid_reply(uint64_t oldp, uint64_t oldlenp, const void* oid, uint64_t size,
                    CopyIn&& copy_in, CopyOut&& copy_out) {
  namespace d = idroid::darwin;
  if (!oldlenp) return oldp ? d::EFAULT_ : 0;
  uint64_t cap = 0;
  if (oldp && !copy_in(&cap, oldlenp, sizeof cap)) return d::EFAULT_;
  if (!copy_out(oldlenp, &size, sizeof size)) return d::EFAULT_;
  if (!oldp) return 0;
  if (cap < size) return d::ENOMEM_;
  return copy_out(oldp, oid, static_cast<size_t>(size)) ? 0 : d::EFAULT_;
}

// Grades an ARM64 {cpu_type_t, cpu_subtype_t} pair as XNU's kern.grade_cputype
// does for libdyld's GradedArchitectures and LaunchServices (lsd). Higher
// positive numbers indicate higher preference; 0 means unsupported.
// On iPhone Duo (A20 Pro / V68AP, arm64e.x1), CPU_SUBTYPE_ARM64E_X1 (12) and
// CPU_SUBTYPE_ARM64_X1 (3) outrank standard arm64e (2), arm64v8 (1), and arm64 (0).
inline int32_t grade_arm64_cputype(uint32_t type, uint32_t subtype, bool allow_x1) {
  if (type != 0x0100000Cu) return 0;
  const uint32_t sub = subtype & 0x00ffffffu;
  switch (sub) {
    case 12: return allow_x1 ? 5 : 0;  // CPU_SUBTYPE_ARM64E_X1
    case 3:  return allow_x1 ? 4 : 0;  // CPU_SUBTYPE_ARM64_X1
    case 2:  return 3;                 // CPU_SUBTYPE_ARM64E
    case 1:  return 2;                 // CPU_SUBTYPE_ARM64_V8
    case 0:  return 1;                 // CPU_SUBTYPE_ARM64_ALL
    default: return 0;
  }
}

// Handles sysctl/sysctlbyname("kern.grade_cputype", oldp, oldlenp, newp, newlen),
// where newp points to {uint32_t type, uint32_t subtype} (8 bytes) and oldp
// receives int32_t grade (4 bytes). Must be intercepted before g_dyn treats a
// non-null newp as an arbitrary guest dynamic-sysctl write.
template <typename CopyIn, typename CopyOut>
int handle_grade_cputype(uint64_t oldp, uint64_t oldlenp, uint64_t newp, uint64_t newlen,
                         bool allow_x1, CopyIn&& copy_in, CopyOut&& copy_out) {
  namespace d = idroid::darwin;
  if (!newp) {
    if (!oldp && oldlenp) {
      const uint64_t sz = sizeof(int32_t);
      return copy_out(oldlenp, &sz, sizeof sz) ? 0 : d::EFAULT_;
    }
    return d::EINVAL_;
  }
  if (newlen < 8) return d::EINVAL_;
  uint32_t arch[2] = {};
  if (!copy_in(arch, newp, sizeof arch)) return d::EFAULT_;
  const int32_t grade = grade_arm64_cputype(arch[0], arch[1], allow_x1);
  return write_oid_reply(oldp, oldlenp, &grade, sizeof grade, copy_in, copy_out);
}

// A part of an answer that XNU's handler writes with one SYSCTL_OUT.
struct Piece {
  const void* data;
  uint64_t size;
};

// A dotted name's pieces as XNU's sysctl.name writes them: each component, a dot before
// every one after the first, then the NUL. Returns how many (0 when cap is too small).
inline size_t name_pieces(const char* name, Piece* out, size_t cap) {
  size_t count = 0;
  for (const char* c = name;;) {
    const char* dot = c;
    while (*dot && *dot != '.') ++dot;
    if (c != name) {
      if (count == cap) return 0;
      out[count++] = {".", 1};
    }
    if (count == cap) return 0;
    out[count++] = {c, static_cast<uint64_t>(dot - c)};
    if (!*dot) break;
    c = dot + 1;
  }
  if (count == cap) return 0;
  out[count++] = {"", 1};
  return count;
}

// Writes an answer made of pieces into the guest's oldp/oldlenp as XNU's SYSCTL_OUT does
// (sysctl.name, sysctl.oidfmt; tests/abi/oidfmt.c): each piece whole or not at all, the
// first that does not fit ends it with ENOMEM, and *oldlenp is the length of the pieces
// written; a buffer with no length holds none. Without a buffer, *oldlenp is the whole
// answer's length. Returns 0 or a Darwin errno (ENOMEM_ / EFAULT_).
template <typename CopyIn, typename CopyOut>
int write_pieces(uint64_t oldp, uint64_t oldlenp, const Piece* pieces, size_t count,
                 CopyIn&& copy_in, CopyOut&& copy_out) {
  namespace d = idroid::darwin;
  uint64_t cap = 0, done = 0;
  if (oldp && oldlenp && !copy_in(&cap, oldlenp, sizeof cap)) return d::EFAULT_;
  int err = 0;
  for (size_t i = 0; i < count; ++i) {
    if (oldp) {
      if (cap - done < pieces[i].size) {
        err = d::ENOMEM_;
        break;
      }
      if (pieces[i].size && !copy_out(oldp + done, pieces[i].data, static_cast<size_t>(pieces[i].size)))
        return d::EFAULT_;
    }
    done += pieces[i].size;
  }
  if (oldlenp && !copy_out(oldlenp, &done, sizeof done)) return d::EFAULT_;
  return err;
}

}  // namespace idroid::trap::sysctl_detail
