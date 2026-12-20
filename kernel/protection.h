// SPDX-License-Identifier: GPL-3.0-or-later
#pragma once

#include <cerrno>
#include <cstdint>
#include <sys/xattr.h>

namespace idroid::protection {

// The guest has no encrypted volumes or lock state. Preserve its requested
// protection class as metadata so filesystem clients can round-trip it.
inline constexpr char kClassAttr[] = "user.idroid.protection";

inline uint32_t get(const char* path, int fd) {
  uint32_t value = 4;  // NSFileProtectionNone
  ssize_t n = fd >= 0 ? fgetxattr(fd, kClassAttr, &value, sizeof value)
                      : getxattr(path, kClassAttr, &value, sizeof value);
  return n == sizeof value ? value : 4;
}

inline int set(int fd, uint64_t value) {
  if (value == 0) value = 4;
  if (value < 1 || value > 6) return EINVAL;
  uint32_t cls = static_cast<uint32_t>(value);
  return fsetxattr(fd, kClassAttr, &cls, sizeof cls, 0) == 0 ? 0 : errno;
}

}  // namespace idroid::protection
