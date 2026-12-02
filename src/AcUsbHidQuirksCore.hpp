/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <stddef.h>
#include <stdint.h>

namespace ac_usbhid {

// Generic quirk flags (data-driven via boot-args or DeviceTree)
static constexpr uint32_t kQuirkNoRemoteWake    = (1u << 0); // Set kUSBRemoteWakeOverride = false on IOUSBHostDevice
static constexpr uint32_t kQuirkNoSetProtocol   = (1u << 1); // Skip SET_PROTOCOL requests in IOUSBHostHIDDevice
static constexpr uint32_t kQuirkZeroIdle        = (1u << 2); // Override non-zero SetIdleMillisecs() duration to 0
static constexpr uint32_t kQuirkIdleAfterPipe   = (1u << 3); // Defer SET_IDLE(0) until after Interrupt IN pipe starts
static constexpr uint32_t kQuirkFixSignedLogMax = (1u << 4); // Patch HID descriptor 15 00 25 FF -> 15 00 26 FF 00
static constexpr uint32_t kQuirkNoInitGetReport = (1u << 5); // Skip GET_REPORT calls during start()
static constexpr uint32_t kQuirkForceSetIdleOnStart = (1u << 6); // Always send SET_IDLE(0) after start() succeeds
static constexpr uint32_t kQuirkDelegatePtp = (1u << 7); // Delegate Precision Touchpad (0x0D:0x05) to AcMultitouch

static constexpr uint32_t kInterfaceMaskAll = 0xFFFFFFFFu;
static constexpr size_t   kMaxQuirkRules    = 32u;

struct QuirkRule {
  uint16_t vendorId;
  uint16_t productId;
  uint32_t interfaceMask;
  uint32_t quirks;
};

static inline bool
ParseHexU32 (const char *&p, uint32_t &outVal)
{
  if ((p == nullptr) || (*p == '\0')) {
    return false;
  }
  if ((p[0] == '0') && ((p[1] == 'x') || (p[1] == 'X'))) {
    p += 2;
  }
  uint32_t val    = 0u;
  size_t   digits = 0u;
  while (*p != '\0') {
    char     c = *p;
    uint32_t d = 0u;
    if ((c >= '0') && (c <= '9')) {
      d = static_cast<uint32_t> (c - '0');
    } else if ((c >= 'a') && (c <= 'f')) {
      d = static_cast<uint32_t> (10 + (c - 'a'));
    } else if ((c >= 'A') && (c <= 'F')) {
      d = static_cast<uint32_t> (10 + (c - 'A'));
    } else {
      break;
    }
    if (digits >= 8u) {
      return false;
    }
    val = (val << 4) | d;
    digits++;
    p++;
  }
  if (digits == 0u) {
    return false;
  }
  outVal = val;
  return true;
}

// Parse comma-separated quirk rules from boot-args:
//   <vid>:<pid>:<flags>               (matches all interfaces)
//   <vid>:<pid>:<ifmask>:<flags>      (matches interfaces with bit N set in ifmask)
// All numeric fields are hexadecimal (with optional 0x prefix).
static inline size_t
ParseQuirkBootArg (const char *str, QuirkRule *outRules, size_t maxRules)
{
  if ((str == nullptr) || (outRules == nullptr) || (maxRules == 0u)) {
    return 0u;
  }

  size_t      count = 0u;
  const char *p     = str;

  while ((*p != '\0') && (count < maxRules)) {
    while ((*p == ',') || (*p == ' ') || (*p == '\t')) {
      p++;
    }
    if (*p == '\0') {
      break;
    }

    // Locate end of this comma-delimited entry so malformed entries can be skipped cleanly.
    const char *entryEnd = p;
    while ((*entryEnd != '\0') && (*entryEnd != ',')) {
      entryEnd++;
    }

    uint32_t    vid = 0u;
    uint32_t    pid = 0u;
    uint32_t    v3  = 0u;
    uint32_t    v4  = 0u;
    const char *cur = p;

    bool ok = ParseHexU32 (cur, vid) && (*cur == ':');
    if (ok) {
      cur++;
      ok = ParseHexU32 (cur, pid) && (*cur == ':');
    }
    if (ok) {
      cur++;
      ok = ParseHexU32 (cur, v3);
    }

    uint32_t ifMask = kInterfaceMaskAll;
    uint32_t flags  = 0u;
    if (ok) {
      if (*cur == ':') {
        cur++;
        ok     = ParseHexU32 (cur, v4);
        ifMask = v3;
        flags  = v4;
      } else {
        ifMask = kInterfaceMaskAll;
        flags  = v3;
      }
    }

    if (ok && (cur == entryEnd) && (vid <= 0xFFFFu) && (pid <= 0xFFFFu) && (flags != 0u)) {
      outRules[count].vendorId      = static_cast<uint16_t> (vid);
      outRules[count].productId     = static_cast<uint16_t> (pid);
      outRules[count].interfaceMask = ifMask;
      outRules[count].quirks        = flags;
      count++;
    }

    p = (*entryEnd == ',') ? (entryEnd + 1) : entryEnd;
  }

  return count;
}

static inline uint32_t
ReadLe32 (const uint8_t *p)
{
  return static_cast<uint32_t> (p[0]) | (static_cast<uint32_t> (p[1]) << 8) | (static_cast<uint32_t> (p[2]) << 16) |
         (static_cast<uint32_t> (p[3]) << 24);
}

// Parse packed little-endian u32[4] tuples: {vid, pid, ifmask, flags} (16 bytes per rule).
static inline size_t
ParseQuirkDtBytes (const uint8_t *bytes, size_t len, QuirkRule *outRules, size_t maxRules)
{
  if ((bytes == nullptr) || (outRules == nullptr) || (maxRules == 0u)) {
    return 0u;
  }

  size_t count    = 0u;
  size_t tupleCnt = len / 16u;
  for (size_t i = 0u; (i < tupleCnt) && (count < maxRules); i++) {
    const uint8_t *t      = bytes + i * 16u;
    uint32_t       vid    = ReadLe32 (t + 0u);
    uint32_t       pid    = ReadLe32 (t + 4u);
    uint32_t       ifMask = ReadLe32 (t + 8u);
    uint32_t       flags  = ReadLe32 (t + 12u);
    if ((vid <= 0xFFFFu) && (pid <= 0xFFFFu) && (flags != 0u)) {
      outRules[count].vendorId      = static_cast<uint16_t> (vid);
      outRules[count].productId     = static_cast<uint16_t> (pid);
      outRules[count].interfaceMask = (ifMask == 0u) ? kInterfaceMaskAll : ifMask;
      outRules[count].quirks        = flags;
      count++;
    }
  }
  return count;
}

static inline uint32_t
LookupDeviceQuirks (const QuirkRule *rules, size_t count, uint16_t vid, uint16_t pid)
{
  uint32_t combined = 0u;
  for (size_t i = 0u; i < count; i++) {
    if ((rules[i].vendorId == vid) && (rules[i].productId == pid)) {
      combined |= rules[i].quirks;
    }
  }
  return combined;
}

static inline uint32_t
LookupInterfaceQuirks (const QuirkRule *rules, size_t count, uint16_t vid, uint16_t pid, uint8_t ifNum)
{
  uint32_t combined = 0u;
  uint32_t bit      = (ifNum < 32u) ? (1u << ifNum) : 0u;
  for (size_t i = 0u; i < count; i++) {
    if ((rules[i].vendorId == vid) && (rules[i].productId == pid) && ((rules[i].interfaceMask & bit) != 0u)) {
      combined |= rules[i].quirks;
    }
  }
  return combined;
}

// Spec-aware HID Report Descriptor walker that fixes malformed 1-byte signed
// Logical Maximum (-1) (0x25 0xFF) when preceded by a non-negative Logical Minimum
// (such as 0x15 0x00), expanding it to 2-byte Logical Maximum (255) (0x26 0xFF 0x00).
//
// Returns true if output fit into outCap; false if truncated/invalid buffer.
static inline bool
PatchSignedLogicalMax (const uint8_t *in, size_t inLen, uint8_t *out, size_t outCap, size_t *outLen,
                       uint32_t *outPatchCount)
{
  if ((in == nullptr) || (out == nullptr) || (outLen == nullptr)) {
    return false;
  }

  size_t   pos           = 0u;
  size_t   dst           = 0u;
  uint32_t patchCount    = 0u;
  bool     haveLogMin    = false;
  int32_t  currentLogMin = 0;

  while (pos < inLen) {
    uint8_t prefix  = in[pos];
    size_t  itemLen = 0u;

    if (prefix == 0xFEu) {
      // HID Long Item: [0xFE] [bDataSize] [bLongItemTag] [data...]
      if ((pos + 3u) > inLen) {
        itemLen = inLen - pos;
      } else {
        uint8_t dataSize = in[pos + 1u];
        itemLen          = 3u + static_cast<size_t> (dataSize);
        if ((pos + itemLen) > inLen) {
          itemLen = inLen - pos;
        }
      }
      if ((dst + itemLen) > outCap) {
        return false;
      }
      for (size_t k = 0u; k < itemLen; k++) {
        out[dst++] = in[pos + k];
      }
      pos += itemLen;
      continue;
    }

    // HID Short Item: bits[1:0] = bSize (0->0, 1->1, 2->2, 3->4), bits[3:2] = bType, bits[7:4] = bTag
    uint8_t bSizeCode = prefix & 0x03u;
    size_t  dataSize  = (bSizeCode == 3u) ? 4u : static_cast<size_t> (bSizeCode);
    itemLen           = 1u + dataSize;
    if ((pos + itemLen) > inLen) {
      itemLen = inLen - pos;
    }

    uint8_t bType = (prefix >> 2) & 0x03u;
    uint8_t bTag  = (prefix >> 4) & 0x0Fu;

    // Global item (bType == 1)
    if ((bType == 1u) && (itemLen == (1u + dataSize))) {
      if (bTag == 0x01u) {
        // Logical Minimum (signed)
        int32_t v = 0;
        if (dataSize == 1u) {
          v = static_cast<int8_t> (in[pos + 1u]);
        } else if (dataSize == 2u) {
          uint16_t u =
            static_cast<uint16_t> (static_cast<uint32_t> (in[pos + 1u]) | (static_cast<uint32_t> (in[pos + 2u]) << 8));
          v = static_cast<int16_t> (u);
        } else if (dataSize == 4u) {
          v = static_cast<int32_t> (ReadLe32 (in + pos + 1u));
        }
        haveLogMin    = true;
        currentLogMin = v;
      } else if ((bTag == 0x02u) && (dataSize == 1u) && (in[pos + 1u] == 0xFFu) && haveLogMin && (currentLogMin >= 0)) {
        // Malformed Logical Maximum = -1 (0x25 0xFF) while Logical Minimum >= 0 -> 0x26 0xFF 0x00 (255)
        if ((dst + 3u) > outCap) {
          return false;
        }
        out[dst++] = 0x26u;
        out[dst++] = 0xFFu;
        out[dst++] = 0x00u;
        patchCount++;
        pos += itemLen;
        continue;
      } else if (bTag == 0x0Bu) {
        haveLogMin = false;
      }
    }

    if ((dst + itemLen) > outCap) {
      return false;
    }
    for (size_t k = 0u; k < itemLen; k++) {
      out[dst++] = in[pos + k];
    }
    pos += itemLen;
  }

  *outLen = dst;
  if (outPatchCount != nullptr) {
    *outPatchCount = patchCount;
  }
  return true;
}

} // namespace ac_usbhid
