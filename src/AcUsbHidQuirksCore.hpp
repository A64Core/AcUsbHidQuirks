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
static constexpr uint32_t kQuirkPtpToPointer    = (1u << 7); // Convert Windows Precision Touchpad (0x0D:0x05) to Pointer+Scroll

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
      } else if (bTag == 0x0Au) {
        // Push/Pop could alter global state; reset conservative tracker on Pop (0x0B)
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

// ============================================================================
// Generic Windows Precision Touchpad (HID 0x0D:0x05) -> Pointer+Scroll Engine
// ============================================================================

static constexpr size_t kMaxPtpContacts          = 8u;
static constexpr size_t kMaxPtpStripRanges       = 4u;
static constexpr size_t kSynthPointerReportBytes = 8u; // [id, buttons, dx_lo, dx_hi, dy_lo, dy_hi, vwheel, hpan]

struct PtpBitField {
  uint16_t bitOff  = 0u;
  uint16_t bitSize = 0u;
  int32_t  logMin  = 0;
  int32_t  logMax  = 0;
  int32_t  physMin = 0;
  int32_t  physMax = 0;
  bool     present = false;
};

struct PtpContactLayout {
  PtpBitField confidence;
  PtpBitField tipSwitch;
  PtpBitField contactId;
  PtpBitField x;
  PtpBitField y;
};

struct PtpDescriptorInfo {
  bool             valid               = false;
  uint8_t          inputReportId       = 0u;
  uint32_t         contactSlots        = 0u;
  PtpContactLayout contacts[kMaxPtpContacts];
  PtpBitField      contactCount;
  PtpBitField      button1;
  uint32_t         minInputReportBytes = 0u;

  bool             hasInputMode        = false;
  uint8_t          inputModeReportId   = 0u;

  bool             hasSwitchReport     = false;
  uint8_t          switchReportId      = 0u;
  uint8_t          surfaceSwitchBit    = 0u;
  uint8_t          buttonSwitchBit     = 1u;

  size_t           stripStart[kMaxPtpStripRanges] = {};
  size_t           stripEnd[kMaxPtpStripRanges]   = {};
  uint32_t         stripCount                     = 0u;
};

static inline uint32_t
ReadHidUnsigned (const uint8_t *p, size_t dataSize)
{
  if (dataSize == 1u) {
    return p[0];
  }
  if (dataSize == 2u) {
    return static_cast<uint32_t> (p[0]) | (static_cast<uint32_t> (p[1]) << 8);
  }
  if (dataSize == 4u) {
    return ReadLe32 (p);
  }
  return 0u;
}

static inline int32_t
ReadHidSigned (const uint8_t *p, size_t dataSize)
{
  if (dataSize == 1u) {
    return static_cast<int8_t> (p[0]);
  }
  if (dataSize == 2u) {
    uint16_t u = static_cast<uint16_t> (static_cast<uint32_t> (p[0]) | (static_cast<uint32_t> (p[1]) << 8));
    return static_cast<int16_t> (u);
  }
  if (dataSize == 4u) {
    return static_cast<int32_t> (ReadLe32 (p));
  }
  return 0;
}

static inline uint32_t
ExtractBitFieldU32 (const uint8_t *payload, size_t payloadLen, uint16_t bitOff, uint16_t bitSize)
{
  if ((payload == nullptr) || (bitSize == 0u) || (bitSize > 32u)) {
    return 0u;
  }
  uint32_t endBit = static_cast<uint32_t> (bitOff) + static_cast<uint32_t> (bitSize);
  if (((endBit + 7u) / 8u) > payloadLen) {
    return 0u;
  }
  uint32_t val = 0u;
  for (uint16_t i = 0u; i < bitSize; i++) {
    uint32_t bIdx = static_cast<uint32_t> (bitOff) + i;
    uint8_t  bit  = (payload[bIdx >> 3] >> (bIdx & 7u)) & 1u;
    val |= (static_cast<uint32_t> (bit) << i);
  }
  return val;
}

// Spec-compliant HID Report Descriptor parser that locates a Windows Precision
// Touchpad (UsagePage 0x0D, Usage 0x05) collection and its Device Configuration
// (UsagePage 0x0D, Usage 0x0E) Feature Report IDs.
static inline bool
ParsePtpDescriptor (const uint8_t *desc, size_t len, PtpDescriptorInfo *out)
{
  if ((desc == nullptr) || (len == 0u) || (out == nullptr)) {
    return false;
  }
  *out = PtpDescriptorInfo{};

  struct GlobalState {
    uint32_t usagePage   = 0u;
    int32_t  logMin      = 0;
    int32_t  logMax      = 0;
    int32_t  physMin     = 0;
    int32_t  physMax     = 0;
    uint32_t reportSize  = 0u;
    uint32_t reportCount = 0u;
    uint32_t reportId    = 0u;
  };

  GlobalState g;
  GlobalState gStack[8];
  size_t      gDepth = 0u;

  uint32_t localUsages[32] = {};
  size_t   localUsageCount = 0u;
  bool     hasUsageRange   = false;
  uint32_t usageMin        = 0u;
  uint32_t usageMax        = 0u;

  uint32_t collUsagePage[16] = {};
  uint32_t collUsage[16]     = {};
  size_t   collDepth         = 0u;

  size_t topPreludeStart    = 0u;
  bool   topPreludeActive   = false;
  bool   inPtpTopColl       = false;
  bool   inConfigTopColl    = false;
  int    activeContactIdx   = -1;

  // Per-report-ID bit offsets for Input (0) and Feature (2) within PTP/Config.
  uint32_t inputBitOff[256]   = {};
  uint32_t featureBitOff[256] = {};

  auto recordField = [&] (PtpBitField &f, uint32_t bitOff) {
    if (!f.present) {
      f.bitOff  = static_cast<uint16_t> (bitOff);
      f.bitSize = static_cast<uint16_t> (g.reportSize);
      f.logMin  = g.logMin;
      f.logMax  = g.logMax;
      f.physMin = g.physMin;
      f.physMax = g.physMax;
      f.present = true;
    }
  };

  auto resolveUsage = [&] (uint32_t idx) -> uint32_t {
    if (localUsageCount > 0u) {
      return localUsages[(idx < localUsageCount) ? idx : (localUsageCount - 1u)];
    }
    if (hasUsageRange) {
      uint32_t u = usageMin + idx;
      return (u <= usageMax) ? u : usageMax;
    }
    return 0u;
  };

  size_t pos = 0u;
  while (pos < len) {
    if ((collDepth == 0u) && !topPreludeActive) {
      topPreludeStart  = pos;
      topPreludeActive = true;
    }

    uint8_t prefix  = desc[pos];
    size_t  itemLen = 0u;
    if (prefix == 0xFEu) {
      if ((pos + 3u) > len) {
        break;
      }
      itemLen = 3u + static_cast<size_t> (desc[pos + 1u]);
      if ((pos + itemLen) > len) {
        break;
      }
      pos += itemLen;
      continue;
    }

    uint8_t bSizeCode = prefix & 0x03u;
    size_t  dataSize  = (bSizeCode == 3u) ? 4u : static_cast<size_t> (bSizeCode);
    itemLen           = 1u + dataSize;
    if ((pos + itemLen) > len) {
      break;
    }

    uint8_t        bType = (prefix >> 2) & 0x03u;
    uint8_t        bTag  = (prefix >> 4) & 0x0Fu;
    const uint8_t *dptr  = desc + pos + 1u;

    if (bType == 1u) {
      // Global item
      switch (bTag) {
      case 0x00u: g.usagePage   = ReadHidUnsigned (dptr, dataSize); break;
      case 0x01u: g.logMin      = ReadHidSigned (dptr, dataSize); break;
      case 0x02u: g.logMax      = ReadHidSigned (dptr, dataSize); break;
      case 0x03u: g.physMin     = ReadHidSigned (dptr, dataSize); break;
      case 0x04u: g.physMax     = ReadHidSigned (dptr, dataSize); break;
      case 0x07u: g.reportSize  = ReadHidUnsigned (dptr, dataSize); break;
      case 0x08u: g.reportId    = ReadHidUnsigned (dptr, dataSize) & 0xFFu; break;
      case 0x09u: g.reportCount = ReadHidUnsigned (dptr, dataSize); break;
      case 0x0Au:
        if (gDepth < 8u) {
          gStack[gDepth++] = g;
        }
        break;
      case 0x0Bu:
        if (gDepth > 0u) {
          g = gStack[--gDepth];
        }
        break;
      default: break;
      }
    } else if (bType == 2u) {
      // Local item
      if (bTag == 0x00u) {
        uint32_t u = ReadHidUnsigned (dptr, dataSize);
        if (dataSize < 4u) {
          u |= (g.usagePage << 16);
        }
        if (localUsageCount < 32u) {
          localUsages[localUsageCount++] = u;
        }
      } else if (bTag == 0x01u) {
        usageMin = ReadHidUnsigned (dptr, dataSize);
        if (dataSize < 4u) {
          usageMin |= (g.usagePage << 16);
        }
        hasUsageRange = true;
      } else if (bTag == 0x02u) {
        usageMax = ReadHidUnsigned (dptr, dataSize);
        if (dataSize < 4u) {
          usageMax |= (g.usagePage << 16);
        }
        hasUsageRange = true;
      }
    } else if (bType == 0u) {
      // Main item
      uint32_t mainVal = ReadHidUnsigned (dptr, dataSize);
      if (bTag == 0x0Au) {
        // Collection
        uint32_t fullU = (localUsageCount > 0u) ? localUsages[0] : (g.usagePage << 16);
        uint32_t up    = fullU >> 16;
        uint32_t u     = fullU & 0xFFFFu;
        if (collDepth < 16u) {
          collUsagePage[collDepth] = up;
          collUsage[collDepth]     = u;
        }
        if (collDepth == 0u) {
          inPtpTopColl    = (up == 0x0Du) && (u == 0x05u);
          inConfigTopColl = (up == 0x0Du) && (u == 0x0Eu);
          activeContactIdx = -1;
        } else if (inPtpTopColl && (up == 0x0Du) && (u == 0x22u)) {
          if (out->contactSlots < kMaxPtpContacts) {
            activeContactIdx = static_cast<int> (out->contactSlots++);
          } else {
            activeContactIdx = -1;
          }
        }
        collDepth++;
      } else if (bTag == 0x0Cu) {
        // End Collection
        if (collDepth > 0u) {
          collDepth--;
          if (collDepth == 0u) {
            if ((inPtpTopColl || inConfigTopColl) && (out->stripCount < kMaxPtpStripRanges)) {
              out->stripStart[out->stripCount] = topPreludeStart;
              out->stripEnd[out->stripCount]   = pos + itemLen;
              out->stripCount++;
            }
            inPtpTopColl     = false;
            inConfigTopColl  = false;
            activeContactIdx = -1;
            topPreludeActive = false;
          } else if (inPtpTopColl && (collUsagePage[collDepth] == 0x0Du) && (collUsage[collDepth] == 0x22u)) {
            activeContactIdx = -1;
          }
        }
      } else if ((bTag == 0x08u) || (bTag == 0x0Bu)) {
        // Input (0x08) or Feature (0x0B)
        bool     isConst = ((mainVal & 0x01u) != 0u);
        uint32_t rid     = g.reportId & 0xFFu;
        uint32_t *bitCur = (bTag == 0x08u) ? &inputBitOff[rid] : &featureBitOff[rid];

        if ((bTag == 0x08u) && inPtpTopColl && !isConst) {
          if (out->inputReportId == 0u) {
            out->inputReportId = static_cast<uint8_t> (rid);
          }
          if (rid == out->inputReportId) {
            for (uint32_t k = 0u; k < g.reportCount; k++) {
              uint32_t fullU = resolveUsage (k);
              uint32_t up    = fullU >> 16;
              uint32_t u     = fullU & 0xFFFFu;
              uint32_t bOff  = *bitCur + (k * g.reportSize);
              if (activeContactIdx >= 0) {
                PtpContactLayout &cl = out->contacts[activeContactIdx];
                if ((up == 0x0Du) && (u == 0x47u)) {
                  recordField (cl.confidence, bOff);
                } else if ((up == 0x0Du) && (u == 0x42u)) {
                  recordField (cl.tipSwitch, bOff);
                } else if ((up == 0x0Du) && (u == 0x51u)) {
                  recordField (cl.contactId, bOff);
                } else if ((up == 0x01u) && (u == 0x30u)) {
                  recordField (cl.x, bOff);
                } else if ((up == 0x01u) && (u == 0x31u)) {
                  recordField (cl.y, bOff);
                }
              } else {
                if ((up == 0x0Du) && (u == 0x54u)) {
                  recordField (out->contactCount, bOff);
                } else if ((up == 0x09u) && (u == 0x01u)) {
                  recordField (out->button1, bOff);
                }
              }
            }
          }
        } else if ((bTag == 0x0Bu) && (inConfigTopColl || inPtpTopColl) && !isConst) {
          for (uint32_t k = 0u; k < g.reportCount; k++) {
            uint32_t fullU = resolveUsage (k);
            uint32_t up    = fullU >> 16;
            uint32_t u     = fullU & 0xFFFFu;
            uint32_t bOff  = *bitCur + (k * g.reportSize);
            if ((up == 0x0Du) && (u == 0x52u)) {
              out->hasInputMode      = true;
              out->inputModeReportId = static_cast<uint8_t> (rid);
            } else if ((up == 0x0Du) && (u == 0x57u)) {
              out->hasSwitchReport  = true;
              out->switchReportId   = static_cast<uint8_t> (rid);
              out->surfaceSwitchBit = static_cast<uint8_t> (bOff & 7u);
            } else if ((up == 0x0Du) && (u == 0x58u)) {
              out->hasSwitchReport = true;
              out->switchReportId  = static_cast<uint8_t> (rid);
              out->buttonSwitchBit = static_cast<uint8_t> (bOff & 7u);
            }
          }
        }

        *bitCur += g.reportSize * g.reportCount;
      }

      // Main items always clear local item state
      localUsageCount = 0u;
      hasUsageRange   = false;
      usageMin        = 0u;
      usageMax        = 0u;
    }

    pos += itemLen;
  }

  if ((out->inputReportId != 0u) && (out->contactSlots > 0u) && out->contacts[0].x.present &&
      out->contacts[0].y.present && out->contacts[0].tipSwitch.present) {
    uint32_t bits            = inputBitOff[out->inputReportId];
    out->minInputReportBytes = 1u + ((bits + 7u) / 8u);
    out->valid               = true;
  }
  return out->valid;
}

// Strips raw PTP Digitizer/Configuration collections from a HID Report Descriptor
// and appends a standard Relative Pointer + Vertical Wheel + Horizontal AC Pan
// collection reusing ptp.inputReportId (8-byte input report).
static inline bool
RewritePtpToPointerDescriptor (const uint8_t *in, size_t inLen, const PtpDescriptorInfo &ptp, uint8_t *out,
                               size_t outCap, size_t *outLen)
{
  if ((in == nullptr) || (out == nullptr) || (outLen == nullptr) || !ptp.valid) {
    return false;
  }

  const uint8_t pointerColl[] = {
    0x05u, 0x01u,                   // Usage Page (Generic Desktop)
    0x09u, 0x02u,                   // Usage (Mouse)
    0xA1u, 0x01u,                   // Collection (Application)
    0x85u, ptp.inputReportId,       //   Report ID (ptp.inputReportId)
    0x09u, 0x01u,                   //   Usage (Pointer)
    0xA1u, 0x00u,                   //   Collection (Physical)
    0x05u, 0x09u,                   //     Usage Page (Button)
    0x19u, 0x01u,                   //     Usage Min (1)
    0x29u, 0x03u,                   //     Usage Max (3)
    0x15u, 0x00u,                   //     Logical Min (0)
    0x25u, 0x01u,                   //     Logical Max (1)
    0x75u, 0x01u,                   //     Report Size (1)
    0x95u, 0x03u,                   //     Report Count (3)
    0x81u, 0x02u,                   //     Input (Data, Var, Abs)
    0x95u, 0x05u,                   //     Report Count (5)
    0x81u, 0x03u,                   //     Input (Const, Var, Abs)
    0x05u, 0x01u,                   //     Usage Page (Generic Desktop)
    0x09u, 0x30u,                   //     Usage (X)
    0x09u, 0x31u,                   //     Usage (Y)
    0x16u, 0x01u, 0x80u,            //     Logical Min (-32767)
    0x26u, 0xFFu, 0x7Fu,            //     Logical Max (32767)
    0x75u, 0x10u,                   //     Report Size (16)
    0x95u, 0x02u,                   //     Report Count (2)
    0x81u, 0x06u,                   //     Input (Data, Var, Rel)
    0x09u, 0x38u,                   //     Usage (Wheel)
    0x15u, 0x81u,                   //     Logical Min (-127)
    0x25u, 0x7Fu,                   //     Logical Max (127)
    0x75u, 0x08u,                   //     Report Size (8)
    0x95u, 0x01u,                   //     Report Count (1)
    0x81u, 0x06u,                   //     Input (Data, Var, Rel)
    0x05u, 0x0Cu,                   //     Usage Page (Consumer)
    0x0Au, 0x38u, 0x02u,            //     Usage (AC Pan)
    0x75u, 0x08u,                   //     Report Size (8)
    0x95u, 0x01u,                   //     Report Count (1)
    0x81u, 0x06u,                   //     Input (Data, Var, Rel)
    0xC0u,                          //   End Collection
    0xC0u,                          // End Collection
  };

  size_t dst = 0u;
  for (size_t i = 0u; i < inLen; i++) {
    bool skip = false;
    for (uint32_t r = 0u; r < ptp.stripCount; r++) {
      if ((i >= ptp.stripStart[r]) && (i < ptp.stripEnd[r])) {
        skip = true;
        break;
      }
    }
    if (skip) {
      continue;
    }
    if (dst >= outCap) {
      return false;
    }
    out[dst++] = in[i];
  }

  if ((dst + sizeof (pointerColl)) > outCap) {
    return false;
  }
  for (size_t k = 0u; k < sizeof (pointerColl); k++) {
    out[dst++] = pointerColl[k];
  }
  *outLen = dst;
  return true;
}

class PtpPointerTranslator {
public:
  struct ContactSample {
    uint8_t id     = 0u;
    int32_t x      = 0;
    int32_t y      = 0;
    bool    active = false;
  };

  void Reset ()
  {
    mPrevCount      = 0u;
    mFrameCount     = 0u;
    mFrameExpected  = 0u;
    mRemX           = 0;
    mRemY           = 0;
    mScrollAccX     = 0;
    mScrollAccY     = 0;
    mPrevPhysBtn    = false;
    mLockedBtnMask  = 0u;
    mTapActive      = false;
    mTapStartNs     = 0ULL;
    mTapMaxFingers  = 0u;
    mTapMoveSum     = 0;
  }

  // Processes one raw PTP Input report (starting with Report ID byte) and outputs
  // 0, 1, or 2 synthesized 8-byte pointer reports in outReports.
  uint32_t ProcessReport (const PtpDescriptorInfo &ptp, const uint8_t *raw, size_t rawLen, uint64_t nowNs,
                          uint8_t outReports[2][kSynthPointerReportBytes])
  {
    if (!ptp.valid || (raw == nullptr) || (rawLen < 2u) || (raw[0] != ptp.inputReportId)) {
      return 0u;
    }
    const uint8_t *payload    = raw + 1u;
    size_t         payloadLen = rawLen - 1u;

    uint32_t pktContactCnt =
      ptp.contactCount.present ? ExtractBitFieldU32 (payload, payloadLen, ptp.contactCount.bitOff, ptp.contactCount.bitSize)
                               : 0u;
    bool physBtn =
      ptp.button1.present ? (ExtractBitFieldU32 (payload, payloadLen, ptp.button1.bitOff, ptp.button1.bitSize) != 0u)
                          : false;

    if (pktContactCnt > 0u) {
      mFrameCount    = 0u;
      mFrameExpected = pktContactCnt;
      mFrameBtn      = physBtn;
    } else if (mFrameExpected == 0u) {
      // Zero-contact release or button-only report
      mFrameCount    = 0u;
      mFrameExpected = 0u;
      mFrameBtn      = physBtn;
    } else {
      mFrameBtn = mFrameBtn || physBtn;
    }

    for (uint32_t s = 0u; s < ptp.contactSlots; s++) {
      const PtpContactLayout &cl = ptp.contacts[s];
      if (!cl.tipSwitch.present || !cl.x.present || !cl.y.present) {
        continue;
      }
      bool tip = (ExtractBitFieldU32 (payload, payloadLen, cl.tipSwitch.bitOff, cl.tipSwitch.bitSize) != 0u);
      bool conf =
        cl.confidence.present ? (ExtractBitFieldU32 (payload, payloadLen, cl.confidence.bitOff, cl.confidence.bitSize) != 0u)
                              : true;
      if (!tip || !conf) {
        continue;
      }
      if (mFrameCount < kMaxPtpContacts) {
        ContactSample &cs = mFrameContacts[mFrameCount++];
        cs.id     = cl.contactId.present
                      ? static_cast<uint8_t> (ExtractBitFieldU32 (payload, payloadLen, cl.contactId.bitOff, cl.contactId.bitSize))
                      : static_cast<uint8_t> (s);
        cs.x      = static_cast<int32_t> (ExtractBitFieldU32 (payload, payloadLen, cl.x.bitOff, cl.x.bitSize));
        cs.y      = static_cast<int32_t> (ExtractBitFieldU32 (payload, payloadLen, cl.y.bitOff, cl.y.bitSize));
        cs.active = true;
      }
    }

    if ((mFrameExpected > 0u) && (mFrameCount < mFrameExpected) && (pktContactCnt > ptp.contactSlots)) {
      // Multi-packet frame still waiting for remaining contacts
      return 0u;
    }

    uint32_t curCount = mFrameCount;
    bool     curBtn   = mFrameBtn;
    mFrameExpected    = 0u;
    mFrameCount       = 0u;

    int32_t xSpan = ptp.contacts[0].x.logMax - ptp.contacts[0].x.logMin;
    int32_t ySpan = ptp.contacts[0].y.logMax - ptp.contacts[0].y.logMin;
    if (xSpan <= 0) xSpan = 1000;
    if (ySpan <= 0) ySpan = 1000;

    // Aspect-ratio-aware scale: ~1100 pointer counts across full pad width.
    int32_t scaleNumX = 1100;
    int32_t scaleDenX = xSpan;
    int32_t physX     = ptp.contacts[0].x.physMax - ptp.contacts[0].x.physMin;
    int32_t physY     = ptp.contacts[0].y.physMax - ptp.contacts[0].y.physMin;
    int32_t scaleNumY = ((physX > 0) && (physY > 0)) ? ((scaleNumX * physY) / physX) : ((scaleNumX * ySpan) / xSpan);
    if (scaleNumY <= 0) scaleNumY = scaleNumX;
    int32_t scaleDenY = ySpan;

    int32_t dxOut    = 0;
    int32_t dyOut    = 0;
    int8_t  vWheel   = 0;
    int8_t  hPan     = 0;
    uint8_t tapPulse = 0u;

    // Physical clickpad button logic (lock left vs right while held down)
    if (curBtn && !mPrevPhysBtn) {
      bool rightClick = (curCount >= 2u);
      if ((curCount == 1u) && (mFrameContacts[0].x > (ptp.contacts[0].x.logMin + (xSpan * 7) / 10)) &&
          (mFrameContacts[0].y > (ptp.contacts[0].y.logMin + (ySpan * 3) / 4))) {
        rightClick = true;
      }
      mLockedBtnMask = rightClick ? 0x02u : 0x01u;
      mTapActive     = false;
    } else if (!curBtn) {
      mLockedBtnMask = 0u;
    }
    mPrevPhysBtn = curBtn;

    // Tap-to-click state tracking (only when physical button is not held)
    if (curCount > 0u) {
      if ((mPrevCount == 0u) && !curBtn) {
        mTapActive     = true;
        mTapStartNs    = nowNs;
        mTapMaxFingers = curCount;
        mTapMoveSum    = 0;
      } else if (mTapActive) {
        if (curCount > mTapMaxFingers) {
          mTapMaxFingers = curCount;
        }
        if (curCount > 2u) {
          mTapActive = false;
        }
      }
    } else if (mPrevCount > 0u) {
      if (mTapActive && (mTapMoveSum < 35) && (nowNs >= mTapStartNs) && ((nowNs - mTapStartNs) <= 220000000ULL)) {
        tapPulse = (mTapMaxFingers >= 2u) ? 0x02u : 0x01u;
      }
      mTapActive  = false;
      mRemX       = 0;
      mRemY       = 0;
      mScrollAccX = 0;
      mScrollAccY = 0;
    }

    auto findPrev = [&] (uint8_t id) -> const ContactSample * {
      for (uint32_t i = 0u; i < mPrevCount; i++) {
        if (mPrevContacts[i].id == id) {
          return &mPrevContacts[i];
        }
      }
      return nullptr;
    };

    if ((curCount == 1u) && (mPrevCount == 1u)) {
      const ContactSample *prev = findPrev (mFrameContacts[0].id);
      if (prev != nullptr) {
        int32_t rawDx = mFrameContacts[0].x - prev->x;
        int32_t rawDy = mFrameContacts[0].y - prev->y;
        if ((rawDx > -(xSpan / 4)) && (rawDx < (xSpan / 4)) && (rawDy > -(ySpan / 4)) && (rawDy < (ySpan / 4))) {
          int32_t absDx = (rawDx < 0) ? -rawDx : rawDx;
          int32_t absDy = (rawDy < 0) ? -rawDy : rawDy;
          mTapMoveSum += absDx + absDy;

          int32_t accX = (rawDx * scaleNumX) + mRemX;
          dxOut        = accX / scaleDenX;
          mRemX        = accX - (dxOut * scaleDenX);

          int32_t accY = (rawDy * scaleNumY) + mRemY;
          dyOut        = accY / scaleDenY;
          mRemY        = accY - (dyOut * scaleDenY);
        }
      }
      mScrollAccX = 0;
      mScrollAccY = 0;
    } else if ((curCount == 2u) && (mPrevCount == 2u) && !curBtn) {
      int32_t sumDx   = 0;
      int32_t sumDy   = 0;
      uint32_t matched = 0u;
      for (uint32_t i = 0u; i < 2u; i++) {
        const ContactSample *prev = findPrev (mFrameContacts[i].id);
        if (prev != nullptr) {
          sumDx += (mFrameContacts[i].x - prev->x);
          sumDy += (mFrameContacts[i].y - prev->y);
          matched++;
        }
      }
      if (matched == 2u) {
        int32_t avgDx = sumDx / 2;
        int32_t avgDy = sumDy / 2;
        int32_t absDx = (avgDx < 0) ? -avgDx : avgDx;
        int32_t absDy = (avgDy < 0) ? -avgDy : avgDy;
        mTapMoveSum += absDx + absDy;

        int32_t stepY = ySpan / 45;
        if (stepY < 8) stepY = 8;
        int32_t stepX = xSpan / 45;
        if (stepX < 8) stepX = 8;

        mScrollAccY += avgDy;
        while (mScrollAccY >= stepY) {
          if (vWheel > -127) vWheel--;
          mScrollAccY -= stepY;
        }
        while (mScrollAccY <= -stepY) {
          if (vWheel < 127) vWheel++;
          mScrollAccY += stepY;
        }

        mScrollAccX += avgDx;
        while (mScrollAccX >= stepX) {
          if (hPan < 127) hPan++;
          mScrollAccX -= stepX;
        }
        while (mScrollAccX <= -stepX) {
          if (hPan > -127) hPan--;
          mScrollAccX += stepX;
        }
      }
    } else if ((curCount == 2u) && (mPrevCount == 2u) && curBtn) {
      // Click-and-drag with thumb resting on button + second finger dragging
      int32_t bestMag = -1;
      int32_t rawDx   = 0;
      int32_t rawDy   = 0;
      for (uint32_t i = 0u; i < 2u; i++) {
        const ContactSample *prev = findPrev (mFrameContacts[i].id);
        if (prev != nullptr) {
          int32_t dx  = mFrameContacts[i].x - prev->x;
          int32_t dy  = mFrameContacts[i].y - prev->y;
          int32_t mag = ((dx < 0) ? -dx : dx) + ((dy < 0) ? -dy : dy);
          if (mag > bestMag) {
            bestMag = mag;
            rawDx   = dx;
            rawDy   = dy;
          }
        }
      }
      if ((bestMag > 0) && (rawDx > -(xSpan / 4)) && (rawDx < (xSpan / 4)) && (rawDy > -(ySpan / 4)) &&
          (rawDy < (ySpan / 4))) {
        int32_t accX = (rawDx * scaleNumX) + mRemX;
        dxOut        = accX / scaleDenX;
        mRemX        = accX - (dxOut * scaleDenX);
        int32_t accY = (rawDy * scaleNumY) + mRemY;
        dyOut        = accY / scaleDenY;
        mRemY        = accY - (dyOut * scaleDenY);
      }
    }

    // Save current contacts for next frame
    mPrevCount = curCount;
    for (uint32_t i = 0u; i < curCount; i++) {
      mPrevContacts[i] = mFrameContacts[i];
    }

    auto packReport = [&] (uint8_t dst[kSynthPointerReportBytes], uint8_t btn, int32_t dx, int32_t dy, int8_t vw,
                           int8_t hp) {
      if (dx < -32767) dx = -32767;
      if (dx > 32767) dx = 32767;
      if (dy < -32767) dy = -32767;
      if (dy > 32767) dy = 32767;
      int16_t sx = static_cast<int16_t> (dx);
      int16_t sy = static_cast<int16_t> (dy);
      dst[0]     = ptp.inputReportId;
      dst[1]     = btn;
      dst[2]     = static_cast<uint8_t> (static_cast<uint16_t> (sx) & 0xFFu);
      dst[3]     = static_cast<uint8_t> ((static_cast<uint16_t> (sx) >> 8) & 0xFFu);
      dst[4]     = static_cast<uint8_t> (static_cast<uint16_t> (sy) & 0xFFu);
      dst[5]     = static_cast<uint8_t> ((static_cast<uint16_t> (sy) >> 8) & 0xFFu);
      dst[6]     = static_cast<uint8_t> (vw);
      dst[7]     = static_cast<uint8_t> (hp);
    };

    if (tapPulse != 0u) {
      packReport (outReports[0], tapPulse, 0, 0, 0, 0);
      packReport (outReports[1], 0u, 0, 0, 0, 0);
      return 2u;
    }

    packReport (outReports[0], mLockedBtnMask, dxOut, dyOut, vWheel, hPan);
    return 1u;
  }

private:
  ContactSample mPrevContacts[kMaxPtpContacts];
  uint32_t      mPrevCount     = 0u;
  ContactSample mFrameContacts[kMaxPtpContacts];
  uint32_t      mFrameCount    = 0u;
  uint32_t      mFrameExpected = 0u;
  bool          mFrameBtn      = false;
  int32_t       mRemX          = 0;
  int32_t       mRemY          = 0;
  int32_t       mScrollAccX    = 0;
  int32_t       mScrollAccY    = 0;
  bool          mPrevPhysBtn   = false;
  uint8_t       mLockedBtnMask = 0u;
  bool          mTapActive     = false;
  uint64_t      mTapStartNs    = 0ULL;
  uint32_t      mTapMaxFingers = 0u;
  int32_t       mTapMoveSum    = 0;
};

} // namespace ac_usbhid
