/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <cassert>
#include <cstdio>
#include <cstring>

#include "AcUsbHidQuirksCore.hpp"

using namespace ac_usbhid;

static void
TestBootArgParsing ()
{
  QuirkRule rules[8] = {};
  size_t    n        = ParseQuirkBootArg ("cafe:babe:0x1f,0x1111:0x2222:0x4:0x5f,bad:entry,0000:1234:0", rules, 8);
  assert (n == 2u);

  assert (rules[0].vendorId == 0xCAFEu);
  assert (rules[0].productId == 0xBABEu);
  assert (rules[0].interfaceMask == kInterfaceMaskAll);
  assert (rules[0].quirks == 0x1Fu);

  assert (rules[1].vendorId == 0x1111u);
  assert (rules[1].productId == 0x2222u);
  assert (rules[1].interfaceMask == 0x04u);
  assert (rules[1].quirks == 0x5Fu);

  assert (LookupDeviceQuirks (rules, n, 0xCAFEu, 0xBABEu) == 0x1Fu);
  assert (LookupDeviceQuirks (rules, n, 0x1111u, 0x2222u) == 0x5Fu);
  assert (LookupDeviceQuirks (rules, n, 0x9999u, 0x8888u) == 0u);

  assert (LookupInterfaceQuirks (rules, n, 0x1111u, 0x2222u, 0u) == 0u);
  assert (LookupInterfaceQuirks (rules, n, 0x1111u, 0x2222u, 2u) == 0x5Fu);
  assert (LookupInterfaceQuirks (rules, n, 0xCAFEu, 0xBABEu, 7u) == 0x1Fu);
}

static void
TestDtRuleParsing ()
{
  // Synthetic packed little-endian u32[4] tuples: {vid, pid, ifmask, flags}
  const uint8_t blob[] = {
    0xEF, 0xBE, 0x00, 0x00, // vid = 0xBEEF
    0xAD, 0xDE, 0x00, 0x00, // pid = 0xDEAD
    0x00, 0x00, 0x00, 0x00, // ifmask = 0 -> all interfaces
    0x03, 0x00, 0x00, 0x00, // flags = 0x03
    0xEF, 0xBE, 0x00, 0x00, // vid = 0xBEEF
    0xAD, 0xDE, 0x00, 0x00, // pid = 0xDEAD
    0x04, 0x00, 0x00, 0x00, // ifmask = bit 2 (if 2)
    0x1C, 0x00, 0x00, 0x00, // flags = 0x1C
  };

  QuirkRule rules[4] = {};
  size_t    n        = ParseQuirkDtBytes (blob, sizeof (blob), rules, 4);
  assert (n == 2u);

  assert (LookupDeviceQuirks (rules, n, 0xBEEFu, 0xDEADu) == 0x1Fu);
  assert (LookupInterfaceQuirks (rules, n, 0xBEEFu, 0xDEADu, 0u) == 0x03u);
  assert (LookupInterfaceQuirks (rules, n, 0xBEEFu, 0xDEADu, 2u) == 0x1Fu);
}

static void
TestPatchSignedLogicalMax ()
{
  // Synthetic keyboard HID Report Descriptor containing:
  // 1) A valid 15 00 25 01 (Logical Min 0, Logical Max 1) - must NOT change
  // 2) A malformed 15 00 25 FF (Logical Min 0, Logical Max -1) - MUST patch to 15 00 26 FF 00
  // 3) A legitimate signed axis 15 81 25 FF (Logical Min -127, Logical Max -1) - must NOT change
  // 4) A long item containing 25 FF in its payload - must NOT change
  const uint8_t inDesc[] = {
    0x05, 0x01,                   // Usage Page (Generic Desktop)
    0x09, 0x06,                   // Usage (Keyboard)
    0xA1, 0x01,                   // Collection (Application)
    0x85, 0x02,                   // Report ID (2)
    0x15, 0x00, 0x25, 0x01,       // Logical Min (0), Logical Max (1)
    0x75, 0x01, 0x95, 0x08,       // Report Size (1), Report Count (8)
    0x81, 0x02,                   // Input (Data, Var, Abs)
    0x95, 0x06, 0x75, 0x08,       // Report Count (6), Report Size (8)
    0x15, 0x00, 0x25, 0xFF,       // Logical Min (0), MALFORMED Logical Max (-1) -> patch!
    0x05, 0x07, 0x19, 0x00,       // Usage Page (Keyboard), Usage Min (0)
    0x29, 0xFF, 0x81, 0x00,       // Usage Max (255), Input (Data, Array)
    0x15, 0x81, 0x25, 0xFF,       // Signed Logical Min (-127), Logical Max (-1) -> untouched!
    0xFE, 0x02, 0x99, 0x25, 0xFF, // Long item with 0x25 0xFF payload -> untouched!
    0xC0,                         // End Collection
  };

  const uint8_t expected[] = {
    0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x02, 0x15, 0x00, 0x25, 0x01, 0x75, 0x01, 0x95,
    0x08, 0x81, 0x02, 0x95, 0x06, 0x75, 0x08, 0x15, 0x00, 0x26, 0xFF, 0x00, 0x05, 0x07, 0x19,
    0x00, 0x29, 0xFF, 0x81, 0x00, 0x15, 0x81, 0x25, 0xFF, 0xFE, 0x02, 0x99, 0x25, 0xFF, 0xC0,
  };

  uint8_t  outBuf[128] = {};
  size_t   outLen      = 0u;
  uint32_t patchCount  = 0u;

  bool ok = PatchSignedLogicalMax (inDesc, sizeof (inDesc), outBuf, sizeof (outBuf), &outLen, &patchCount);
  assert (ok);
  assert (patchCount == 1u);
  assert (outLen == sizeof (expected));
  assert (std::memcmp (outBuf, expected, sizeof (expected)) == 0);
}

static void
TestPtpToPointer ()
{
  // Synthetic composite HID descriptor: Keyboard (ID=1) + 2-slot PTP Touchpad (ID=4) + Config (ID=5,6)
  const uint8_t synthDesc[] = {
    // Keyboard collection (ID 1)
    0x05, 0x01, 0x09, 0x06, 0xA1, 0x01, 0x85, 0x01, 0x05, 0x07, 0x19, 0xE0, 0x29, 0xE7, 0x15, 0x00, 0x25, 0x01, 0x75,
    0x01, 0x95, 0x08, 0x81, 0x02, 0xC0,
    // PTP Touchpad collection (0x0D:0x05, ID 4)
    0x05, 0x0D, 0x09, 0x05, 0xA1, 0x01, 0x85, 0x04,
    // Contact 0 (Finger 0x0D:0x22)
    0x05, 0x0D, 0x09, 0x22, 0xA1, 0x02, 0x15, 0x00, 0x25, 0x01, 0x09, 0x47, 0x09, 0x42, 0x95, 0x02, 0x75, 0x01, 0x81,
    0x02, 0x95, 0x01, 0x75, 0x04, 0x25, 0x08, 0x09, 0x51, 0x81, 0x02, 0x75, 0x01, 0x95, 0x02, 0x81, 0x03, 0x05, 0x01,
    0x26, 0xE8, 0x03, 0x75, 0x10, 0x09, 0x30, 0x35, 0x00, 0x46, 0x64, 0x00, 0x95, 0x01, 0x81, 0x02, 0x26, 0xF4, 0x01,
    0x46, 0x32, 0x00, 0x09, 0x31, 0x81, 0x02, 0xC0,
    // Contact 1 (Finger 0x0D:0x22)
    0x05, 0x0D, 0x09, 0x22, 0xA1, 0x02, 0x15, 0x00, 0x25, 0x01, 0x09, 0x47, 0x09, 0x42, 0x95, 0x02, 0x75, 0x01, 0x81,
    0x02, 0x95, 0x01, 0x75, 0x04, 0x25, 0x08, 0x09, 0x51, 0x81, 0x02, 0x75, 0x01, 0x95, 0x02, 0x81, 0x03, 0x05, 0x01,
    0x26, 0xE8, 0x03, 0x75, 0x10, 0x09, 0x30, 0x35, 0x00, 0x46, 0x64, 0x00, 0x95, 0x01, 0x81, 0x02, 0x26, 0xF4, 0x01,
    0x46, 0x32, 0x00, 0x09, 0x31, 0x81, 0x02, 0xC0,
    // ContactCount (0x54, 8b) + Button1 (0x09:0x01, 1b + 7b pad)
    0x05, 0x0D, 0x09, 0x54, 0x25, 0x7F, 0x95, 0x01, 0x75, 0x08, 0x81, 0x02, 0x05, 0x09, 0x09, 0x01, 0x25, 0x01, 0x75,
    0x01, 0x95, 0x01, 0x81, 0x02, 0x95, 0x07, 0x81, 0x03, 0xC0,
    // PTP Config collection (0x0D:0x0E, Feature IDs 5 & 6)
    0x05, 0x0D, 0x09, 0x0E, 0xA1, 0x01, 0x85, 0x05, 0x09, 0x22, 0xA1, 0x02, 0x09, 0x52, 0x15, 0x00, 0x25, 0x0A, 0x75,
    0x08, 0x95, 0x01, 0xB1, 0x02, 0xC0, 0x09, 0x22, 0xA1, 0x00, 0x85, 0x06, 0x09, 0x57, 0x09, 0x58, 0x75, 0x01, 0x95,
    0x02, 0x25, 0x01, 0xB1, 0x02, 0x95, 0x06, 0xB1, 0x03, 0xC0, 0xC0,
  };

  PtpDescriptorInfo ptp = {};
  assert (ParsePtpDescriptor (synthDesc, sizeof (synthDesc), &ptp));
  assert (ptp.valid);
  assert (ptp.inputReportId == 4u);
  assert (ptp.contactSlots == 2u);
  assert (ptp.contacts[0].x.logMax == 1000);
  assert (ptp.contacts[0].y.logMax == 500);
  assert (ptp.contacts[0].x.bitOff == 8u);
  assert (ptp.contacts[0].y.bitOff == 24u);
  assert (ptp.contacts[1].x.bitOff == 48u);
  assert (ptp.contactCount.present && ptp.contactCount.bitOff == 80u);
  assert (ptp.button1.present && ptp.button1.bitOff == 88u);
  assert (ptp.hasInputMode && ptp.inputModeReportId == 5u);
  assert (ptp.hasSwitchReport && ptp.switchReportId == 6u);
  assert (ptp.surfaceSwitchBit == 0u && ptp.buttonSwitchBit == 1u);
  assert (ptp.stripCount == 2u);

  uint8_t rewritten[256] = {};
  size_t  rewrittenLen   = 0u;
  assert (RewritePtpToPointerDescriptor (synthDesc, sizeof (synthDesc), ptp, rewritten, sizeof (rewritten), &rewrittenLen));
  // Rewritten descriptor should have stripped PTP collections (leaving only Keyboard + Pointer)
  PtpDescriptorInfo recheck = {};
  assert (!ParsePtpDescriptor (rewritten, rewrittenLen, &recheck));
  assert (rewrittenLen > 25u);

  // Test 1-finger move + 2-finger scroll + 1-finger tap-to-click
  PtpPointerTranslator tr;
  tr.Reset ();
  uint8_t out[2][kSynthPointerReportBytes] = {};

  auto makePkt = [] (uint8_t pkt[13], bool c0, uint8_t id0, uint16_t x0, uint16_t y0, bool c1, uint8_t id1,
                     uint16_t x1, uint16_t y1, uint8_t cnt, bool btn) {
    std::memset (pkt, 0, 13u);
    pkt[0] = 4u;
    if (c0) {
      pkt[1] = static_cast<uint8_t> (0x03u | ((id0 & 0x0Fu) << 2));
      pkt[2] = static_cast<uint8_t> (x0 & 0xFFu);
      pkt[3] = static_cast<uint8_t> (x0 >> 8);
      pkt[4] = static_cast<uint8_t> (y0 & 0xFFu);
      pkt[5] = static_cast<uint8_t> (y0 >> 8);
    }
    if (c1) {
      pkt[6]  = static_cast<uint8_t> (0x03u | ((id1 & 0x0Fu) << 2));
      pkt[7]  = static_cast<uint8_t> (x1 & 0xFFu);
      pkt[8]  = static_cast<uint8_t> (x1 >> 8);
      pkt[9]  = static_cast<uint8_t> (y1 & 0xFFu);
      pkt[10] = static_cast<uint8_t> (y1 >> 8);
    }
    pkt[11] = cnt;
    pkt[12] = btn ? 1u : 0u;
  };

  uint8_t pkt[13];
  // Touch down at (200, 200)
  makePkt (pkt, true, 1, 200, 200, false, 0, 0, 0, 1, false);
  assert (tr.ProcessReport (ptp, pkt, sizeof (pkt), 1000000ULL, out) == 1u);
  assert (out[0][0] == 4u && out[0][1] == 0u);
  // Move to (250, 220) -> positive dx, dy
  makePkt (pkt, true, 1, 250, 220, false, 0, 0, 0, 1, false);
  assert (tr.ProcessReport (ptp, pkt, sizeof (pkt), 10000000ULL, out) == 1u);
  int16_t dx = static_cast<int16_t> (static_cast<uint16_t> (out[0][2]) | (static_cast<uint16_t> (out[0][3]) << 8));
  int16_t dy = static_cast<int16_t> (static_cast<uint16_t> (out[0][4]) | (static_cast<uint16_t> (out[0][5]) << 8));
  assert (dx > 0 && dy > 0);
  // Lift after large move -> no tap pulse
  makePkt (pkt, false, 0, 0, 0, false, 0, 0, 0, 0, false);
  assert (tr.ProcessReport (ptp, pkt, sizeof (pkt), 20000000ULL, out) == 1u);

  // Quick 1-finger tap -> 2 reports (left down + left up)
  makePkt (pkt, true, 2, 300, 300, false, 0, 0, 0, 1, false);
  assert (tr.ProcessReport (ptp, pkt, sizeof (pkt), 100000000ULL, out) == 1u);
  makePkt (pkt, false, 0, 0, 0, false, 0, 0, 0, 0, false);
  assert (tr.ProcessReport (ptp, pkt, sizeof (pkt), 150000000ULL, out) == 2u);
  assert (out[0][1] == 0x01u && out[1][1] == 0x00u);

  // 2-finger drag down -> negative vertical wheel
  makePkt (pkt, true, 1, 200, 200, true, 2, 300, 200, 2, false);
  assert (tr.ProcessReport (ptp, pkt, sizeof (pkt), 300000000ULL, out) == 1u);
  makePkt (pkt, true, 1, 200, 240, true, 2, 300, 240, 2, false);
  assert (tr.ProcessReport (ptp, pkt, sizeof (pkt), 310000000ULL, out) == 1u);
  int8_t wheel = static_cast<int8_t> (out[0][6]);
  assert (wheel < 0);
}

int
main ()
{
  TestBootArgParsing ();
  TestDtRuleParsing ();
  TestPatchSignedLogicalMax ();
  TestPtpToPointer ();
  std::printf ("AcUsbHidQuirksTest: all synthetic tests passed\n");
  return 0;
}
