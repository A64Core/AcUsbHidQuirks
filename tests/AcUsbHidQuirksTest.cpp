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
  size_t    n        = ParseQuirkBootArg ("cafe:babe:0x1f,0x1111:0x2222:0x4:0x9f,bad:entry,0000:1234:0", rules, 8);
  assert (n == 2u);

  assert (rules[0].vendorId == 0xCAFEu);
  assert (rules[0].productId == 0xBABEu);
  assert (rules[0].interfaceMask == kInterfaceMaskAll);
  assert (rules[0].quirks == 0x1Fu);

  assert (rules[1].vendorId == 0x1111u);
  assert (rules[1].productId == 0x2222u);
  assert (rules[1].interfaceMask == 0x04u);
  assert (rules[1].quirks == 0x9Fu);
  assert ((rules[1].quirks & kQuirkDelegatePtp) != 0u);

  assert (LookupDeviceQuirks (rules, n, 0xCAFEu, 0xBABEu) == 0x1Fu);
  assert (LookupDeviceQuirks (rules, n, 0x1111u, 0x2222u) == 0x9Fu);
  assert (LookupDeviceQuirks (rules, n, 0x9999u, 0x8888u) == 0u);

  assert (LookupInterfaceQuirks (rules, n, 0x1111u, 0x2222u, 0u) == 0u);
  assert (LookupInterfaceQuirks (rules, n, 0x1111u, 0x2222u, 2u) == 0x9Fu);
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
    0x9C, 0x00, 0x00, 0x00, // flags = 0x9C (includes kQuirkDelegatePtp)
  };

  QuirkRule rules[4] = {};
  size_t    n        = ParseQuirkDtBytes (blob, sizeof (blob), rules, 4);
  assert (n == 2u);

  assert (LookupDeviceQuirks (rules, n, 0xBEEFu, 0xDEADu) == 0x9Fu);
  assert (LookupInterfaceQuirks (rules, n, 0xBEEFu, 0xDEADu, 0u) == 0x03u);
  assert (LookupInterfaceQuirks (rules, n, 0xBEEFu, 0xDEADu, 2u) == 0x9Fu);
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

int
main ()
{
  TestBootArgParsing ();
  TestDtRuleParsing ();
  TestPatchSignedLogicalMax ();
  std::printf ("AcUsbHidQuirksTest: all synthetic tests passed\n");
  return 0;
}
