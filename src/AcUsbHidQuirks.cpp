/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#include <IOKit/IOLib.h>
#include <IOKit/IOLocks.h>
#include <IOKit/IORegistryEntry.h>
#include <IOKit/IOService.h>
#include <kern/clock.h>
#include <pexpert/pexpert.h>
#include <string.h>

#include "AcUsbHidQuirksCore.hpp"
#include "IOUSBHostHIDBridge.hpp"

namespace {

static constexpr const char *kBootArgName        = "ac_usbhid_quirks";
static constexpr const char *kDtNodeCompat       = "a64core,usb-hid-quirks";
static constexpr const char *kDtRulesProp        = "quirk-rules";
static constexpr const char *kRemoteWakeOverride = "kUSBRemoteWakeOverride";
static constexpr SInt32      kMatchedProbeScore  = 200000;
static constexpr size_t      kMaxBootArgLen      = 512u;
static constexpr size_t      kMaxReportDescBytes = 16384u;

static ac_usbhid::QuirkRule gRules[ac_usbhid::kMaxQuirkRules];
static size_t               gRuleCount  = 0u;
static bool                 gRulesReady = false;

static bool
ReadPropU32 (IOService *provider, const char *name, uint32_t &outVal)
{
  if (provider == nullptr) {
    return false;
  }
  OSObject *obj = provider->getProperty (name);
  if (obj == nullptr) {
    return false;
  }
  if (OSNumber *num = OSDynamicCast (OSNumber, obj)) {
    outVal = num->unsigned32BitValue ();
    return true;
  }
  if (OSData *data = OSDynamicCast (OSData, obj)) {
    if (data->getLength () >= 4u) {
      outVal = ac_usbhid::ReadLe32 (static_cast<const uint8_t *> (data->getBytesNoCopy ()));
      return true;
    }
  }
  return false;
}

static void
LoadDtQuirkRules ()
{
  if (gRuleCount >= ac_usbhid::kMaxQuirkRules) {
    return;
  }

  OSDictionary *match = IOService::nameMatching (kDtNodeCompat);
  if (match == nullptr) {
    return;
  }

  OSIterator *iter = IOService::getMatchingServices (match);
  match->release ();
  if (iter == nullptr) {
    return;
  }

  while (OSObject *obj = iter->getNextObject ()) {
    IOService *svc = OSDynamicCast (IOService, obj);
    if (svc == nullptr) {
      continue;
    }
    OSData *data = OSDynamicCast (OSData, svc->getProperty (kDtRulesProp));
    if (data == nullptr) {
      continue;
    }
    size_t added =
      ac_usbhid::ParseQuirkDtBytes (static_cast<const uint8_t *> (data->getBytesNoCopy ()), data->getLength (),
                                    gRules + gRuleCount, ac_usbhid::kMaxQuirkRules - gRuleCount);
    gRuleCount += added;
    if (gRuleCount >= ac_usbhid::kMaxQuirkRules) {
      break;
    }
  }
  iter->release ();
}

static void
LoadQuirkRulesOnce ()
{
  if (gRulesReady) {
    return;
  }
  gRulesReady = true;
  gRuleCount  = 0u;

  LoadDtQuirkRules ();

  char bootArgBuf[kMaxBootArgLen] = {};
  if (PE_parse_boot_arg_str (kBootArgName, bootArgBuf, static_cast<int> (sizeof (bootArgBuf)))) {
    size_t added =
      ac_usbhid::ParseQuirkBootArg (bootArgBuf, gRules + gRuleCount, ac_usbhid::kMaxQuirkRules - gRuleCount);
    gRuleCount += added;
  }

  if (gRuleCount > 0u) {
    IOLog ("AcUsbHidQuirks: loaded %u rule(s)\n", static_cast<unsigned> (gRuleCount));
    for (size_t i = 0u; i < gRuleCount; i++) {
      IOLog ("AcUsbHidQuirks: rule[%u] vid=0x%04x pid=0x%04x ifmask=0x%08x quirks=0x%08x\n", static_cast<unsigned> (i),
             gRules[i].vendorId, gRules[i].productId, gRules[i].interfaceMask, gRules[i].quirks);
    }
  }
}

} // namespace

// Device-level probe helper: injects kUSBRemoteWakeOverride = false on matching
// IOUSBHostDevice nodes before AppleUSBHostCompositeDevice calls setConfiguration(),
// then returns nullptr so normal composite device matching proceeds untouched.
class AcUsbHidDeviceQuirks : public IOService {
OSDeclareDefaultStructors (AcUsbHidDeviceQuirks)

  public : virtual IOService *probe (IOService *provider, SInt32 *score) override;
};

OSDefineMetaClassAndStructors (AcUsbHidDeviceQuirks, IOService)

  IOService *AcUsbHidDeviceQuirks::probe (IOService *provider, SInt32 *score)
{
  LoadQuirkRulesOnce ();

  uint32_t vid = 0u;
  uint32_t pid = 0u;
  if (!ReadPropU32 (provider, "idVendor", vid) || !ReadPropU32 (provider, "idProduct", pid)) {
    return nullptr;
  }

  uint32_t quirks =
    ac_usbhid::LookupDeviceQuirks (gRules, gRuleCount, static_cast<uint16_t> (vid), static_cast<uint16_t> (pid));
  if ((quirks & ac_usbhid::kQuirkNoRemoteWake) != 0u) {
    provider->setProperty (kRemoteWakeOverride, kOSBooleanFalse);
    IOLog ("AcUsbHidQuirks: disabled RemoteWake on USB device %04x:%04x\n", vid, pid);
  }

  // Always decline ownership so AppleUSBHostCompositeDevice matches normally.
  return nullptr;
}

// Interface-level IOUSBHostHIDDevice subclass: binds only to USB HID interfaces
// with active interface quirks; declines all other HID interfaces cleanly.
class AcUsbHidQuirks : public IOUSBHostHIDDevice {
OSDeclareDefaultStructors (AcUsbHidQuirks)

  private : uint32_t mQuirks = 0u;
  uint16_t                          mVid            = 0u;
  uint16_t                          mPid            = 0u;
  uint8_t                           mIfNum          = 0u;
  bool                              mInStart        = false;
  mutable ac_usbhid::PtpDescriptorInfo mPtpInfo     = {};
  ac_usbhid::PtpPointerTranslator   mPtpTranslator  = {};
  IOBufferMemoryDescriptor         *mSynthReportBuf = nullptr;
  uint32_t                          mPtpLogCount    = 0u;
  uint32_t                          mOtherLogCount  = 0u;

  bool resolveQuirks (IOService *provider);
  void activatePtpMode ();

protected:
  virtual IOReturn setProtocol (uint16_t protocol) override;

public:
  virtual IOService *probe (IOService *provider, SInt32 *score) override;
  virtual bool       start (IOService *provider) override;
  virtual void       stop (IOService *provider) override;
  virtual void       free () override;
  virtual IOReturn   SetIdleMillisecs (UInt16 msecs) override;
  virtual IOReturn   newReportDescriptor (IOMemoryDescriptor **descriptor) const override;
  virtual IOReturn   handleReport (IOMemoryDescriptor *report, IOHIDReportType reportType = kIOHIDReportTypeInput,
                                   IOOptionBits options = 0) override;
  virtual IOReturn   getReport (IOMemoryDescriptor *report, IOHIDReportType reportType, IOOptionBits options) override;
};

OSDefineMetaClassAndStructors (AcUsbHidQuirks, IOUSBHostHIDDevice)

  bool AcUsbHidQuirks::resolveQuirks (IOService *provider)
{
  LoadQuirkRulesOnce ();

  uint32_t vid   = 0u;
  uint32_t pid   = 0u;
  uint32_t ifNum = 0u;
  if (!ReadPropU32 (provider, "idVendor", vid) || !ReadPropU32 (provider, "idProduct", pid) ||
      !ReadPropU32 (provider, "bInterfaceNumber", ifNum)) {
    return false;
  }

  uint32_t quirks   = ac_usbhid::LookupInterfaceQuirks (gRules, gRuleCount, static_cast<uint16_t> (vid),
                                                        static_cast<uint16_t> (pid), static_cast<uint8_t> (ifNum));
  uint32_t ifQuirks = quirks & ~ac_usbhid::kQuirkNoRemoteWake;
  if (ifQuirks == 0u) {
    return false;
  }

  mVid    = static_cast<uint16_t> (vid);
  mPid    = static_cast<uint16_t> (pid);
  mIfNum  = static_cast<uint8_t> (ifNum);
  mQuirks = quirks;
  return true;
}

IOService *
AcUsbHidQuirks::probe (IOService *provider, SInt32 *score)
{
  if (!resolveQuirks (provider)) {
    return nullptr;
  }
  if (score != nullptr) {
    *score = kMatchedProbeScore;
  }
  return this;
}

bool
AcUsbHidQuirks::start (IOService *provider)
{
  if ((mQuirks == 0u) && !resolveQuirks (provider)) {
    return IOUSBHostHIDDevice::start (provider);
  }

  IOLog ("AcUsbHidQuirks: starting on %04x:%04x if=%u quirks=0x%08x\n", mVid, mPid, mIfNum, mQuirks);

  if ((mQuirks & ac_usbhid::kQuirkPtpToPointer) != 0u) {
    mPtpTranslator.Reset ();
    if (mSynthReportBuf == nullptr) {
      mSynthReportBuf = IOBufferMemoryDescriptor::withCapacity (ac_usbhid::kSynthPointerReportBytes, kIODirectionNone);
    }
  }

  mInStart = true;
  bool ok  = IOUSBHostHIDDevice::start (provider);
  mInStart = false;

  if (!ok) {
    IOLog ("AcUsbHidQuirks: super::start failed on %04x:%04x if=%u\n", mVid, mPid, mIfNum);
    return false;
  }

  if ((mQuirks & (ac_usbhid::kQuirkIdleAfterPipe | ac_usbhid::kQuirkForceSetIdleOnStart)) != 0u) {
    IOReturn kr = IOUSBHostHIDDevice::SetIdleMillisecs (0u);
    IOLog ("AcUsbHidQuirks: post-start SET_IDLE(0) on %04x:%04x if=%u kr=0x%08x\n", mVid, mPid, mIfNum, kr);
  }

  if (((mQuirks & ac_usbhid::kQuirkPtpToPointer) != 0u) && mPtpInfo.valid) {
    activatePtpMode ();
  }

  return true;
}

void
AcUsbHidQuirks::activatePtpMode ()
{
  if (mPtpInfo.hasInputMode) {
    uint8_t payload[2] = {mPtpInfo.inputModeReportId, 0x03u}; // 0x03 = Precision Touchpad mode
    IOBufferMemoryDescriptor *md = IOBufferMemoryDescriptor::withBytes (payload, sizeof (payload), kIODirectionOut);
    if (md != nullptr) {
      IOReturn kr = IOUSBHostHIDDevice::setReport (md, kIOHIDReportTypeFeature, mPtpInfo.inputModeReportId);
      IOLog ("AcUsbHidQuirks: PTP SET_REPORT InputMode(id=0x%02x val=0x03) on %04x:%04x if=%u kr=0x%08x\n",
             mPtpInfo.inputModeReportId, mVid, mPid, mIfNum, kr);
      md->release ();
    }
  }
  if (mPtpInfo.hasSwitchReport) {
    uint8_t bits = static_cast<uint8_t> ((1u << mPtpInfo.surfaceSwitchBit) | (1u << mPtpInfo.buttonSwitchBit));
    uint8_t payload[2] = {mPtpInfo.switchReportId, bits};
    IOBufferMemoryDescriptor *md = IOBufferMemoryDescriptor::withBytes (payload, sizeof (payload), kIODirectionOut);
    if (md != nullptr) {
      IOReturn kr = IOUSBHostHIDDevice::setReport (md, kIOHIDReportTypeFeature, mPtpInfo.switchReportId);
      IOLog ("AcUsbHidQuirks: PTP SET_REPORT Switch(id=0x%02x val=0x%02x) on %04x:%04x if=%u kr=0x%08x\n",
             mPtpInfo.switchReportId, bits, mVid, mPid, mIfNum, kr);
      md->release ();
    }
  }
}

void
AcUsbHidQuirks::stop (IOService *provider)
{
  if (mSynthReportBuf != nullptr) {
    mSynthReportBuf->release ();
    mSynthReportBuf = nullptr;
  }
  IOUSBHostHIDDevice::stop (provider);
}

void
AcUsbHidQuirks::free ()
{
  if (mSynthReportBuf != nullptr) {
    mSynthReportBuf->release ();
    mSynthReportBuf = nullptr;
  }
  IOUSBHostHIDDevice::free ();
}

IOReturn
AcUsbHidQuirks::setProtocol (uint16_t protocol)
{
  if ((mQuirks & ac_usbhid::kQuirkNoSetProtocol) != 0u) {
    IOLog ("AcUsbHidQuirks: skipped SET_PROTOCOL(%u) on %04x:%04x if=%u\n", protocol, mVid, mPid, mIfNum);
    return kIOReturnSuccess;
  }
  return IOUSBHostHIDDevice::setProtocol (protocol);
}

IOReturn
AcUsbHidQuirks::SetIdleMillisecs (UInt16 msecs)
{
  if (mInStart && ((mQuirks & ac_usbhid::kQuirkIdleAfterPipe) != 0u)) {
    IOLog ("AcUsbHidQuirks: deferred pre-pipe SET_IDLE(%ums) on %04x:%04x if=%u\n", msecs, mVid, mPid, mIfNum);
    return kIOReturnSuccess;
  }
  if (((mQuirks & ac_usbhid::kQuirkZeroIdle) != 0u) && (msecs != 0u)) {
    IOLog ("AcUsbHidQuirks: overriding SET_IDLE(%ums -> 0ms) on %04x:%04x if=%u\n", msecs, mVid, mPid, mIfNum);
    msecs = 0u;
  }
  return IOUSBHostHIDDevice::SetIdleMillisecs (msecs);
}

IOReturn
AcUsbHidQuirks::newReportDescriptor (IOMemoryDescriptor **descriptor) const
{
  IOReturn kr = IOUSBHostHIDDevice::newReportDescriptor (descriptor);
  if ((kr != kIOReturnSuccess) || (descriptor == nullptr) || (*descriptor == nullptr)) {
    return kr;
  }
  if ((mQuirks & (ac_usbhid::kQuirkFixSignedLogMax | ac_usbhid::kQuirkPtpToPointer)) == 0u) {
    return kr;
  }

  IOByteCount rawLen = (*descriptor)->getLength ();
  if ((rawLen == 0u) || (rawLen > kMaxReportDescBytes)) {
    return kr;
  }

  uint8_t *rawBuf = static_cast<uint8_t *> (IOMallocData (rawLen));
  if (rawBuf == nullptr) {
    return kr;
  }

  IOByteCount copied = (*descriptor)->readBytes (0u, rawBuf, rawLen);
  if (copied != rawLen) {
    IOFreeData (rawBuf, rawLen);
    return kr;
  }

  // Worst case: every 2-byte 0x25 0xFF grows by 1 byte (< 1.5x) plus synthesized pointer collection (~80B).
  size_t   outCap = rawLen + (rawLen / 2u) + 128u;
  uint8_t *workA  = static_cast<uint8_t *> (IOMallocData (outCap));
  uint8_t *workB  = static_cast<uint8_t *> (IOMallocData (outCap));
  if ((workA == nullptr) || (workB == nullptr)) {
    if (workA != nullptr) {
      IOFreeData (workA, outCap);
    }
    if (workB != nullptr) {
      IOFreeData (workB, outCap);
    }
    IOFreeData (rawBuf, rawLen);
    return kr;
  }

  const uint8_t *curBuf   = rawBuf;
  size_t         curLen   = rawLen;
  bool           modified = false;

  if ((mQuirks & ac_usbhid::kQuirkFixSignedLogMax) != 0u) {
    size_t   patchedLen = 0u;
    uint32_t patchCount = 0u;
    if (ac_usbhid::PatchSignedLogicalMax (curBuf, curLen, workA, outCap, &patchedLen, &patchCount) &&
        (patchCount > 0u) && (patchedLen > 0u)) {
      IOLog ("AcUsbHidQuirks: patched %u signed LogicalMax item(s) on %04x:%04x if=%u (%uB -> %uB)\n", patchCount, mVid,
             mPid, mIfNum, static_cast<unsigned> (curLen), static_cast<unsigned> (patchedLen));
      curBuf   = workA;
      curLen   = patchedLen;
      modified = true;
    }
  }

  if ((mQuirks & ac_usbhid::kQuirkPtpToPointer) != 0u) {
    ac_usbhid::PtpDescriptorInfo ptp = {};
    if (ac_usbhid::ParsePtpDescriptor (curBuf, curLen, &ptp) && ptp.valid) {
      mPtpInfo = ptp;
      size_t rewrittenLen = 0u;
      if (ac_usbhid::RewritePtpToPointerDescriptor (curBuf, curLen, ptp, workB, outCap, &rewrittenLen) &&
          (rewrittenLen > 0u)) {
        IOLog ("AcUsbHidQuirks: PTP->Pointer rewrite on %04x:%04x if=%u inId=0x%02x slots=%u x=[%d..%d] y=[%d..%d] "
               "modeId=0x%02x swId=0x%02x (%uB -> %uB)\n",
               mVid, mPid, mIfNum, ptp.inputReportId, ptp.contactSlots, ptp.contacts[0].x.logMin,
               ptp.contacts[0].x.logMax, ptp.contacts[0].y.logMin, ptp.contacts[0].y.logMax,
               ptp.hasInputMode ? ptp.inputModeReportId : 0u, ptp.hasSwitchReport ? ptp.switchReportId : 0u,
               static_cast<unsigned> (curLen), static_cast<unsigned> (rewrittenLen));
        curBuf   = workB;
        curLen   = rewrittenLen;
        modified = true;
      }
    }
  }

  if (modified) {
    IOBufferMemoryDescriptor *patchedDesc = IOBufferMemoryDescriptor::withBytes (curBuf, curLen, kIODirectionNone);
    if (patchedDesc != nullptr) {
      (*descriptor)->release ();
      *descriptor = patchedDesc;
    }
  }

  IOFreeData (workB, outCap);
  IOFreeData (workA, outCap);
  IOFreeData (rawBuf, rawLen);
  return kr;
}

IOReturn
AcUsbHidQuirks::handleReport (IOMemoryDescriptor *report, IOHIDReportType reportType, IOOptionBits options)
{
  if (((mQuirks & ac_usbhid::kQuirkPtpToPointer) != 0u) && mPtpInfo.valid && (reportType == kIOHIDReportTypeInput) &&
      (report != nullptr) && (mSynthReportBuf != nullptr)) {
    IOByteCount rawLen = report->getLength ();
    if ((rawLen >= 2u) && (rawLen <= 64u)) {
      uint8_t raw[64];
      if (report->readBytes (0u, raw, rawLen) == rawLen) {
        if (raw[0] == mPtpInfo.inputReportId) {
          if (mPtpLogCount < 4u) {
            mPtpLogCount++;
            IOLog ("AcUsbHidQuirks: PTP report#%u id=0x%02x len=%u bytes=%02x %02x %02x %02x %02x %02x %02x %02x\n",
                   mPtpLogCount, raw[0], static_cast<unsigned> (rawLen), raw[0], raw[1],
                   (rawLen > 2u) ? raw[2] : 0u, (rawLen > 3u) ? raw[3] : 0u, (rawLen > 4u) ? raw[4] : 0u,
                   (rawLen > 5u) ? raw[5] : 0u, (rawLen > 6u) ? raw[6] : 0u, (rawLen > 7u) ? raw[7] : 0u);
          }
          uint64_t nowAbs = 0ULL;
          uint64_t nowNs  = 0ULL;
          clock_get_uptime (&nowAbs);
          absolutetime_to_nanoseconds (nowAbs, &nowNs);

          uint8_t  synth[2][ac_usbhid::kSynthPointerReportBytes] = {};
          uint32_t outCnt = mPtpTranslator.ProcessReport (mPtpInfo, raw, rawLen, nowNs, synth);
          IOReturn lastKr = kIOReturnSuccess;
          uint8_t *dst    = static_cast<uint8_t *> (mSynthReportBuf->getBytesNoCopy ());
          if (dst != nullptr) {
            for (uint32_t i = 0u; i < outCnt; i++) {
              memcpy (dst, synth[i], ac_usbhid::kSynthPointerReportBytes);
              mSynthReportBuf->setLength (ac_usbhid::kSynthPointerReportBytes);
              lastKr = IOUSBHostHIDDevice::handleReport (mSynthReportBuf, reportType, options);
            }
          }
          return lastKr;
        }
        if ((raw[0] != 0x02u) && (mOtherLogCount < 4u)) {
          mOtherLogCount++;
          IOLog ("AcUsbHidQuirks: non-kbd report#%u on %04x:%04x if=%u id=0x%02x len=%u b1=%02x b2=%02x b3=%02x b4=%02x\n",
                 mOtherLogCount, mVid, mPid, mIfNum, raw[0], static_cast<unsigned> (rawLen),
                 (rawLen > 1u) ? raw[1] : 0u, (rawLen > 2u) ? raw[2] : 0u, (rawLen > 3u) ? raw[3] : 0u,
                 (rawLen > 4u) ? raw[4] : 0u);
        }
      }
    }
  }
  return IOUSBHostHIDDevice::handleReport (report, reportType, options);
}

IOReturn
AcUsbHidQuirks::getReport (IOMemoryDescriptor *report, IOHIDReportType reportType, IOOptionBits options)
{
  if (mInStart && ((mQuirks & ac_usbhid::kQuirkNoInitGetReport) != 0u)) {
    return kIOReturnUnsupported;
  }
  return IOUSBHostHIDDevice::getReport (report, reportType, options);
}
