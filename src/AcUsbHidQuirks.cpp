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
static constexpr size_t      kMaxRawPtpReport    = 128u;

// Runtime callPlatformFunction ABI exported by AcMultitouch (zero hard-linked dependency).
static constexpr uint32_t    kAcMtApiVersion     = 1u;
static constexpr const char *kAcMtServiceName    = "AcMultitouch";
static constexpr const char *kAcMtFnAttachPtp    = "AcMtAttachPtpDevice";
static constexpr const char *kAcMtFnHandleReport = "AcMtHandlePtpReport";
static constexpr const char *kAcMtFnDetachPtp    = "AcMtDetachPtpDevice";

struct AcMtPtpInitReport {
  uint8_t reportId;
  uint8_t value;
};

struct AcMtPtpAttachRequest {
  uint32_t          version;
  const uint8_t    *rawReportDesc;
  size_t            rawReportDescLen;
  uint8_t          *outStrippedDesc;
  size_t            outStrippedCap;
  size_t            outStrippedLen;
  AcMtPtpInitReport initReports[2];
  uint32_t          initReportCount;
  uint8_t           inputReportId;
  uint64_t          outHandle;
};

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

  private : uint32_t mQuirks                 = 0u;
  uint16_t                  mVid             = 0u;
  uint16_t                  mPid             = 0u;
  uint8_t                   mIfNum           = 0u;
  bool                      mInStart         = false;
  mutable IOService        *mMtService       = nullptr;
  mutable uint64_t          mMtHandle        = 0ULL;
  mutable uint8_t           mPtpInputId      = 0u;
  mutable uint32_t          mMtInitReportCnt = 0u;
  mutable AcMtPtpInitReport mMtInitReports[2]{};

  bool resolveQuirks (IOService *provider);
  void activateDelegatedPtp ();
  void detachMultitouch ();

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

  mInStart = true;
  bool ok  = IOUSBHostHIDDevice::start (provider);
  mInStart = false;

  if (!ok) {
    detachMultitouch ();
    IOLog ("AcUsbHidQuirks: super::start failed on %04x:%04x if=%u\n", mVid, mPid, mIfNum);
    return false;
  }

  if ((mQuirks & (ac_usbhid::kQuirkIdleAfterPipe | ac_usbhid::kQuirkForceSetIdleOnStart)) != 0u) {
    IOReturn kr = IOUSBHostHIDDevice::SetIdleMillisecs (0u);
    IOLog ("AcUsbHidQuirks: post-start SET_IDLE(0) on %04x:%04x if=%u kr=0x%08x\n", mVid, mPid, mIfNum, kr);
  }

  if (mMtHandle != 0ULL) {
    activateDelegatedPtp ();
  }

  return true;
}

void
AcUsbHidQuirks::activateDelegatedPtp ()
{
  for (uint32_t i = 0u; i < mMtInitReportCnt; i++) {
    uint8_t                   payload[2] = {mMtInitReports[i].reportId, mMtInitReports[i].value};
    IOBufferMemoryDescriptor *md = IOBufferMemoryDescriptor::withBytes (payload, sizeof (payload), kIODirectionOut);
    if (md != nullptr) {
      IOReturn kr = IOUSBHostHIDDevice::setReport (md, kIOHIDReportTypeFeature, mMtInitReports[i].reportId);
      IOLog ("AcUsbHidQuirks: PTP SET_REPORT(id=0x%02x val=0x%02x) on %04x:%04x if=%u kr=0x%08x\n",
             mMtInitReports[i].reportId, mMtInitReports[i].value, mVid, mPid, mIfNum, kr);
      md->release ();
    }
  }
}

void
AcUsbHidQuirks::detachMultitouch ()
{
  if ((mMtService != nullptr) && (mMtHandle != 0ULL)) {
    (void)mMtService->callPlatformFunction (kAcMtFnDetachPtp, false,
                                            reinterpret_cast<void *> (static_cast<uintptr_t> (mMtHandle)), nullptr,
                                            nullptr, nullptr);
  }
  mMtHandle        = 0ULL;
  mMtInitReportCnt = 0u;
  mPtpInputId      = 0u;
  if (mMtService != nullptr) {
    mMtService->release ();
    mMtService = nullptr;
  }
}

void
AcUsbHidQuirks::stop (IOService *provider)
{
  detachMultitouch ();
  IOUSBHostHIDDevice::stop (provider);
}

void
AcUsbHidQuirks::free ()
{
  detachMultitouch ();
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
  if ((mQuirks & (ac_usbhid::kQuirkFixSignedLogMax | ac_usbhid::kQuirkDelegatePtp)) == 0u) {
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

  if (((mQuirks & ac_usbhid::kQuirkDelegatePtp) != 0u) && (mMtHandle == 0ULL)) {
    OSDictionary *match = IOService::serviceMatching (kAcMtServiceName);
    IOService    *mtSvc = nullptr;
    if (match != nullptr) {
      mtSvc = IOService::waitForMatchingService (match, 2000000000ULL);
      match->release ();
    }
    if (mtSvc != nullptr) {
      AcMtPtpAttachRequest req = {};
      req.version              = kAcMtApiVersion;
      req.rawReportDesc        = curBuf;
      req.rawReportDescLen     = curLen;
      req.outStrippedDesc      = workB;
      req.outStrippedCap       = outCap;

      IOReturn attachKr = mtSvc->callPlatformFunction (kAcMtFnAttachPtp, true, &req, nullptr, nullptr, nullptr);
      if ((attachKr == kIOReturnSuccess) && (req.outHandle != 0ULL) && (req.outStrippedLen > 0u)) {
        mMtService       = mtSvc;
        mMtHandle        = req.outHandle;
        mPtpInputId      = req.inputReportId;
        mMtInitReportCnt = req.initReportCount;
        for (uint32_t i = 0u; i < mMtInitReportCnt; i++) {
          mMtInitReports[i] = req.initReports[i];
        }
        IOLog ("AcUsbHidQuirks: delegated PTP on %04x:%04x if=%u to AcMultitouch (inId=0x%02x %uB -> %uB)\n", mVid,
               mPid, mIfNum, mPtpInputId, static_cast<unsigned> (curLen), static_cast<unsigned> (req.outStrippedLen));
        curBuf   = workB;
        curLen   = req.outStrippedLen;
        modified = true;
        mtSvc    = nullptr; // Ownership transferred to mMtService
      } else if (attachKr != kIOReturnNotFound) {
        IOLog ("AcUsbHidQuirks: AcMultitouch attach returned 0x%08x on %04x:%04x if=%u\n", attachKr, mVid, mPid,
               mIfNum);
      }
      if (mtSvc != nullptr) {
        mtSvc->release ();
      }
    } else {
      IOLog ("AcUsbHidQuirks: AcMultitouch service not found for PTP delegation on %04x:%04x if=%u\n", mVid, mPid,
             mIfNum);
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
  if ((mMtService != nullptr) && (mMtHandle != 0ULL) && (reportType == kIOHIDReportTypeInput) && (report != nullptr)) {
    IOByteCount rawLen = report->getLength ();
    if ((rawLen >= 2u) && (rawLen <= kMaxRawPtpReport)) {
      uint8_t raw[kMaxRawPtpReport];
      if ((report->readBytes (0u, raw, rawLen) == rawLen) && (raw[0] == mPtpInputId)) {
        uint64_t nowAbs = 0ULL;
        uint64_t nowNs  = 0ULL;
        clock_get_uptime (&nowAbs);
        absolutetime_to_nanoseconds (nowAbs, &nowNs);
        return mMtService->callPlatformFunction (kAcMtFnHandleReport, false,
                                                 reinterpret_cast<void *> (static_cast<uintptr_t> (mMtHandle)), raw,
                                                 reinterpret_cast<void *> (static_cast<uintptr_t> (rawLen)),
                                                 reinterpret_cast<void *> (static_cast<uintptr_t> (nowNs)));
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
