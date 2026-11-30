/*
 * Copyright (c) 2026, A64Core Contributors. All rights reserved.
 * SPDX-License-Identifier: BSD-3-Clause
 */

#pragma once

#include <IOKit/IOBufferMemoryDescriptor.h>
#include <IOKit/IOCommandGate.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include <IOKit/IOTimerEventSource.h>
#include <IOKit/IOWorkLoop.h>

// Minimal ABI-verified declarations for macOS 13 arm64e IOHIDDevice and
// IOUSBHostHIDDevice. Avoids relying on private DriverKit/HID headers that are
// absent or ABI-incompatible across newer macOS SDKs.

enum IOHIDReportType {
  kIOHIDReportTypeInput   = 0,
  kIOHIDReportTypeOutput  = 1,
  kIOHIDReportTypeFeature = 2,
  kIOHIDReportTypeCount   = 3,
};

struct IOHIDCompletion;
class IOHIDElementPrivate;
class IOHIDEventQueue;
class IOUSBHostDevice;
class IOUSBHostInterface;
class IOUSBHostPipe;
class OSAction;

struct IOUSBHostCompletion {
  void *owner;
  void (*action) (void *owner, void *parameter, IOReturn status, uint32_t bytesTransferred);
  void *parameter;
};

class IOHIDDevice : public IOService {
OSDeclareAbstractStructors (IOHIDDevice)

  protected : uint8_t _hidPad[0xD0u - sizeof (IOService)];

  virtual bool handleStart (IOService *provider);
  virtual void handleStop (IOService *provider);
  virtual bool publishProperties (IOService *provider);

public:
  using IOService::init;
  using IOService::matchPropertyTable;
  using IOService::newUserClient;

  virtual kern_return_t Dispatch (const IORPC rpc) override;
  virtual bool          init (OSDictionary *dictionary = nullptr) override;
  virtual bool          didTerminate (IOService *provider, IOOptionBits options, bool *defer) override;
  virtual IOReturn      configureReport (IOReportChannelList *channels, IOReportConfigureAction action, void *result,
                                         void *destination) override;
  virtual IOReturn      updateReport (IOReportChannelList *channels, IOReportUpdateAction action, void *result,
                                      void *destination) override;
  virtual bool          handleOpen (IOService *forClient, IOOptionBits options, void *arg) override;
  virtual void          handleClose (IOService *forClient, IOOptionBits options) override;
  virtual bool          handleIsOpen (const IOService *forClient) const override;
  virtual bool          matchPropertyTable (OSDictionary *table, SInt32 *score) override;
  virtual IOReturn      message (UInt32 type, IOService *provider, void *argument = nullptr) override;
  virtual IOReturn      newUserClient (task_t owningTask, void *securityID, UInt32 type, OSDictionary *properties,
                                       IOUserClient **handler) override;

  virtual OSString *newTransportString () const;
  virtual OSString *newManufacturerString () const;
  virtual OSString *newProductString () const;
  virtual OSNumber *newVendorIDNumber () const;
  virtual OSNumber *newProductIDNumber () const;
  virtual OSNumber *newVersionNumber () const;
  virtual OSNumber *newSerialNumber () const;
  virtual OSNumber *newPrimaryUsageNumber () const;
  virtual OSNumber *newPrimaryUsagePageNumber () const;
  virtual IOReturn  newReportDescriptor (IOMemoryDescriptor **descriptor) const;
  virtual IOReturn  handleReport (IOMemoryDescriptor *report, IOHIDReportType reportType = kIOHIDReportTypeInput,
                                  IOOptionBits options = 0);
  virtual IOReturn  getReport (IOMemoryDescriptor *report, IOHIDReportType reportType, IOOptionBits options);
  virtual IOReturn  setReport (IOMemoryDescriptor *report, IOHIDReportType reportType, IOOptionBits options = 0);
  virtual IOMemoryDescriptor *getMemoryWithCurrentElementValues () const;
  virtual bool                registerElement (IOHIDElementPrivate *element, uint32_t *cookie);
  virtual IOReturn            startEventDelivery (IOHIDEventQueue *queue, uint32_t options, uint32_t reserved);
  virtual IOReturn            stopEventDelivery (IOHIDEventQueue *queue, uint32_t options);
  virtual IOReturn            checkEventDelivery (IOHIDEventQueue *queue, uint32_t options, bool *active);
  virtual IOReturn            updateElementValues (uint32_t *cookies, uint32_t cookieCount);
  virtual IOReturn            postElementValues (uint32_t *cookies, uint32_t cookieCount);
  virtual OSString           *newSerialNumberString () const;
  virtual OSNumber           *newLocationIDNumber () const;
  virtual IOReturn            getReport (IOMemoryDescriptor *report, IOHIDReportType reportType, IOOptionBits options,
                                         UInt32 completionTimeout, IOHIDCompletion *completion = nullptr);
  virtual IOReturn            setReport (IOMemoryDescriptor *report, IOHIDReportType reportType, IOOptionBits options,
                                         UInt32 completionTimeout, IOHIDCompletion *completion = nullptr);
  virtual OSNumber           *newVendorIDSourceNumber () const;
  virtual OSNumber           *newCountryCodeNumber () const;
  virtual IOReturn  handleReportWithTime (AbsoluteTime timeStamp, IOMemoryDescriptor *report,
                                          IOHIDReportType reportType = kIOHIDReportTypeInput, IOOptionBits options = 0);
  virtual OSNumber *newReportIntervalNumber () const;
  virtual IOReturn  handleReportWithTimeAsync (AbsoluteTime timeStamp, IOMemoryDescriptor *report,
                                               IOHIDReportType reportType, IOOptionBits options,
                                               UInt32 completionTimeout, IOHIDCompletion *completion);
  virtual OSArray  *newDeviceUsagePairs ();
  virtual bool      createInterface (uint32_t options);
  virtual void      destroyInterface (uint32_t options);
  virtual bool      conformsTo (uint32_t usagePage, uint32_t usage);
  virtual void      completeReport (OSAction *action, IOReturn status, uint32_t actualByteCount);
  virtual IOReturn  updateElementValues (uint32_t *cookies, uint32_t cookieCount, uint32_t options, uint32_t timeout,
                                         IOHIDCompletion *completion, IOBufferMemoryDescriptor *buffer);
  virtual IOReturn  postElementValues (uint32_t *cookies, uint32_t cookieCount, uint32_t options, uint32_t timeout,
                                       IOHIDCompletion *completion);

  OSMetaClassDeclareReservedUnused (IOHIDDevice, 18);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 19);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 20);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 21);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 22);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 23);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 24);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 25);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 26);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 27);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 28);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 29);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 30);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 31);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 32);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 33);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 34);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 35);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 36);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 37);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 38);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 39);
  OSMetaClassDeclareReservedUnused (IOHIDDevice, 40);
};

static_assert (sizeof (IOHIDDevice) == 0xD0u, "IOHIDDevice ABI size mismatch");

class IOUSBHostHIDDevice : public IOHIDDevice {
OSDeclareDefaultStructors (IOUSBHostHIDDevice)

  private : void *_expansionData;

protected:
  IOWorkLoop               *_workLoop;
  IOCommandGate            *_gate;
  IOUSBHostDevice          *_device;
  IOUSBHostInterface       *_interface;
  IOUSBHostPipe            *_interruptPipe;
  IOUSBHostPipe            *_interruptOutPipe;
  IOBufferMemoryDescriptor *_buffer;
  IOMemoryDescriptor       *_zlpDescriptor;
  IOUSBHostCompletion       _completion;
  IOUSBHostCompletion       _zlpCompletion;
  bool                      _interruptReadPending;
  uint32_t                  _interruptOutMaxSize;
  uint32_t                  _zlpBuffer;
  uint32_t                  _debugLoggingMask;
  int32_t                   _interruptRetries;
  IOTimerEventSource       *_interruptRetriesTimer;

  virtual bool      handleStart (IOService *provider) override;
  virtual void      interruptRetry (IOTimerEventSource *timer);
  virtual IOReturn  setProtocol (uint16_t protocol);
  virtual OSString *getStringAtIndex (uint8_t index, uint16_t lang = 0x0409) const;
  virtual IOReturn  getHidDescriptor (uint8_t inDescriptorType, uint8_t inDescriptorIndex, uint8_t *vOutBuf,
                                      uint32_t *vOutSize) const;
  virtual IOReturn  getHidDescriptorGated (uint8_t inDescriptorType, uint8_t inDescriptorIndex, uint8_t *vOutBuf,
                                           uint32_t *vOutSize) const;
  virtual IOReturn  readInterruptPipeAsync (void);
  virtual IOReturn  readInterruptPipeAsyncGated (void);
  virtual void      interruptReadComplete (void *parameter, IOReturn status, uint32_t bytesTransferred);
  virtual void      setReportComplete (void *parameter, IOReturn status, uint32_t bytesTransferred);
  virtual void      zlpWriteComplete (void *parameter, IOReturn status, uint32_t bytesTransferred);

  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 0);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 1);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 2);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 3);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 4);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 5);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 6);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 7);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 8);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 9);

public:
  virtual bool      start (IOService *provider) override;
  virtual bool      willTerminate (IOService *provider, IOOptionBits options) override;
  virtual void      stop (IOService *provider) override;
  virtual void      free (void) override;
  virtual bool      setProperty (const OSSymbol *aKey, OSObject *anObject) override;
  virtual bool      setProperty (const OSString *aKey, OSObject *anObject) override;
  virtual bool      setProperty (const char *aKey, OSObject *anObject) override;
  virtual bool      setProperty (const char *aKey, const char *aString) override;
  virtual bool      setProperty (const char *aKey, bool aBoolean) override;
  virtual bool      setProperty (const char *aKey, unsigned long long aValue, unsigned int aNumberOfBits) override;
  virtual bool      setProperty (const char *aKey, void *bytes, unsigned int length) override;
  virtual IOReturn  newReportDescriptor (IOMemoryDescriptor **descriptor) const override;
  virtual OSString *newTransportString (void) const override;
  virtual OSString *newManufacturerString (void) const override;
  virtual OSString *newProductString (void) const override;
  virtual OSString *newSerialNumberString (void) const override;
  virtual OSNumber *newVendorIDNumber (void) const override;
  virtual OSNumber *newProductIDNumber (void) const override;
  virtual OSNumber *newVersionNumber (void) const override;
  virtual OSNumber *newLocationIDNumber (void) const override;
  virtual OSNumber *newCountryCodeNumber (void) const override;
  virtual IOReturn  getReport (IOMemoryDescriptor *report, IOHIDReportType reportType, IOOptionBits options) override;
  virtual IOReturn  setReport (IOMemoryDescriptor *report, IOHIDReportType reportType,
                               IOOptionBits options = 0) override;
  virtual IOReturn  setReport (IOMemoryDescriptor *report, IOHIDReportType reportType, IOOptionBits options,
                               UInt32 completionTimeout, IOHIDCompletion *completion = nullptr) override;
  virtual IOReturn  SetIdleMillisecs (UInt16 msecs);
  virtual UInt32    getMaxReportSize (void) const;
  virtual OSString *newIndexedString (UInt8 index) const;
  virtual OSNumber *newReportIntervalNumber () const override;

  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 10);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 11);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 12);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 13);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 14);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 15);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 16);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 17);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 18);
  OSMetaClassDeclareReservedUnused (IOUSBHostHIDDevice, 19);
};

static_assert (sizeof (IOUSBHostHIDDevice) == 360u, "IOUSBHostHIDDevice ABI size mismatch");
