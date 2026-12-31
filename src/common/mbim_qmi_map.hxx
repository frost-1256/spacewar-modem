// SPDX-License-Identifier: MIT
// Pure C++17 zero-WDK / zero-STL-allocation / zero-FP MBIM 1.0 + Microsoft MBIMEx 2.0/3.0
// control-plane state machine translating MBIM CIDs <-> QMI DMS/NAS/UIM/WDS/WDA/DPM/DSD messages,
// plus MBIM fragment reassembly/splitting and QMAPv5 NET_RING framing/demuxing helpers.
//
// Compiles identically in ARM64 /kernel KMDF (EpiMbb.sys) and x64 host ASan unit tests.
#pragma once

#include <stddef.h>
#include <stdint.h>
#include <string.h>

namespace epi::modem::mbim_map {

// ============================================================================
// Portable Little-Endian & Big-Endian Helpers (Alignment-Safe, Zero FP)
// ============================================================================
inline uint16_t LoadU16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>(static_cast<uint16_t>(p[0]) | (static_cast<uint16_t>(p[1]) << 8));
}

inline int16_t LoadI16(const uint8_t* p) noexcept { return static_cast<int16_t>(LoadU16(p)); }

inline uint32_t LoadU32(const uint8_t* p) noexcept {
    return static_cast<uint32_t>(p[0]) | (static_cast<uint32_t>(p[1]) << 8) |
           (static_cast<uint32_t>(p[2]) << 16) | (static_cast<uint32_t>(p[3]) << 24);
}

inline uint64_t LoadU64(const uint8_t* p) noexcept {
    return static_cast<uint64_t>(LoadU32(p)) | (static_cast<uint64_t>(LoadU32(p + 4)) << 32);
}

inline uint16_t LoadBe16(const uint8_t* p) noexcept {
    return static_cast<uint16_t>((static_cast<uint16_t>(p[0]) << 8) | static_cast<uint16_t>(p[1]));
}

inline void StoreU16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
}

inline void StoreU32(uint8_t* p, uint32_t v) noexcept {
    p[0] = static_cast<uint8_t>(v & 0xFFu);
    p[1] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[2] = static_cast<uint8_t>((v >> 16) & 0xFFu);
    p[3] = static_cast<uint8_t>((v >> 24) & 0xFFu);
}

inline void StoreU64(uint8_t* p, uint64_t v) noexcept {
    StoreU32(p, static_cast<uint32_t>(v & 0xFFFFFFFFu));
    StoreU32(p + 4, static_cast<uint32_t>((v >> 32) & 0xFFFFFFFFu));
}

inline void StoreBe16(uint8_t* p, uint16_t v) noexcept {
    p[0] = static_cast<uint8_t>((v >> 8) & 0xFFu);
    p[1] = static_cast<uint8_t>(v & 0xFFu);
}

inline uint32_t CountLeadingOnes32(uint32_t mask) noexcept {
    uint32_t count = 0;
    for (int bit = 31; bit >= 0; --bit) {
        if ((mask & (1u << bit)) != 0u) {
            ++count;
        } else {
            break;
        }
    }
    return count;
}

inline uint64_t Fnv1a64(const char* str, size_t len) noexcept {
    uint64_t h = 14695981039346656037ULL;
    for (size_t i = 0; i < len; ++i) {
        h ^= static_cast<uint8_t>(str[i]);
        h *= 1099511628211ULL;
    }
    return h;
}

// ============================================================================
// Constants (cross-verified against mbim_wire.hxx, qmi_services.hxx, qmap_wire.hxx)
// ============================================================================
constexpr size_t kUuidSize = 16;
constexpr size_t kMaxSessions = 11;          // SessionId 0..10 <-> QMAP mux_id 0x81..0x8B
constexpr uint8_t kQmapMuxIdBase = 0x81u;
constexpr uint32_t kMaxControlTransfer = 4096u;
constexpr size_t kMaxAssembledMbimSize = 16384u;
constexpr uint32_t kDefaultMtu = 1500u;

constexpr uint16_t kMbimVersion10 = 0x0100u;
constexpr uint16_t kMbimExVersion10 = 0x0100u;
constexpr uint16_t kMbimExVersion20 = 0x0200u;
constexpr uint16_t kMbimExVersion30 = 0x0300u;

// Standard MBIM Service UUIDs (RFC 4122 network byte order).
constexpr uint8_t kUuidBasicConnect[kUuidSize] = {
    0xA2, 0x89, 0xCC, 0x33, 0xBC, 0xBB, 0x8B, 0x4F, 0xB6, 0xB0, 0x13, 0x3E, 0xC2, 0xAA, 0xE6, 0xDF};
constexpr uint8_t kUuidSms[kUuidSize] = {
    0x53, 0x3F, 0xBE, 0xEB, 0x14, 0xFE, 0x44, 0x67, 0x9F, 0x90, 0x33, 0xA2, 0x23, 0xE5, 0x6C, 0x3F};
constexpr uint8_t kUuidMsBasicConnectExt[kUuidSize] = {
    0x3D, 0x01, 0xDC, 0xC5, 0xFE, 0xF5, 0x4D, 0x05, 0x0D, 0x3A, 0xBE, 0xF7, 0x05, 0x8E, 0x9A, 0xAF};
constexpr uint8_t kUuidMsLteAttachContext[kUuidSize] = {
    0xB5, 0x78, 0xF0, 0x36, 0x50, 0xA1, 0x44, 0x35, 0xB5, 0xC1, 0x98, 0xE4, 0xE2, 0x52, 0x85, 0xA2};
constexpr uint8_t kUuidContextInternet[kUuidSize] = {
    0x7E, 0x5E, 0x2A, 0x7E, 0x4E, 0x6F, 0x72, 0x72, 0x73, 0x6B, 0x65, 0x6E, 0x7E, 0x5E, 0x2A, 0x7E};
constexpr uint8_t kUuidContextIms[kUuidSize] = {
    0x21, 0x61, 0x0D, 0x01, 0x30, 0x74, 0x4B, 0xCE, 0x94, 0x25, 0xB5, 0x3A, 0x07, 0xD6, 0x97, 0xD6};

inline bool UuidEqual(const uint8_t* a, const uint8_t* b) noexcept {
    return a && b && memcmp(a, b, kUuidSize) == 0;
}

namespace msg_type {
constexpr uint32_t kOpen = 0x00000001u;
constexpr uint32_t kClose = 0x00000002u;
constexpr uint32_t kCommand = 0x00000003u;
constexpr uint32_t kHostError = 0x00000004u;
constexpr uint32_t kOpenDone = 0x80000001u;
constexpr uint32_t kCloseDone = 0x80000002u;
constexpr uint32_t kCommandDone = 0x80000003u;
constexpr uint32_t kFunctionError = 0x80000004u;
constexpr uint32_t kIndicateStatus = 0x80000007u;
}  // namespace msg_type

namespace error_code {
constexpr uint32_t kTimeoutFragment = 1u;
constexpr uint32_t kFragmentOutOfSequence = 2u;
constexpr uint32_t kLengthMismatch = 3u;
constexpr uint32_t kDuplicatedTid = 4u;
constexpr uint32_t kNotOpened = 5u;
constexpr uint32_t kUnknown = 6u;
constexpr uint32_t kCancel = 7u;
constexpr uint32_t kMaxTransfer = 8u;
}  // namespace error_code

constexpr uint32_t kCommandTypeQuery = 0u;
constexpr uint32_t kCommandTypeSet = 1u;

namespace status {
constexpr uint32_t kSuccess = 0x00000000u;
constexpr uint32_t kBusy = 0x00000001u;
constexpr uint32_t kFailure = 0x00000002u;
constexpr uint32_t kSimNotInserted = 0x00000003u;
constexpr uint32_t kBadSim = 0x00000004u;
constexpr uint32_t kPinRequired = 0x00000005u;
constexpr uint32_t kPinDisabled = 0x00000006u;
constexpr uint32_t kNotRegistered = 0x00000007u;
constexpr uint32_t kProvidersNotFound = 0x00000008u;
constexpr uint32_t kNoDeviceSupport = 0x00000009u;
constexpr uint32_t kProviderNotVisible = 0x0000000Au;
constexpr uint32_t kDataClassNotAvailable = 0x0000000Bu;
constexpr uint32_t kPacketServiceDetached = 0x0000000Cu;
constexpr uint32_t kMaxActivatedContexts = 0x0000000Du;
constexpr uint32_t kNotInitialized = 0x0000000Eu;
constexpr uint32_t kContextNotActivated = 0x00000010u;
constexpr uint32_t kServiceNotActivated = 0x00000011u;
constexpr uint32_t kInvalidAccessString = 0x00000012u;
constexpr uint32_t kInvalidUserNamePwd = 0x00000013u;
constexpr uint32_t kRadioPowerOff = 0x00000014u;
constexpr uint32_t kInvalidParameters = 0x00000015u;
constexpr uint32_t kReadFailure = 0x00000016u;
constexpr uint32_t kWriteFailure = 0x00000017u;
constexpr uint32_t kOperationNotAllowed = 0x0000001Cu;
constexpr uint32_t kInvalidDeviceServiceOperation = 0x00000022u;
constexpr uint32_t kAuthIncorrect = 0x00000023u;
}  // namespace status

namespace cid {
// Basic Connect
constexpr uint32_t kDeviceCaps = 1u;
constexpr uint32_t kSubscriberReadyStatus = 2u;
constexpr uint32_t kRadioState = 3u;
constexpr uint32_t kPin = 4u;
constexpr uint32_t kHomeProvider = 6u;
constexpr uint32_t kPreferredProviders = 7u;
constexpr uint32_t kVisibleProviders = 8u;
constexpr uint32_t kRegisterState = 9u;
constexpr uint32_t kPacketService = 10u;
constexpr uint32_t kSignalState = 11u;
constexpr uint32_t kConnect = 12u;
constexpr uint32_t kIpConfiguration = 15u;
constexpr uint32_t kDeviceServices = 16u;
constexpr uint32_t kDeviceServiceSubscribeList = 19u;

// SMS ({533fbeeb-14fe-4467-9f90-33a223e56c3f})
constexpr uint32_t kSmsConfiguration = 1u;
constexpr uint32_t kSmsRead = 2u;
constexpr uint32_t kSmsSend = 3u;
constexpr uint32_t kSmsDelete = 4u;
constexpr uint32_t kSmsMessageStoreStatus = 5u;

// MS Basic Connect Extensions
constexpr uint32_t kMsSysCaps = 5u;
constexpr uint32_t kMsDeviceCapsV2 = 6u;
constexpr uint32_t kMsDeviceSlotMappings = 7u;
constexpr uint32_t kMsSlotInfoStatus = 8u;
constexpr uint32_t kMsVersion = 15u;

// MS LTE Attach Context ({B578F036-50A1-4435-B5C1-98E4E25285A2})
constexpr uint32_t kMsLteAttachConfig = 1u;
constexpr uint32_t kMsLteAttachStatus = 2u;
}  // namespace cid

namespace data_class {
constexpr uint32_t kNone = 0x00000000u;
constexpr uint32_t kGprs = 0x00000001u;
constexpr uint32_t kEdge = 0x00000002u;
constexpr uint32_t kUmts = 0x00000004u;
constexpr uint32_t kHsdpa = 0x00000008u;
constexpr uint32_t kHsupa = 0x00000010u;
constexpr uint32_t kLte = 0x00000020u;
constexpr uint32_t k5gNsa = 0x00000040u;
constexpr uint32_t k5gSa = 0x00000080u;
}  // namespace data_class

namespace reg_state {
constexpr uint32_t kUnknown = 0u;
constexpr uint32_t kDeregistered = 1u;
constexpr uint32_t kSearching = 2u;
constexpr uint32_t kHome = 3u;
constexpr uint32_t kRoaming = 4u;
constexpr uint32_t kPartner = 5u;
constexpr uint32_t kDenied = 6u;
}  // namespace reg_state

namespace pkt_state {
constexpr uint32_t kUnknown = 0u;
constexpr uint32_t kAttaching = 1u;
constexpr uint32_t kAttached = 2u;
constexpr uint32_t kDetaching = 3u;
constexpr uint32_t kDetached = 4u;
}  // namespace pkt_state

namespace activation_state {
constexpr uint32_t kUnknown = 0u;
constexpr uint32_t kActivated = 1u;
constexpr uint32_t kActivating = 2u;
constexpr uint32_t kDeactivated = 3u;
constexpr uint32_t kDeactivating = 4u;
}  // namespace activation_state

namespace ready_state {
constexpr uint32_t kNotInitialized = 0u;
constexpr uint32_t kInitialized = 1u;
constexpr uint32_t kSimNotInserted = 2u;
constexpr uint32_t kBadSim = 3u;
constexpr uint32_t kFailure = 4u;
constexpr uint32_t kNotActivated = 5u;
constexpr uint32_t kDeviceLocked = 6u;
}  // namespace ready_state

namespace slot_state {
constexpr uint32_t kUnknown = 0u;
constexpr uint32_t kOffEmpty = 1u;
constexpr uint32_t kOff = 2u;
constexpr uint32_t kEmpty = 3u;
constexpr uint32_t kNotReady = 4u;
constexpr uint32_t kActive = 5u;
constexpr uint32_t kActiveEsim = 6u;
constexpr uint32_t kError = 7u;
}  // namespace slot_state

namespace ip_type {
constexpr uint32_t kDefault = 0u;
constexpr uint32_t kIpv4 = 1u;
constexpr uint32_t kIpv6 = 2u;
constexpr uint32_t kIpv4v6 = 3u;
constexpr uint32_t kIpv4AndIpv6 = 4u;  // MBIMContextIPTypeIPv4AndIPv6
}  // namespace ip_type

namespace ip_avail {
constexpr uint32_t kNone = 0x00u;
constexpr uint32_t kAddress = 0x01u;
constexpr uint32_t kGateway = 0x02u;
constexpr uint32_t kDns = 0x04u;
constexpr uint32_t kMtu = 0x08u;
}  // namespace ip_avail

namespace pin_type {
constexpr uint32_t kNone = 0u;
constexpr uint32_t kPin1 = 2u;    // MBIMPinTypePin1 = 2
constexpr uint32_t kPin2 = 3u;    // MBIMPinTypePin2 = 3
constexpr uint32_t kPuk1 = 11u;   // MBIMPinTypePuk1 = 11 (MBIM 1.0 Table 10-33)
constexpr uint32_t kPuk2 = 12u;   // MBIMPinTypePuk2 = 12 (MBIM 1.0 Table 10-33)
}  // namespace pin_type

namespace pin_state {
constexpr uint32_t kUnlocked = 0u;
constexpr uint32_t kLocked = 1u;
}  // namespace pin_state

namespace pin_op {
constexpr uint32_t kEnter = 0u;
constexpr uint32_t kEnable = 1u;
constexpr uint32_t kDisable = 2u;
constexpr uint32_t kChange = 3u;
}  // namespace pin_op

constexpr size_t kCommonHeaderSize = 12u;
constexpr size_t kOpenMsgSize = 16u;
constexpr size_t kOpenDoneSize = 16u;
constexpr size_t kCloseMsgSize = 12u;
constexpr size_t kCloseDoneSize = 16u;
constexpr size_t kFunctionErrorSize = 16u;
constexpr size_t kCommandHeaderSize = 48u;
constexpr size_t kCommandDoneHeaderSize = 48u;
constexpr size_t kIndicateHeaderSize = 44u;

// QMI constants (matching qmi_wire.hxx & qmi_services.hxx).
namespace qmi_k {
constexpr uint8_t kFlagRequest = 0x00u;
constexpr uint8_t kFlagResponse = 0x02u;
constexpr uint8_t kFlagIndication = 0x04u;
constexpr size_t kHeaderSize = 7u;
constexpr size_t kTlvHeaderSize = 3u;
constexpr uint8_t kTlvResultCode = 0x02u;
constexpr uint16_t kResultSuccess = 0x0000u;

constexpr uint32_t kSvcWds = 0x0001u;
constexpr uint32_t kSvcDms = 0x0002u;
constexpr uint32_t kSvcNas = 0x0003u;
constexpr uint32_t kSvcWms = 0x0005u;
constexpr uint32_t kSvcUim = 0x000Bu;
constexpr uint32_t kSvcWda = 0x001Au;
constexpr uint32_t kSvcDsd = 0x002Au;
constexpr uint32_t kSvcDpm = 0x002Fu;

constexpr uint16_t kDmsGetCaps = 0x0020u;
constexpr uint16_t kDmsGetRev = 0x0023u;
constexpr uint16_t kDmsGetMsisdn = 0x0024u;
constexpr uint16_t kDmsGetIds = 0x0025u;
constexpr uint16_t kDmsGetOpMode = 0x002Du;
constexpr uint16_t kDmsSetOpMode = 0x002Eu;
constexpr uint16_t kDmsGetSwVersion = 0x0051u;

constexpr uint16_t kUimReadTransparent = 0x0020u;
constexpr uint16_t kUimVerifyPin = 0x0026u;
constexpr uint16_t kUimUnblockPin = 0x0027u;
constexpr uint16_t kUimGetCardStatus = 0x002Fu;
constexpr uint16_t kUimSwitchSlot = 0x0046u;  // Binary-verified SM7325 UIM IDL: TLV 0x01 u8 logical, TLV 0x02 u32 physical
constexpr uint16_t kUimGetSlotsStatus = 0x0047u;

constexpr uint16_t kNasNetworkScan = 0x0021u;             // Binary-verified libqmiservices.so nas_qmi_idl_service_object_v01
constexpr uint16_t kNasInitiateNetworkRegister = 0x0022u; // Binary-verified libqmiservices.so: TLV 0x01 u8 (1=Auto,2=Manual), 0x10 5B, 0x11 u8, 0x12 u8
constexpr uint16_t kNasGetServingSystem = 0x0024u;
constexpr uint16_t kNasGetHomeNetwork = 0x0025u;
constexpr uint16_t kNasBindSubscription = 0x0045u;  // Binary-verified libqmiservices.so: TLV 0x01 u8 (0=Primary, 1=Secondary)
constexpr uint16_t kNasGetSysInfo = 0x004Du;
constexpr uint16_t kNasGetSignalInfo = 0x004Fu;

// WMS (0x05) — binary-verified SM7325 libqmiservices.so & libqcrilNr.so
constexpr uint16_t kWmsSetEventReport = 0x0001u;
constexpr uint16_t kWmsRawSend = 0x0020u;
constexpr uint16_t kWmsRawRead = 0x0022u;
constexpr uint16_t kWmsModifyTag = 0x0023u;
constexpr uint16_t kWmsDelete = 0x0024u;
constexpr uint16_t kWmsListMessages = 0x0031u;
constexpr uint16_t kWmsSetRoutes = 0x0032u;
constexpr uint16_t kWmsGetRoutes = 0x0033u;
constexpr uint16_t kWmsGetSmscAddress = 0x0034u;
constexpr uint16_t kWmsSetSmscAddress = 0x0035u;
constexpr uint16_t kWmsGetStoreMaxSize = 0x0036u;
constexpr uint16_t kWmsSendAck = 0x0037u;
constexpr uint16_t kWmsSetPrimaryClient = 0x0045u;
constexpr uint16_t kWmsGetServiceReadyStatus = 0x004Au;
constexpr uint16_t kWmsBindSubscription = 0x004Cu;

constexpr uint8_t kWmsStorageUim = 0u;
constexpr uint8_t kWmsStorageNv = 1u;
constexpr uint8_t kWmsStorageNone = 0xFFu;
constexpr uint8_t kWmsModeGw = 1u;
constexpr uint8_t kWmsFormatGwPp = 6u;
constexpr uint8_t kWmsTagMtRead = 0u;
constexpr uint8_t kWmsTagMtNotRead = 1u;
constexpr uint8_t kWmsTagMoSent = 2u;
constexpr uint8_t kWmsTagMoNotSent = 3u;

constexpr uint16_t kDsdGetSystemStatus = 0x0024u;
constexpr uint16_t kDsdSwitchDds = 0x004Eu;       // Binary-verified libqcrilNr.so 0xe291f8: TLV 0x01 u32 (1=Pri,2=Sec), TLV 0x10 u32 (0=Permanent)
constexpr uint16_t kDsdGetCurrentDds = 0x004Fu;   // Binary-verified libqcrilNr.so 0xe1a370: resp TLV 0x10 u32 (1=Pri,2=Sec)
constexpr uint32_t kDsdSubsPrimary = 1u;
constexpr uint32_t kDsdSubsSecondary = 2u;
constexpr uint32_t kDsdSwitchPermanent = 0u;

constexpr uint16_t kWdsStartNetwork = 0x0020u;
constexpr uint16_t kWdsStopNetwork = 0x0021u;
constexpr uint16_t kWdsModifyProfile = 0x0028u;
constexpr uint16_t kWdsGetProfileList = 0x002Au;
constexpr uint16_t kWdsGetProfileSettings = 0x002Bu;
constexpr uint16_t kWdsGetRuntimeSettings = 0x002Du;
constexpr uint16_t kWdsSetIpFamilyPref = 0x004Du;
constexpr uint16_t kWdsSetLteAttachPdnList = 0x0093u;
constexpr uint16_t kWdsGetLteAttachPdnList = 0x0094u;
constexpr uint16_t kWdsBindMuxDataPort = 0x00A2u;
constexpr uint16_t kWdsBindSubscription = 0x00AFu;  // Binary-verified libqmiservices.so: TLV 0x01 u32 (1=Primary, 2=Secondary)
constexpr uint32_t kWdsSubsPrimary = 1u;
constexpr uint32_t kWdsSubsSecondary = 2u;

constexpr uint16_t kWdaSetDataFormat = 0x0020u;
constexpr uint16_t kDpmOpenPort = 0x0020u;

// Binary-verified from Nothing Phone (1) stock libdsutils.so::ds_get_epid @ 0x11cc8 ("rmnet_ipa"):
//   DATA_EP_TYPE_EMBEDDED = 0x04, epid/iface_id = 0x01.
// (0x02 is DATA_EP_TYPE_HSUSB, 0x03 is PCIE, 0x05 is BAM_DMUX.)
constexpr uint32_t kEpTypeEmbedded = 0x04u;
constexpr uint32_t kDefaultIfaceId = 0x01u;
// Linux rmnet_ipa.c RMNET_IOCTL_GET_EP_PAIR + ipa_hw_v4_11.hxx::kSpacewarPipes:
//   consumer_pipe_num = IPA_CLIENT_APPS_LAN_WAN_PROD (ep=2, AP_MODEM_TX)
//   producer_pipe_num = IPA_CLIENT_APPS_WAN_CONS     (ep=16, AP_MODEM_RX)
constexpr uint32_t kDefaultConsumerPipe = 2u;
constexpr uint32_t kDefaultProducerPipe = 16u;
constexpr uint32_t kWdaLinkProtoRawIp = 0x02u;
constexpr uint32_t kWdaAggQmapV5 = 0x09u;
constexpr uint32_t kDefaultDlMaxDatagrams = 16u;   // Matches EpiIpa ep=16 pkt_limit=16
constexpr uint32_t kDefaultDlMaxSize = 15360u;     // Matches EpiIpa ep=16 aggr_byte_limit=15 KiB (buf_size=16384)
constexpr uint32_t kDefaultUlMaxDatagrams = 1u;    // Matches EpiIpa ep=2 kIpaEpAggrDisable
constexpr uint32_t kDefaultUlMaxSize = 2048u;      // Single UL QMAPv5 frame
constexpr uint32_t kWdsClientTypeTethered = 0x01u;
constexpr uint8_t kWdsProfileType3gpp = 0x00u;

// WDS runtime settings requested bitmask.
constexpr uint32_t kWdsRuntimeMask =
    0x00000010u |  // DNS addr
    0x00000080u |  // IP family
    0x00000100u |  // IP address
    0x00000200u |  // Gateway
    0x00002000u;   // MTU
}  // namespace qmi_k

// ============================================================================
// Pure Integer Signal Conversion Helpers (Zero FP!)
// ============================================================================
inline uint32_t RsrpToMbimRssi(int16_t rsrp_dbm) noexcept {
    if (rsrp_dbm <= -140) return 0u;
    if (rsrp_dbm >= -44) return 31u;
    return static_cast<uint32_t>((static_cast<int32_t>(rsrp_dbm) + 140) * 31 / 96);
}

inline uint32_t DbmToMbimRssi(int8_t rssi_dbm) noexcept {
    if (rssi_dbm >= 0) return 99u;
    if (rssi_dbm <= -113) return 0u;
    if (rssi_dbm >= -51) return 31u;
    return static_cast<uint32_t>((static_cast<int32_t>(rssi_dbm) + 113) / 2);
}

// ============================================================================
// Zero-Alloc MBIM Offset/Length Validator & 4-Byte-Aligned Buffer Builder
// ============================================================================
inline bool ValidateOlPair(size_t info_buf_size, uint32_t offset, uint32_t size) noexcept {
    if (size == 0u) return offset == 0u || ((offset & 3u) == 0u && offset <= info_buf_size);
    if ((offset & 3u) != 0u) return false;
    if (offset > info_buf_size) return false;
    if (size > info_buf_size - offset) return false;
    return true;
}

inline bool ReadUtf16LeAsAscii(const uint8_t* info, size_t info_len, uint32_t offset, uint32_t size,
                               char* out, size_t out_cap, size_t& out_len) noexcept {
    out_len = 0;
    if (out_cap == 0) return false;
    out[0] = '\0';
    if (!ValidateOlPair(info_len, offset, size)) return false;
    if ((size & 1u) != 0u) return false;
    if (size == 0u) return true;
    if (!info) return false;
    const size_t chars = size / 2u;
    if (chars >= out_cap) return false;
    for (size_t i = 0; i < chars; ++i) {
        const uint16_t ch = LoadU16(info + offset + i * 2u);
        out[i] = (ch < 128u) ? static_cast<char>(ch) : '?';
    }
    out[chars] = '\0';
    out_len = chars;
    return true;
}

class InfoBufWriter {
public:
    InfoBufWriter(uint8_t* buf, size_t cap, size_t fixed_hdr_size) noexcept
        : m_buf(buf), m_cap(cap), m_len(0), m_ok(false) {
        const size_t aligned = (fixed_hdr_size + 3u) & ~size_t(3u);
        if (m_buf && aligned <= m_cap) {
            memset(m_buf, 0, aligned);
            m_len = aligned;
            m_ok = true;
        }
    }

    bool Ok() const noexcept { return m_ok; }
    size_t Size() const noexcept { return m_len; }

    bool PutU32(size_t offset, uint32_t value) noexcept {
        if (!m_ok || offset > m_len || m_len - offset < 4u) {
            m_ok = false;
            return false;
        }
        StoreU32(m_buf + offset, value);
        return true;
    }

    bool PutU64(size_t offset, uint64_t value) noexcept {
        if (!m_ok || offset > m_len || m_len - offset < 8u) {
            m_ok = false;
            return false;
        }
        StoreU64(m_buf + offset, value);
        return true;
    }

    bool PutU16(size_t offset, uint16_t value) noexcept {
        if (!m_ok || offset > m_len || m_len - offset < 2u) {
            m_ok = false;
            return false;
        }
        StoreU16(m_buf + offset, value);
        return true;
    }

    bool PutBytes(size_t offset, const uint8_t* data, size_t len) noexcept {
        if (!m_ok || offset > m_len || m_len - offset < len || (len > 0 && !data)) {
            m_ok = false;
            return false;
        }
        if (len > 0) memcpy(m_buf + offset, data, len);
        return true;
    }

    bool ReserveAligned(size_t len, uint32_t& out_offset) noexcept {
        if (!m_ok) return false;
        if (!Align4()) return false;
        if (len > m_cap - m_len) {
            m_ok = false;
            return false;
        }
        out_offset = static_cast<uint32_t>(m_len);
        if (len > 0) memset(m_buf + m_len, 0, len);
        m_len += len;
        return Align4();
    }

    bool AppendRaw(size_t ol_offset, const uint8_t* data, size_t len) noexcept {
        if (!m_ok || ol_offset > m_len || m_len - ol_offset < 8u) {
            m_ok = false;
            return false;
        }
        if (len == 0u) {
            StoreU32(m_buf + ol_offset, 0u);
            StoreU32(m_buf + ol_offset + 4u, 0u);
            return true;
        }
        if (!data) {
            m_ok = false;
            return false;
        }
        uint32_t off = 0;
        if (!ReserveAligned(len, off)) return false;
        memcpy(m_buf + off, data, len);
        StoreU32(m_buf + ol_offset, off);
        StoreU32(m_buf + ol_offset + 4u, static_cast<uint32_t>(len));
        return true;
    }

    bool AppendAsciiUtf16Le(size_t ol_offset, const char* ascii) noexcept {
        if (!m_ok || ol_offset > m_len || m_len - ol_offset < 8u) {
            m_ok = false;
            return false;
        }
        if (!ascii || ascii[0] == '\0') {
            StoreU32(m_buf + ol_offset, 0u);
            StoreU32(m_buf + ol_offset + 4u, 0u);
            return true;
        }
        const size_t n = strlen(ascii);
        if (n > (m_cap / 2u)) {
            m_ok = false;
            return false;
        }
        const size_t bytes = n * 2u;
        uint32_t off = 0;
        if (!ReserveAligned(bytes, off)) return false;
        for (size_t i = 0; i < n; ++i) {
            m_buf[off + i * 2u] = static_cast<uint8_t>(ascii[i]);
            m_buf[off + i * 2u + 1u] = 0u;
        }
        StoreU32(m_buf + ol_offset, off);
        StoreU32(m_buf + ol_offset + 4u, static_cast<uint32_t>(bytes));
        return true;
    }

    bool AppendRawAt(const uint8_t* data, size_t len, uint32_t& out_offset) noexcept {
        if (!ReserveAligned(len, out_offset)) return false;
        if (len > 0) memcpy(m_buf + out_offset, data, len);
        return true;
    }

private:
    bool Align4() noexcept {
        const size_t pad = (4u - (m_len & 3u)) & 3u;
        if (pad > m_cap - m_len) {
            m_ok = false;
            return false;
        }
        for (size_t i = 0; i < pad; ++i) m_buf[m_len++] = 0u;
        return true;
    }

    uint8_t* m_buf;
    size_t m_cap;
    size_t m_len;
    bool m_ok;
};

// ============================================================================
// Zero-Alloc QMI Message Builder & TLV Scanner
// ============================================================================
class QmiBuilder {
public:
    QmiBuilder(uint8_t* buf, size_t cap, uint8_t flags, uint16_t txn_id, uint16_t msg_id) noexcept
        : m_buf(buf), m_cap(cap), m_len(0), m_ok(false) {
        if (m_buf && m_cap >= qmi_k::kHeaderSize) {
            m_buf[0] = flags;
            StoreU16(m_buf + 1, txn_id);
            StoreU16(m_buf + 3, msg_id);
            StoreU16(m_buf + 5, 0u);
            m_len = qmi_k::kHeaderSize;
            m_ok = true;
        }
    }

    bool Ok() const noexcept { return m_ok; }
    size_t Size() const noexcept { return m_len; }

    QmiBuilder& AddTlv(uint8_t type, const uint8_t* data, size_t len) noexcept {
        if (!m_ok) return *this;
        if (len > 0xFFFFu || (len > 0 && !data)) {
            m_ok = false;
            return *this;
        }
        const size_t cur_tlv = m_len - qmi_k::kHeaderSize;
        if (cur_tlv + qmi_k::kTlvHeaderSize + len > 0xFFFFu || m_cap - m_len < qmi_k::kTlvHeaderSize + len) {
            m_ok = false;
            return *this;
        }
        m_buf[m_len] = type;
        StoreU16(m_buf + m_len + 1u, static_cast<uint16_t>(len));
        if (len > 0) memcpy(m_buf + m_len + qmi_k::kTlvHeaderSize, data, len);
        m_len += qmi_k::kTlvHeaderSize + len;
        StoreU16(m_buf + 5u, static_cast<uint16_t>(m_len - qmi_k::kHeaderSize));
        return *this;
    }

    QmiBuilder& AddU8(uint8_t type, uint8_t v) noexcept { return AddTlv(type, &v, 1u); }

    QmiBuilder& AddU16(uint8_t type, uint16_t v) noexcept {
        uint8_t b[2];
        StoreU16(b, v);
        return AddTlv(type, b, sizeof(b));
    }

    QmiBuilder& AddU32(uint8_t type, uint32_t v) noexcept {
        uint8_t b[4];
        StoreU32(b, v);
        return AddTlv(type, b, sizeof(b));
    }

    QmiBuilder& AddString(uint8_t type, const char* s) noexcept {
        if (!s) return AddTlv(type, nullptr, 0u);
        return AddTlv(type, reinterpret_cast<const uint8_t*>(s), strlen(s));
    }

private:
    uint8_t* m_buf;
    size_t m_cap;
    size_t m_len;
    bool m_ok;
};

struct QmiTlv {
    const uint8_t* data = nullptr;
    uint16_t len = 0;
};

struct QmiHeader {
    uint8_t flags = 0;
    uint16_t txn_id = 0;
    uint16_t msg_id = 0;
    uint16_t tlv_len = 0;
};

inline bool QmiValidateAndParseHeader(const uint8_t* msg, size_t len, QmiHeader& hdr) noexcept {
    if (!msg || len < qmi_k::kHeaderSize) return false;
    hdr.flags = msg[0];
    hdr.txn_id = LoadU16(msg + 1u);
    hdr.msg_id = LoadU16(msg + 3u);
    hdr.tlv_len = LoadU16(msg + 5u);
    if (len != qmi_k::kHeaderSize + static_cast<size_t>(hdr.tlv_len)) return false;
    // Validate TLV walk so callers can never read out of bounds.
    size_t pos = qmi_k::kHeaderSize;
    while (pos < len) {
        if (len - pos < qmi_k::kTlvHeaderSize) return false;
        const uint16_t tl = LoadU16(msg + pos + 1u);
        pos += qmi_k::kTlvHeaderSize;
        if (len - pos < tl) return false;
        pos += tl;
    }
    return true;
}

inline bool QmiFindTlv(const uint8_t* msg, size_t len, uint8_t type, QmiTlv& out) noexcept {
    out = QmiTlv{};
    if (!msg || len < qmi_k::kHeaderSize) return false;
    size_t pos = qmi_k::kHeaderSize;
    while (pos + qmi_k::kTlvHeaderSize <= len) {
        const uint8_t t = msg[pos];
        const uint16_t tl = LoadU16(msg + pos + 1u);
        pos += qmi_k::kTlvHeaderSize;
        if (len - pos < tl) return false;
        if (t == type) {
            out.data = msg + pos;
            out.len = tl;
            return true;
        }
        pos += tl;
    }
    return false;
}

inline bool QmiParseResult(const uint8_t* msg, size_t len, uint16_t& result_out, uint16_t& error_out) noexcept {
    QmiTlv rc{};
    if (!QmiFindTlv(msg, len, qmi_k::kTlvResultCode, rc) || rc.len != 4u) return false;
    result_out = LoadU16(rc.data);
    error_out = LoadU16(rc.data + 2u);
    return true;
}

inline void CopyTlvString(const QmiTlv& t, char* out, size_t cap) noexcept {
    if (cap == 0) return;
    size_t n = t.len;
    while (n > 0 && t.data[n - 1u] == 0u) --n;
    if (n >= cap) n = cap - 1u;
    if (n > 0) memcpy(out, t.data, n);
    out[n] = '\0';
}

inline void DecodeSwappedBcd(const uint8_t* raw, size_t raw_len, char* out, size_t cap) noexcept {
    if (cap == 0) return;
    size_t pos = 0;
    for (size_t i = 0; i < raw_len && pos + 1u < cap; ++i) {
        const uint8_t lo = raw[i] & 0x0Fu;
        const uint8_t hi = (raw[i] >> 4) & 0x0Fu;
        if (lo <= 9u && pos + 1u < cap) out[pos++] = static_cast<char>('0' + lo);
        if (hi <= 9u && pos + 1u < cap) out[pos++] = static_cast<char>('0' + hi);
    }
    out[pos] = '\0';
}

inline void DecodeEfImsi(const uint8_t* raw, size_t raw_len, char* out, size_t cap) noexcept {
    if (cap == 0) return;
    out[0] = '\0';
    if (!raw || raw_len < 2u) return;
    const size_t n = raw[0];
    if (n == 0u || n > raw_len - 1u) return;
    size_t pos = 0;
    const uint8_t first = (raw[1] >> 4) & 0x0Fu;
    if (first <= 9u && pos + 1u < cap) out[pos++] = static_cast<char>('0' + first);
    for (size_t i = 2u; i < 1u + n && pos + 1u < cap; ++i) {
        const uint8_t lo = raw[i] & 0x0Fu;
        const uint8_t hi = (raw[i] >> 4) & 0x0Fu;
        if (lo <= 9u && pos + 1u < cap) out[pos++] = static_cast<char>('0' + lo);
        if (hi <= 9u && pos + 1u < cap) out[pos++] = static_cast<char>('0' + hi);
    }
    out[pos] = '\0';
}

// ============================================================================
// Abstract Synchronous QMI Invoker (Mock in Host Tests, \Device\IPC in KMDF)
// ============================================================================
class IQmiInvoker {
public:
    virtual bool Call(uint32_t service_id, uint16_t msg_id, const uint8_t* req, size_t req_len,
                      uint8_t* resp, size_t resp_cap, size_t& resp_len, uint32_t timeout_ms) noexcept = 0;

    // Scoped call for services that maintain per-client state (e.g., QMI WDS IPv4 vs IPv6 per PDN).
    // Default routes through Call() for single-port transports.
    virtual bool CallScoped(uint32_t service_id, uint8_t scope_id, uint16_t msg_id,
                            const uint8_t* req, size_t req_len,
                            uint8_t* resp, size_t resp_cap, size_t& resp_len, uint32_t timeout_ms) noexcept {
        (void)scope_id;
        return Call(service_id, msg_id, req, req_len, resp, resp_cap, resp_len, timeout_ms);
    }

    // Dedicated persistent WMS (0x05) port call (preserves primary-client state & indications).
    virtual bool CallWms(uint16_t msg_id, const uint8_t* req, size_t req_len,
                         uint8_t* resp, size_t resp_cap, size_t& resp_len, uint32_t timeout_ms) noexcept {
        return Call(qmi_k::kSvcWms, msg_id, req, req_len, resp, resp_cap, resp_len, timeout_ms);
    }

    // Non-blocking pop of one queued QMI WMS indication (flags == 0x04).
    virtual bool PopWmsIndication(uint8_t* out, size_t out_cap, size_t& out_len) noexcept {
        (void)out;
        (void)out_cap;
        out_len = 0u;
        return false;
    }

    // Bounded wait used between DMS operating mode transitions (5->1->0). No-op in host tests.
    virtual void SleepMs(uint32_t ms) noexcept { (void)ms; }

protected:
    ~IQmiInvoker() = default;
};

// ============================================================================
// MBIM Fragment Reassembler & Splitter (Zero Allocations)
// ============================================================================
enum class ReassembleStatus : uint8_t {
    Complete = 0,
    NeedMoreFragments,
    ErrorLengthMismatch,
    ErrorOutOfSequence,
    ErrorDuplicatedOrBadTid,
    ErrorMaxTransfer,
    ErrorUnknownMessage,
};

class MbimFragmentReassembler {
public:
    void Reset() noexcept {
        m_active = false;
        m_txn_id = 0;
        m_total_frags = 0;
        m_next_frag = 0;
        m_assembled_len = 0;
        m_msg_type = 0;
    }

    // Feeds one raw MBIM control message fragment.
    // On Complete, out_msg points to either the input buffer (single fragment fast path)
    // or the internal reassembled buffer (multi-fragment command).
    ReassembleStatus Push(const uint8_t* frag, size_t frag_len, const uint8_t*& out_msg, size_t& out_len) noexcept {
        out_msg = nullptr;
        out_len = 0;
        if (!frag || frag_len < kCommonHeaderSize) {
            Reset();
            return ReassembleStatus::ErrorLengthMismatch;
        }
        const uint32_t mtype = LoadU32(frag + 0u);
        const uint32_t mlen = LoadU32(frag + 4u);
        const uint32_t txn_id = LoadU32(frag + 8u);
        if (mlen != frag_len) {
            Reset();
            return ReassembleStatus::ErrorLengthMismatch;
        }

        // Non-fragmented control messages.
        if (mtype == msg_type::kOpen || mtype == msg_type::kClose) {
            Reset();
            out_msg = frag;
            out_len = frag_len;
            return ReassembleStatus::Complete;
        }
        if (mtype != msg_type::kCommand) {
            Reset();
            return ReassembleStatus::ErrorUnknownMessage;
        }

        // Fragmented message header requires at least 20 bytes (12 common + 8 fragment).
        if (frag_len < 20u) {
            Reset();
            return ReassembleStatus::ErrorLengthMismatch;
        }
        const uint32_t total = LoadU32(frag + 12u);
        const uint32_t current = LoadU32(frag + 16u);
        if (total == 0u || current >= total) {
            Reset();
            return ReassembleStatus::ErrorOutOfSequence;
        }

        // Single-fragment fast path.
        if (total == 1u) {
            Reset();
            if (frag_len < kCommandHeaderSize) return ReassembleStatus::ErrorLengthMismatch;
            const uint32_t info_len = LoadU32(frag + 44u);
            if (frag_len - kCommandHeaderSize != info_len) return ReassembleStatus::ErrorLengthMismatch;
            out_msg = frag;
            out_len = frag_len;
            return ReassembleStatus::Complete;
        }

        // Multi-fragment reassembly.
        if (current == 0u) {
            Reset();
            if (frag_len < kCommandHeaderSize || frag_len > kMaxAssembledMbimSize) {
                return ReassembleStatus::ErrorMaxTransfer;
            }
            memcpy(m_buf, frag, frag_len);
            m_active = true;
            m_msg_type = mtype;
            m_txn_id = txn_id;
            m_total_frags = total;
            m_next_frag = 1u;
            m_assembled_len = frag_len;
            return ReassembleStatus::NeedMoreFragments;
        }

        if (!m_active || mtype != m_msg_type || txn_id != m_txn_id || total != m_total_frags ||
            current != m_next_frag) {
            Reset();
            return ReassembleStatus::ErrorOutOfSequence;
        }

        const size_t payload_len = frag_len - 20u;
        if (payload_len > kMaxAssembledMbimSize - m_assembled_len) {
            Reset();
            return ReassembleStatus::ErrorMaxTransfer;
        }
        if (payload_len > 0u) {
            memcpy(m_buf + m_assembled_len, frag + 20u, payload_len);
            m_assembled_len += payload_len;
        }
        ++m_next_frag;
        if (m_next_frag < m_total_frags) {
            return ReassembleStatus::NeedMoreFragments;
        }

        // Finalize single contiguous MBIM_COMMAND_MSG header.
        if (m_assembled_len < kCommandHeaderSize) {
            Reset();
            return ReassembleStatus::ErrorLengthMismatch;
        }
        const uint32_t declared_info_len = LoadU32(m_buf + 44u);
        if (m_assembled_len - kCommandHeaderSize != declared_info_len) {
            Reset();
            return ReassembleStatus::ErrorLengthMismatch;
        }
        StoreU32(m_buf + 4u, static_cast<uint32_t>(m_assembled_len));
        StoreU32(m_buf + 12u, 1u);
        StoreU32(m_buf + 16u, 0u);
        out_msg = m_buf;
        out_len = m_assembled_len;
        m_active = false;
        return ReassembleStatus::Complete;
    }

private:
    bool m_active = false;
    uint32_t m_msg_type = 0;
    uint32_t m_txn_id = 0;
    uint32_t m_total_frags = 0;
    uint32_t m_next_frag = 0;
    size_t m_assembled_len = 0;
    uint8_t m_buf[kMaxAssembledMbimSize] = {};
};

// Splits a complete outgoing MBIM_COMMAND_DONE / MBIM_INDICATE_STATUS message into fragments <= max_frag.
template <typename EmitFn>
inline bool SplitMbimMessage(const uint8_t* msg, size_t msg_len, uint32_t max_frag, EmitFn&& emit) noexcept {
    if (!msg || msg_len < kCommonHeaderSize || max_frag < 64u) return false;
    const uint32_t mtype = LoadU32(msg + 0u);
    if (msg_len <= max_frag ||
        (mtype != msg_type::kCommandDone && mtype != msg_type::kIndicateStatus && mtype != msg_type::kCommand)) {
        if (msg_len > max_frag) return false;
        return emit(msg, msg_len);
    }

    const size_t body_len = msg_len - 20u;
    const size_t max_body_per_frag = static_cast<size_t>(max_frag) - 20u;
    const uint32_t total_frags =
        static_cast<uint32_t>((body_len + max_body_per_frag - 1u) / max_body_per_frag);
    if (total_frags == 0u || total_frags > 64u) return false;

    uint8_t frag[kMaxControlTransfer];
    if (max_frag > sizeof(frag)) return false;

    size_t offset = 20u;
    for (uint32_t idx = 0; idx < total_frags; ++idx) {
        const size_t rem = msg_len - offset;
        const size_t chunk = (rem > max_body_per_frag) ? max_body_per_frag : rem;
        const size_t frag_len = 20u + chunk;
        memcpy(frag, msg, 12u);
        StoreU32(frag + 4u, static_cast<uint32_t>(frag_len));
        StoreU32(frag + 12u, total_frags);
        StoreU32(frag + 16u, idx);
        if (chunk > 0u) memcpy(frag + 20u, msg + offset, chunk);
        if (!emit(frag, frag_len)) return false;
        offset += chunk;
    }
    return true;
}

// ============================================================================
// Pure QMAPv5 TX/RX Helpers (Zero Allocations, Zero FP, NET_RING-Ready)
// ============================================================================
constexpr size_t kQmapHeaderSize = 4u;
constexpr size_t kQmapV5CsumExtSize = 8u;
constexpr uint8_t kQmapV5HdrTypeCsum = 0x01u;

inline bool SessionIdToMuxId(uint32_t session_id, uint8_t& out_mux) noexcept {
    if (session_id >= kMaxSessions) return false;
    out_mux = static_cast<uint8_t>(kQmapMuxIdBase + session_id);
    return true;
}

inline bool MuxIdToSessionId(uint8_t mux_id, uint32_t& out_session_id) noexcept {
    if (mux_id < kQmapMuxIdBase || mux_id >= static_cast<uint8_t>(kQmapMuxIdBase + kMaxSessions)) {
        return false;
    }
    out_session_id = static_cast<uint32_t>(mux_id - kQmapMuxIdBase);
    return true;
}

inline uint8_t DetectIpVersion(const uint8_t* ip_data, size_t ip_len) noexcept {
    if (!ip_data || ip_len < 20u) return 0u;
    const uint8_t ver = static_cast<uint8_t>((ip_data[0] >> 4) & 0x0Fu);
    if (ver == 4u) {
        const uint8_t ihl = static_cast<uint8_t>((ip_data[0] & 0x0Fu) * 4u);
        return (ihl >= 20u && ip_len >= ihl) ? 4u : 0u;
    }
    if (ver == 6u) {
        return (ip_len >= 40u) ? 6u : 0u;
    }
    return 0u;
}

inline bool QmapEncodeTxPacket(uint32_t session_id, const uint8_t* ip_data, size_t ip_len, bool align_4,
                               uint8_t* out_buf, size_t out_cap, size_t& out_len) noexcept {
    out_len = 0;
    uint8_t mux_id = 0;
    if (!SessionIdToMuxId(session_id, mux_id)) return false;
    if (!ip_data || ip_len == 0u || !out_buf) return false;
    const uint8_t pad = align_4 ? static_cast<uint8_t>((4u - (ip_len & 3u)) & 3u) : 0u;
    const size_t payload_len = ip_len + pad;
    if (payload_len > 0xFFFFu || out_cap < kQmapHeaderSize + payload_len) return false;
    out_buf[0] = static_cast<uint8_t>(pad & 0x3Fu);  // cd=0, next_hdr=0
    out_buf[1] = mux_id;
    StoreBe16(out_buf + 2u, static_cast<uint16_t>(payload_len));
    memcpy(out_buf + kQmapHeaderSize, ip_data, ip_len);
    if (pad > 0u) memset(out_buf + kQmapHeaderSize + ip_len, 0, pad);
    out_len = kQmapHeaderSize + payload_len;
    return true;
}

enum class QmapRxStatus : uint8_t {
    Ok = 0,
    TruncatedHeader,
    TruncatedPayload,
    ZeroPayload,
    InvalidPadding,
    InvalidExtension,
};

using QmapRxPacketCallback = void (*)(void* ctx, uint32_t session_id, uint8_t mux_id,
                                      const uint8_t* ip_data, size_t ip_len) noexcept;

inline QmapRxStatus QmapDemuxRxBuffer(const uint8_t* buf, size_t buf_len,
                                      QmapRxPacketCallback on_pkt, void* ctx,
                                      size_t& out_data_pkts, size_t& out_ctrl_pkts) noexcept {
    out_data_pkts = 0;
    out_ctrl_pkts = 0;
    if (!buf && buf_len > 0u) return QmapRxStatus::TruncatedHeader;

    size_t pos = 0;
    while (pos < buf_len) {
        if (buf_len - pos < kQmapHeaderSize) return QmapRxStatus::TruncatedHeader;
        const uint8_t b0 = buf[pos];
        const bool cd_bit = (b0 & 0x80u) != 0u;
        const bool next_hdr = (b0 & 0x40u) != 0u;
        const uint8_t pad_len = static_cast<uint8_t>(b0 & 0x3Fu);
        const uint8_t mux_id = buf[pos + 1u];
        const uint16_t payload_len = LoadBe16(buf + pos + 2u);
        pos += kQmapHeaderSize;

        if (payload_len == 0u) return QmapRxStatus::ZeroPayload;
        if (buf_len - pos < payload_len) return QmapRxStatus::TruncatedPayload;

        const uint8_t* body = buf + pos;
        pos += payload_len;

        if (cd_bit) {
            if (pad_len > payload_len) return QmapRxStatus::InvalidPadding;
            ++out_ctrl_pkts;
            continue;
        }
        if (pad_len > payload_len) return QmapRxStatus::InvalidPadding;

        size_t off = 0;
        const size_t end = static_cast<size_t>(payload_len) - pad_len;
        if (next_hdr) {
            if (end - off < kQmapV5CsumExtSize) return QmapRxStatus::InvalidExtension;
            const bool ext_next = (body[off] & 0x80u) != 0u;
            const uint8_t hdr_type = static_cast<uint8_t>(body[off] & 0x7Fu);
            if (ext_next || hdr_type != kQmapV5HdrTypeCsum) return QmapRxStatus::InvalidExtension;
            off += kQmapV5CsumExtSize;
        }

        uint32_t session_id = 0;
        if (MuxIdToSessionId(mux_id, session_id) && on_pkt && end > off) {
            on_pkt(ctx, session_id, mux_id, body + off, end - off);
        }
        ++out_data_pkts;
    }
    return QmapRxStatus::Ok;
}

// ============================================================================
// Runtime IP Configuration Cache (for MBIM_CID_IP_CONFIGURATION & NetAdapterCx)
// ============================================================================
struct RuntimeIpConfig {
    bool has_v4 = false;
    uint8_t v4_addr[4] = {};
    uint32_t v4_prefix = 0;
    bool has_v4_gw = false;
    uint8_t v4_gw[4] = {};
    uint32_t v4_dns_count = 0;
    uint8_t v4_dns[2][4] = {};
    uint32_t v4_mtu = 0;

    bool has_v6 = false;
    uint8_t v6_addr[16] = {};
    uint32_t v6_prefix = 0;
    bool has_v6_gw = false;
    uint8_t v6_gw[16] = {};
    uint32_t v6_dns_count = 0;
    uint8_t v6_dns[2][16] = {};
    uint32_t v6_mtu = 0;
};

struct SessionState {
    bool active = false;
    uint32_t ip_type = ip_type::kDefault;
    uint8_t context_type[kUuidSize] = {};
    uint32_t pkt_handle_v4 = 0;
    uint32_t pkt_handle_v6 = 0;
    uint32_t last_nw_error = 0;
    uint64_t uplink_bps = 50000000ULL;
    uint64_t downlink_bps = 300000000ULL;
    uint32_t mtu = kDefaultMtu;
};

// Optional hook invoked when MBIM_CID_CONNECT activates/deactivates a session.
using SessionStateCallback = void (*)(void* ctx, uint32_t session_id, bool active,
                                      uint64_t ul_bps, uint64_t dl_bps, uint32_t mtu) noexcept;

// Cached LTE Attach APN context (never pre-populated with carrier credentials).
struct LteAttachContextCache {
    bool valid = false;
    uint32_t ip_type = ip_type::kIpv4v6;
    uint32_t auth_proto = 0u;  // MBIM_AUTH_PROTOCOL: 0=None, 1=PAP, 2=CHAP, 3=MsChapV2
    uint32_t source = 1u;      // MBIMMsContextSourceAdmin = 1
    char apn[104] = {};
    char user[64] = {};
    char pass[64] = {};
};

// Zero-FP integer diagnostics exported by EpiMbb.sys to HKLM\...\Services\EpiMbb\Parameters.
struct EngineDiag {
    uint32_t ready_state = 0u;
    uint32_t uim_fetch_ok = 0u;
    uint32_t uim_card_state = 0u;
    uint32_t uim_app_state = 0u;
    uint32_t uim_qmi_result = 0u;
    uint32_t uim_qmi_error = 0u;
    uint32_t op_mode = 0xFFu;
    uint32_t last_set_radio_sw = 0xFFu;
    uint32_t last_set_radio_res = 0xFFFFFFFFu;
    uint32_t imsi_len = 0u;
    uint32_t iccid_len = 0u;
    uint32_t home_plmn_ok = 0u;
    uint32_t reg_state = 0u;
    uint32_t sig_rssi = 99u;
    uint32_t ind_queued = 0u;
    uint32_t dpm_ok = 0u;
    uint32_t wda_ok = 0u;
    uint32_t bind_ok = 0u;
    uint32_t wds_start_ok = 0u;
    uint32_t wds_start_err = 0u;
    uint32_t attach_cfg_ok = 0u;
};

namespace ind_bit {
constexpr uint32_t kRadioState = 1u << 0;
constexpr uint32_t kSubscriberReady = 1u << 1;
constexpr uint32_t kHomeProvider = 1u << 2;
constexpr uint32_t kRegisterState = 1u << 3;
constexpr uint32_t kPacketService = 1u << 4;
constexpr uint32_t kSignalState = 1u << 5;
constexpr uint32_t kSubscriberReset = 1u << 6;
}  // namespace ind_bit

// ============================================================================
// MBIM 1.0 + MBIMEx 2.0/3.0 <-> QMI Control-Plane State Machine
// ============================================================================
class MbimQmiEngine {
public:
    explicit MbimQmiEngine(IQmiInvoker& qmi, uint16_t max_ex_version = kMbimExVersion20) noexcept
        : m_qmi(qmi), m_max_ex_version(max_ex_version), m_ex_version(max_ex_version) {
        Reset();
    }

    void Reset() noexcept {
        m_opened = false;
        m_max_control_transfer = kMaxControlTransfer;
        m_ex_version = m_max_ex_version;
        m_active_slot = 0u;
        m_active_logical_slot = 0u;
        m_slot_mapping_unknown = false;
        m_next_txn = 1u;
        m_data_port_opened = false;
        m_sig_interval = 0u;
        m_rssi_threshold = 0u;
        m_err_threshold = 0u;
        m_last_ready_state = ready_state::kNotInitialized;
        m_last_ind_reg_state = reg_state::kUnknown;
        m_last_ind_pkt_state = pkt_state::kDetached;
        m_last_ind_rssi = 99u;
        m_last_ind_home_ok = false;
        m_last_ind_op_mode = 0xFFu;
        m_pending_ind_mask = 0u;
        m_available_data_classes = data_class::kNone;
        m_highest_data_class = data_class::kNone;
        m_wms_initialized = false;
        m_wms_storage = qmi_k::kWmsStorageUim;
        m_pending_sms_head = 0u;
        m_pending_sms_tail = 0u;
        m_pending_sms_count = 0u;
        m_last_imei[0] = '\0';
        WipeAttachCache();
        m_diag = EngineDiag{};
        memset(m_sessions, 0, sizeof(m_sessions));
    }

    void SetSessionCallback(SessionStateCallback cb, void* ctx) noexcept {
        m_session_cb = cb;
        m_session_ctx = ctx;
    }

    bool IsOpened() const noexcept { return m_opened; }
    uint16_t NegotiatedExVersion() const noexcept { return m_ex_version; }
    uint32_t ActiveSlot() const noexcept { return m_active_slot; }
    uint8_t ActiveLogicalSlot() const noexcept { return m_active_logical_slot; }
    bool IsSlotMappingUnknown() const noexcept { return m_slot_mapping_unknown; }
    const EngineDiag& Diagnostics() const noexcept { return m_diag; }
    bool HasPendingIndication() const noexcept {
        return m_opened && (m_pending_ind_mask != 0u || m_pending_sms_count > 0u);
    }
    const SessionState& GetSession(uint32_t id) const noexcept {
        return m_sessions[id < kMaxSessions ? id : 0u];
    }

    // Drains queued unsolicited QMI WMS_EVENT_REPORT_IND (0x0001) frames into MBIM SMS indications.
    bool ProcessWmsIndications() noexcept {
        if (!m_opened) return false;
        bool queued_any = false;
        for (unsigned iter = 0u; iter < 8u; ++iter) {
            size_t ind_len = 0u;
            if (!m_qmi.PopWmsIndication(m_wms_ind_buf, sizeof(m_wms_ind_buf), ind_len)) {
                break;
            }
            QmiHeader hdr{};
            if (!QmiValidateAndParseHeader(m_wms_ind_buf, ind_len, hdr)) continue;
            if (hdr.flags != qmi_k::kFlagIndication || hdr.msg_id != qmi_k::kWmsSetEventReport) continue;

            QmiTlv t11{};
            if (QmiFindTlv(m_wms_ind_buf, ind_len, 0x11u, t11) && t11.len >= 8u) {
                // transfer_route_mt_message: { u8 ack_ind, u32 txn_id LE, u8 format, u16 raw_len LE, u8 raw[] }
                const uint8_t ack_ind = t11.data[0u];
                const uint32_t wms_txn = LoadU32(t11.data + 1u);
                const uint8_t fmt = t11.data[5u];
                const uint16_t raw_len = LoadU16(t11.data + 6u);
                if (static_cast<size_t>(raw_len) <= static_cast<size_t>(t11.len - 8u)) {
                    if (ack_ind == 0u) {
                        QmiBuilder aqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsSendAck);
                        uint8_t ack_buf[6];
                        StoreU32(ack_buf + 0u, wms_txn);
                        ack_buf[4u] = 1u;  // WCDMA/3GPP protocol
                        ack_buf[5u] = (fmt == qmi_k::kWmsFormatGwPp) ? 1u : 0u;
                        aqb.AddTlv(0x01u, ack_buf, sizeof(ack_buf));
                        (void)CallWmsOk(qmi_k::kWmsSendAck, aqb);
                    }
                    if (fmt == qmi_k::kWmsFormatGwPp && raw_len > 0u && raw_len <= kMaxSmsPduBytes) {
                        PushPendingSmsRead(0u, 0u /* New */, t11.data + 8u, raw_len);
                        queued_any = true;
                    }
                }
                continue;
            }

            QmiTlv t10{};
            if (QmiFindTlv(m_wms_ind_buf, ind_len, 0x10u, t10) && t10.len >= 5u) {
                // mt_message: { u8 storage_type, u32 memory_index LE }
                const uint8_t storage = t10.data[0u];
                const uint32_t mem_idx = LoadU32(t10.data + 1u);
                if (mem_idx == 0xFFFFFFFFu) continue;

                QmiBuilder rqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsRawRead);
                uint8_t id_buf[5];
                id_buf[0u] = storage;
                StoreU32(id_buf + 1u, mem_idx);
                rqb.AddTlv(0x01u, id_buf, sizeof(id_buf));
                rqb.AddU8(0x10u, qmi_k::kWmsModeGw);
                size_t rlen = 0u;
                uint16_t res = 1u, err = 3u;
                if (CallWms(qmi_k::kWmsRawRead, rqb, rlen, res, err) && res == 0u) {
                    QmiTlv rt{};
                    if (QmiFindTlv(m_resp, rlen, 0x01u, rt) && rt.len >= 4u) {
                        const uint8_t tag = rt.data[0u];
                        const uint8_t fmt = rt.data[1u];
                        const uint16_t raw_len = LoadU16(rt.data + 2u);
                        if (fmt == qmi_k::kWmsFormatGwPp && raw_len > 0u &&
                            raw_len <= kMaxSmsPduBytes &&
                            static_cast<size_t>(raw_len) <= static_cast<size_t>(rt.len - 4u)) {
                            PushPendingSmsRead(mem_idx + 1u, MapQmiTagToMbimStatus(tag), rt.data + 4u, raw_len);
                            PushPendingSmsStoreStatus(0x02u /* NewMessage */, mem_idx + 1u);
                            queued_any = true;
                        }
                    }
                }
            }
        }
        return queued_any || HasPendingIndication();
    }

    // Periodic passive-level poll (serialized on single MBIM worker thread):
    // detects async MPSS transitions after Radio ON, Slot Switch, or cold-boot AMSS bring-up
    // (e.g. Searching -> Home, Detached -> Attached, signal bar changes) and queues unsolicited
    // MBIM_INDICATE_STATUS frames so WwanSvc / Windows Settings stay live without restarting.
    bool PollUnsolicitedUpdates() noexcept {
        if (!m_opened || m_slot_mapping_unknown) return false;

        (void)ProcessWmsIndications();

        uint8_t op_mode = 0xFFu;
        if (FetchDmsOpMode(op_mode)) {
            if (m_last_ind_op_mode != 0u && op_mode == 0u) {
                QueueIndications(ind_bit::kRadioState | ind_bit::kSubscriberReady | ind_bit::kHomeProvider |
                                 ind_bit::kRegisterState | ind_bit::kPacketService | ind_bit::kSignalState);
            } else if (m_last_ind_op_mode == 0u && op_mode != 0u) {
                QueueIndications(ind_bit::kRadioState);
            }
            m_last_ind_op_mode = op_mode;
        }

        uint32_t rstate = reg_state::kDeregistered, ps = pkt_state::kDetached, dc = data_class::kNone;
        uint64_t ul = 0, dl = 0;
        char plmn[12] = {}, op[64] = {};
        if (FetchServingAndDsd(rstate, ps, dc, ul, dl, plmn, sizeof(plmn), op, sizeof(op))) {
            if (rstate != m_last_ind_reg_state) {
                QueueIndications(ind_bit::kRegisterState);
                if (rstate == reg_state::kHome && !m_last_ind_home_ok) {
                    QueueIndications(ind_bit::kHomeProvider);
                }
            }
            if (ps != m_last_ind_pkt_state) {
                QueueIndications(ind_bit::kPacketService);
            }
        }

        const uint32_t rssi = FetchSignalRssi();
        const bool unk_changed = (rssi == 99u) != (m_last_ind_rssi == 99u);
        const int32_t diff = static_cast<int32_t>(rssi) - static_cast<int32_t>(m_last_ind_rssi);
        if (unk_changed || (rssi != 99u && (diff >= 2 || diff <= -2))) {
            QueueIndications(ind_bit::kSignalState);
        }
        return HasPendingIndication();
    }

    // Pops and serializes one queued unsolicited MBIM_INDICATE_STATUS frame (if any).
    bool PopPendingIndication(uint8_t* out_buf, size_t out_cap, size_t& out_len) noexcept {
        out_len = 0;
        if (!m_opened || !out_buf || out_cap < kIndicateHeaderSize ||
            (m_pending_ind_mask == 0u && m_pending_sms_count == 0u)) {
            return false;
        }
        uint8_t* dst = out_buf + kIndicateHeaderSize;
        const size_t dst_cap = out_cap - kIndicateHeaderSize;
        size_t dst_len = 0;

        if ((m_pending_ind_mask & ind_bit::kRadioState) != 0u) {
            m_pending_ind_mask &= ~ind_bit::kRadioState;
            if (QueryRadioState(dst, dst_cap, dst_len) == status::kSuccess) {
                return WriteIndicate(kUuidBasicConnect, cid::kRadioState, dst, dst_len, out_buf, out_cap, out_len);
            }
            return false;
        }
        if ((m_pending_ind_mask & ind_bit::kSubscriberReset) != 0u) {
            m_pending_ind_mask &= ~ind_bit::kSubscriberReset;
            InfoBufWriter w(dst, dst_cap, 28u);
            w.PutU32(0u, ready_state::kNotInitialized);
            w.AppendAsciiUtf16Le(4u, "");
            w.AppendAsciiUtf16Le(12u, "");
            w.PutU32(20u, 0u);
            w.PutU32(24u, 0u);
            if (w.Ok()) {
                return WriteIndicate(kUuidBasicConnect, cid::kSubscriberReadyStatus, dst, w.Size(), out_buf, out_cap, out_len);
            }
            return false;
        }
        if ((m_pending_ind_mask & ind_bit::kSubscriberReady) != 0u) {
            m_pending_ind_mask &= ~ind_bit::kSubscriberReady;
            if (BuildSubscriberReady(dst, dst_cap, dst_len) == status::kSuccess) {
                return WriteIndicate(kUuidBasicConnect, cid::kSubscriberReadyStatus, dst, dst_len, out_buf, out_cap, out_len);
            }
            return false;
        }
        if ((m_pending_ind_mask & ind_bit::kHomeProvider) != 0u) {
            m_pending_ind_mask &= ~ind_bit::kHomeProvider;
            if (QueryHomeProvider(dst, dst_cap, dst_len) == status::kSuccess) {
                return WriteIndicate(kUuidBasicConnect, cid::kHomeProvider, dst, dst_len, out_buf, out_cap, out_len);
            }
            return false;
        }
        if ((m_pending_ind_mask & ind_bit::kRegisterState) != 0u) {
            m_pending_ind_mask &= ~ind_bit::kRegisterState;
            if (QueryRegisterState(dst, dst_cap, dst_len) == status::kSuccess) {
                return WriteIndicate(kUuidBasicConnect, cid::kRegisterState, dst, dst_len, out_buf, out_cap, out_len);
            }
            return false;
        }
        if ((m_pending_ind_mask & ind_bit::kPacketService) != 0u) {
            m_pending_ind_mask &= ~ind_bit::kPacketService;
            if (QueryPacketService(dst, dst_cap, dst_len) == status::kSuccess) {
                return WriteIndicate(kUuidBasicConnect, cid::kPacketService, dst, dst_len, out_buf, out_cap, out_len);
            }
            return false;
        }
        if ((m_pending_ind_mask & ind_bit::kSignalState) != 0u) {
            m_pending_ind_mask &= ~ind_bit::kSignalState;
            if (QuerySignalState(dst, dst_cap, dst_len) == status::kSuccess) {
                return WriteIndicate(kUuidBasicConnect, cid::kSignalState, dst, dst_len, out_buf, out_cap, out_len);
            }
            return false;
        }
        m_pending_ind_mask = 0u;
        if (m_pending_sms_count > 0u) {
            const PendingSmsInd& item = m_pending_sms[m_pending_sms_head];
            const bool is_store = item.is_store_status;
            const uint32_t msg_idx = item.msg_index;
            const uint32_t flag_or_st = item.flag_or_status;
            const uint32_t pdu_len = item.pdu_len;
            const uint8_t* pdu = item.pdu;
            bool ok = false;
            if (is_store) {
                InfoBufWriter w(dst, dst_cap, 8u);
                w.PutU32(0u, flag_or_st);
                w.PutU32(4u, msg_idx);
                if (w.Ok()) {
                    ok = WriteIndicate(kUuidSms, cid::kSmsMessageStoreStatus, dst, w.Size(), out_buf, out_cap, out_len);
                }
            } else {
                const size_t rec_size = 16u + pdu_len;
                const size_t rec_aligned = (rec_size + 3u) & ~size_t(3u);
                if (16u + rec_aligned <= dst_cap) {
                    memset(dst, 0, 16u + rec_aligned);
                    StoreU32(dst + 0u, 0u);  // SmsFormat = PDU
                    StoreU32(dst + 4u, 1u);  // ElementCount = 1
                    StoreU32(dst + 8u, 16u);
                    StoreU32(dst + 12u, static_cast<uint32_t>(rec_size));
                    StoreU32(dst + 16u, msg_idx);
                    StoreU32(dst + 20u, flag_or_st);
                    StoreU32(dst + 24u, 16u);  // PduDataOffset relative to MBIM_SMS_PDU_RECORD
                    StoreU32(dst + 28u, pdu_len);
                    if (pdu_len > 0u) memcpy(dst + 32u, pdu, pdu_len);
                    ok = WriteIndicate(kUuidSms, cid::kSmsRead, dst, 16u + rec_aligned, out_buf, out_cap, out_len);
                }
            }
            m_pending_sms_head = static_cast<uint32_t>((m_pending_sms_head + 1u) % kMaxPendingSmsInds);
            --m_pending_sms_count;
            return ok;
        }
        return false;
    }

    // Dispatches one complete assembled MBIM control message and writes the response frame to out_buf.
    // Returns false only if out_buf is too small or msg is null.
    bool HandleMessage(const uint8_t* msg, size_t msg_len,
                       uint8_t* out_buf, size_t out_cap, size_t& out_len) noexcept {
        out_len = 0;
        if (!msg || !out_buf || msg_len < kCommonHeaderSize || out_cap < kFunctionErrorSize) {
            return false;
        }

        const uint32_t mtype = LoadU32(msg + 0u);
        const uint32_t mlen = LoadU32(msg + 4u);
        const uint32_t txn_id = LoadU32(msg + 8u);
        if (mlen != msg_len) {
            return WriteFunctionError(txn_id, error_code::kLengthMismatch, out_buf, out_cap, out_len);
        }

        switch (mtype) {
            case msg_type::kOpen:
                return HandleOpen(msg, msg_len, txn_id, out_buf, out_cap, out_len);
            case msg_type::kClose:
                return HandleClose(txn_id, out_buf, out_cap, out_len);
            case msg_type::kCommand:
                return HandleCommand(msg, msg_len, txn_id, out_buf, out_cap, out_len);
            default:
                return WriteFunctionError(txn_id, error_code::kUnknown, out_buf, out_cap, out_len);
        }
    }

    // Optional helper to build unsolicited MBIM_INDICATE_STATUS frames.
    bool BuildIndicateRadioState(bool hw_on, bool sw_on, uint8_t* out_buf, size_t out_cap,
                                 size_t& out_len) noexcept {
        uint8_t info[8];
        StoreU32(info + 0u, hw_on ? 1u : 0u);
        StoreU32(info + 4u, sw_on ? 1u : 0u);
        return WriteIndicate(kUuidBasicConnect, cid::kRadioState, info, sizeof(info), out_buf, out_cap, out_len);
    }

    bool BuildIndicateSignalState(uint32_t rssi, uint8_t* out_buf, size_t out_cap,
                                  size_t& out_len) noexcept {
        uint8_t info[20];
        StoreU32(info + 0u, rssi);
        StoreU32(info + 4u, 99u);
        StoreU32(info + 8u, m_sig_interval);
        StoreU32(info + 12u, m_rssi_threshold);
        StoreU32(info + 16u, m_err_threshold);
        return WriteIndicate(kUuidBasicConnect, cid::kSignalState, info, sizeof(info), out_buf, out_cap, out_len);
    }

    // Data-plane bring-up helpers (for Stage 1 when EpiIpa is ready).
    bool CallDpmOpenPort(uint32_t ep_type, uint32_t iface_id, uint32_t rx_pipe, uint32_t tx_pipe) noexcept {
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kDpmOpenPort);
        uint8_t buf[17];
        buf[0] = 1u;
        StoreU32(buf + 1u, ep_type);
        StoreU32(buf + 5u, iface_id);
        StoreU32(buf + 9u, rx_pipe);
        StoreU32(buf + 13u, tx_pipe);
        qb.AddTlv(0x11u, buf, sizeof(buf));
        return CallQmiOk(qmi_k::kSvcDpm, qmi_k::kDpmOpenPort, qb);
    }

    bool CallWdaSetQmapV5(uint32_t ep_type = qmi_k::kEpTypeEmbedded,
                          uint32_t iface_id = qmi_k::kDefaultIfaceId,
                          uint32_t dl_max_dgrams = qmi_k::kDefaultDlMaxDatagrams,
                          uint32_t dl_max_size = qmi_k::kDefaultDlMaxSize,
                          uint32_t ul_max_dgrams = qmi_k::kDefaultUlMaxDatagrams,
                          uint32_t ul_max_size = qmi_k::kDefaultUlMaxSize) noexcept {
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWdaSetDataFormat);
        qb.AddU8(0x10u, 0u);                      // qos_format = off
        qb.AddU32(0x11u, qmi_k::kWdaLinkProtoRawIp);  // link_protocol = RAW_IP (2)
        qb.AddU32(0x12u, qmi_k::kWdaAggQmapV5);   // ul_agg = QMAP_V5 (9)
        qb.AddU32(0x13u, qmi_k::kWdaAggQmapV5);   // dl_agg = QMAP_V5 (9)
        qb.AddU32(0x15u, dl_max_dgrams);
        qb.AddU32(0x16u, dl_max_size);
        uint8_t ep[8];
        StoreU32(ep + 0u, ep_type);
        StoreU32(ep + 4u, iface_id);
        qb.AddTlv(0x17u, ep, sizeof(ep));
        qb.AddU32(0x1Bu, ul_max_dgrams);
        qb.AddU32(0x1Cu, ul_max_size);
        return CallQmiOk(qmi_k::kSvcWda, qmi_k::kWdaSetDataFormat, qb);
    }

    // Best-effort once-per-session embedded IPA port open + QMAPv5 format negotiation.
    // Only latches true when both DPM and WDA succeed so a transient failure retries on next connect.
    void EnsureDataPortOpened() noexcept {
        if (m_data_port_opened) return;
        const bool dpm_ok = CallDpmOpenPort(qmi_k::kEpTypeEmbedded, qmi_k::kDefaultIfaceId,
                                            qmi_k::kDefaultConsumerPipe, qmi_k::kDefaultProducerPipe);
        const bool wda_ok = CallWdaSetQmapV5(qmi_k::kEpTypeEmbedded, qmi_k::kDefaultIfaceId,
                                             qmi_k::kDefaultDlMaxDatagrams, qmi_k::kDefaultDlMaxSize,
                                             qmi_k::kDefaultUlMaxDatagrams, qmi_k::kDefaultUlMaxSize);
        m_diag.dpm_ok = dpm_ok ? 1u : 0u;
        m_diag.wda_ok = wda_ok ? 1u : 0u;
        if (dpm_ok && wda_ok) {
            m_data_port_opened = true;
        }
    }

private:
    static constexpr uint32_t kDefaultQmiTimeoutMs = 2500u;
    static constexpr uint32_t kWdsStartTimeoutMs = 5000u;

    uint16_t NextTxn() noexcept {
        if (m_next_txn == 0u) m_next_txn = 1u;
        return m_next_txn++;
    }

    static uint8_t WdsScope(uint32_t sid, uint8_t ip_family) noexcept {
        return static_cast<uint8_t>((sid << 1u) | (ip_family == 6u ? 1u : 0u));
    }

    bool CallQmiScopedTimeout(uint32_t svc, uint8_t scope_id, uint16_t msg_id, const QmiBuilder& qb,
                              uint32_t timeout_ms, size_t& resp_len, uint16_t& qmi_result,
                              uint16_t& qmi_error) noexcept {
        resp_len = 0;
        qmi_result = 1u;
        qmi_error = 3u;
        if (!qb.Ok()) return false;
        if (!m_qmi.CallScoped(svc, scope_id, msg_id, m_req, qb.Size(),
                              m_resp, sizeof(m_resp), resp_len, timeout_ms)) {
            return false;
        }
        QmiHeader hdr{};
        if (!QmiValidateAndParseHeader(m_resp, resp_len, hdr)) return false;
        if (hdr.flags != qmi_k::kFlagResponse || hdr.msg_id != msg_id) return false;
        if (!QmiParseResult(m_resp, resp_len, qmi_result, qmi_error)) return false;
        return true;
    }

    bool CallQmiScoped(uint32_t svc, uint8_t scope_id, uint16_t msg_id, const QmiBuilder& qb,
                       size_t& resp_len, uint16_t& qmi_result, uint16_t& qmi_error) noexcept {
        return CallQmiScopedTimeout(svc, scope_id, msg_id, qb, kDefaultQmiTimeoutMs,
                                    resp_len, qmi_result, qmi_error);
    }

    bool CallQmiScopedOk(uint32_t svc, uint8_t scope_id, uint16_t msg_id, const QmiBuilder& qb) noexcept {
        size_t rlen = 0;
        uint16_t res = 1u;
        uint16_t err = 3u;
        return CallQmiScoped(svc, scope_id, msg_id, qb, rlen, res, err) &&
               res == qmi_k::kResultSuccess && err == 0u;
    }

    bool CallQmiTimeout(uint32_t svc, uint16_t msg_id, const QmiBuilder& qb,
                        uint32_t timeout_ms, size_t& resp_len, uint16_t& qmi_result,
                        uint16_t& qmi_error) noexcept {
        resp_len = 0;
        qmi_result = 1u;
        qmi_error = 3u;
        if (!qb.Ok()) return false;
        if (!m_qmi.Call(svc, msg_id, m_req, qb.Size(),
                        m_resp, sizeof(m_resp), resp_len, timeout_ms)) {
            return false;
        }
        QmiHeader hdr{};
        if (!QmiValidateAndParseHeader(m_resp, resp_len, hdr)) return false;
        if (hdr.flags != qmi_k::kFlagResponse || hdr.msg_id != msg_id) return false;
        if (!QmiParseResult(m_resp, resp_len, qmi_result, qmi_error)) return false;
        return true;
    }

    bool CallQmi(uint32_t svc, uint16_t msg_id, const QmiBuilder& qb, size_t& resp_len,
                 uint16_t& qmi_result, uint16_t& qmi_error) noexcept {
        return CallQmiTimeout(svc, msg_id, qb, kDefaultQmiTimeoutMs, resp_len, qmi_result, qmi_error);
    }

    bool CallQmiOk(uint32_t svc, uint16_t msg_id, const QmiBuilder& qb) noexcept {
        size_t rlen = 0;
        uint16_t res = 1u;
        uint16_t err = 3u;
        return CallQmi(svc, msg_id, qb, rlen, res, err) && res == qmi_k::kResultSuccess && err == 0u;
    }

    bool CallWms(uint16_t msg_id, const QmiBuilder& qb, size_t& resp_len,
                 uint16_t& qmi_result, uint16_t& qmi_error) noexcept {
        resp_len = 0u;
        qmi_result = 1u;
        qmi_error = 3u;
        if (!qb.Ok()) return false;
        if (!m_qmi.CallWms(msg_id, m_req, qb.Size(),
                           m_resp, sizeof(m_resp), resp_len, kDefaultQmiTimeoutMs)) {
            return false;
        }
        QmiHeader hdr{};
        if (!QmiValidateAndParseHeader(m_resp, resp_len, hdr)) return false;
        if (hdr.flags != qmi_k::kFlagResponse || hdr.msg_id != msg_id) return false;
        if (!QmiParseResult(m_resp, resp_len, qmi_result, qmi_error)) return false;
        return true;
    }

    bool CallWmsOk(uint16_t msg_id, const QmiBuilder& qb) noexcept {
        size_t rlen = 0u;
        uint16_t res = 1u;
        uint16_t err = 3u;
        return CallWms(msg_id, qb, rlen, res, err) && res == qmi_k::kResultSuccess && err == 0u;
    }

    bool WriteFunctionError(uint32_t txn_id, uint32_t err, uint8_t* out_buf, size_t out_cap,
                            size_t& out_len) noexcept {
        if (out_cap < kFunctionErrorSize) return false;
        StoreU32(out_buf + 0u, msg_type::kFunctionError);
        StoreU32(out_buf + 4u, static_cast<uint32_t>(kFunctionErrorSize));
        StoreU32(out_buf + 8u, txn_id);
        StoreU32(out_buf + 12u, err);
        out_len = kFunctionErrorSize;
        return true;
    }

    bool WriteCommandDone(uint32_t txn_id, const uint8_t* uuid, uint32_t cmd_cid, uint32_t mbim_status,
                          const uint8_t* info, size_t info_len,
                          uint8_t* out_buf, size_t out_cap, size_t& out_len) noexcept {
        if (out_cap < kCommandDoneHeaderSize || info_len > out_cap - kCommandDoneHeaderSize) return false;
        const uint32_t total = static_cast<uint32_t>(kCommandDoneHeaderSize + info_len);
        StoreU32(out_buf + 0u, msg_type::kCommandDone);
        StoreU32(out_buf + 4u, total);
        StoreU32(out_buf + 8u, txn_id);
        StoreU32(out_buf + 12u, 1u);
        StoreU32(out_buf + 16u, 0u);
        memcpy(out_buf + 20u, uuid, kUuidSize);
        StoreU32(out_buf + 36u, cmd_cid);
        StoreU32(out_buf + 40u, mbim_status);
        StoreU32(out_buf + 44u, static_cast<uint32_t>(info_len));
        if (info_len > 0u && info && info != out_buf + kCommandDoneHeaderSize) {
            memmove(out_buf + kCommandDoneHeaderSize, info, info_len);
        }
        out_len = total;
        return true;
    }

    bool WriteIndicate(const uint8_t* uuid, uint32_t cmd_cid, const uint8_t* info, size_t info_len,
                       uint8_t* out_buf, size_t out_cap, size_t& out_len) noexcept {
        if (out_cap < kIndicateHeaderSize || info_len > out_cap - kIndicateHeaderSize) return false;
        const uint32_t total = static_cast<uint32_t>(kIndicateHeaderSize + info_len);
        StoreU32(out_buf + 0u, msg_type::kIndicateStatus);
        StoreU32(out_buf + 4u, total);
        StoreU32(out_buf + 8u, 0u);
        StoreU32(out_buf + 12u, 1u);
        StoreU32(out_buf + 16u, 0u);
        memcpy(out_buf + 20u, uuid, kUuidSize);
        StoreU32(out_buf + 36u, cmd_cid);
        StoreU32(out_buf + 40u, static_cast<uint32_t>(info_len));
        if (info_len > 0u && info) memcpy(out_buf + kIndicateHeaderSize, info, info_len);
        out_len = total;
        return true;
    }

    bool HandleOpen(const uint8_t* msg, size_t msg_len, uint32_t txn_id,
                    uint8_t* out_buf, size_t out_cap, size_t& out_len) noexcept {
        if (msg_len != kOpenMsgSize || out_cap < kOpenDoneSize) {
            return WriteFunctionError(txn_id, error_code::kLengthMismatch, out_buf, out_cap, out_len);
        }
        const uint32_t max_xfer = LoadU32(msg + 12u);
        m_max_control_transfer = (max_xfer >= 64u && max_xfer <= kMaxControlTransfer) ? max_xfer : kMaxControlTransfer;
        m_opened = true;
        StoreU32(out_buf + 0u, msg_type::kOpenDone);
        StoreU32(out_buf + 4u, static_cast<uint32_t>(kOpenDoneSize));
        StoreU32(out_buf + 8u, txn_id);
        StoreU32(out_buf + 12u, status::kSuccess);
        out_len = kOpenDoneSize;
        return true;
    }

    bool HandleClose(uint32_t txn_id, uint8_t* out_buf, size_t out_cap, size_t& out_len) noexcept {
        if (out_cap < kCloseDoneSize) return false;
        for (uint32_t i = 0; i < kMaxSessions; ++i) {
            if (m_sessions[i].active) {
                DeactivateSession(i);
            }
        }
        m_opened = false;
        StoreU32(out_buf + 0u, msg_type::kCloseDone);
        StoreU32(out_buf + 4u, static_cast<uint32_t>(kCloseDoneSize));
        StoreU32(out_buf + 8u, txn_id);
        StoreU32(out_buf + 12u, status::kSuccess);
        out_len = kCloseDoneSize;
        return true;
    }

    bool HandleCommand(const uint8_t* msg, size_t msg_len, uint32_t txn_id,
                       uint8_t* out_buf, size_t out_cap, size_t& out_len) noexcept {
        if (!m_opened) {
            return WriteFunctionError(txn_id, error_code::kNotOpened, out_buf, out_cap, out_len);
        }
        if (msg_len < kCommandHeaderSize || out_cap < kCommandDoneHeaderSize) {
            return WriteFunctionError(txn_id, error_code::kLengthMismatch, out_buf, out_cap, out_len);
        }
        const uint32_t info_len = LoadU32(msg + 44u);
        if (msg_len - kCommandHeaderSize != info_len) {
            return WriteFunctionError(txn_id, error_code::kLengthMismatch, out_buf, out_cap, out_len);
        }
        const uint8_t* uuid = msg + 20u;
        const uint32_t cmd_cid = LoadU32(msg + 36u);
        const uint32_t cmd_type = LoadU32(msg + 40u);
        const uint8_t* info = msg + kCommandHeaderSize;

        if (cmd_type != kCommandTypeQuery && cmd_type != kCommandTypeSet) {
            return WriteCommandDone(txn_id, uuid, cmd_cid, status::kInvalidParameters, nullptr, 0,
                                    out_buf, out_cap, out_len);
        }

        uint8_t* dst = out_buf + kCommandDoneHeaderSize;
        const size_t dst_cap = out_cap - kCommandDoneHeaderSize;
        size_t dst_len = 0;
        uint32_t st = status::kNoDeviceSupport;

        if (UuidEqual(uuid, kUuidBasicConnect)) {
            switch (cmd_cid) {
                case cid::kDeviceServices:
                    st = (cmd_type == kCommandTypeQuery) ? BuildDeviceServices(dst, dst_cap, dst_len)
                                                         : status::kInvalidDeviceServiceOperation;
                    break;
                case cid::kDeviceServiceSubscribeList:
                    if (cmd_type == kCommandTypeSet) {
                        if (info_len > dst_cap) {
                            st = status::kFailure;
                        } else {
                            if (info_len > 0u && info) memcpy(dst, info, info_len);
                            dst_len = info_len;
                            st = status::kSuccess;
                        }
                    } else {
                        st = status::kInvalidDeviceServiceOperation;
                    }
                    break;
                case cid::kDeviceCaps:
                    st = (cmd_type == kCommandTypeQuery) ? BuildDeviceCaps(false, dst, dst_cap, dst_len)
                                                         : status::kInvalidDeviceServiceOperation;
                    break;
                case cid::kSubscriberReadyStatus:
                    st = (cmd_type == kCommandTypeQuery) ? BuildSubscriberReady(dst, dst_cap, dst_len)
                                                         : status::kInvalidDeviceServiceOperation;
                    break;
                case cid::kRadioState:
                    st = (cmd_type == kCommandTypeQuery) ? QueryRadioState(dst, dst_cap, dst_len)
                                                         : SetRadioState(info, info_len, dst, dst_cap, dst_len);
                    break;
                case cid::kPin:
                    st = (cmd_type == kCommandTypeQuery) ? QueryPin(dst, dst_cap, dst_len)
                                                         : SetPin(info, info_len, dst, dst_cap, dst_len);
                    break;
                case cid::kHomeProvider:
                    st = (cmd_type == kCommandTypeQuery) ? QueryHomeProvider(dst, dst_cap, dst_len)
                                                         : status::kInvalidDeviceServiceOperation;
                    break;
                case cid::kVisibleProviders:
                    st = (cmd_type == kCommandTypeQuery) ? QueryVisibleProviders(info, info_len, dst, dst_cap, dst_len)
                                                         : status::kInvalidDeviceServiceOperation;
                    break;
                case cid::kRegisterState:
                    st = (cmd_type == kCommandTypeQuery) ? QueryRegisterState(dst, dst_cap, dst_len)
                                                         : SetRegisterState(info, info_len, dst, dst_cap, dst_len);
                    break;
                case cid::kPacketService:
                    st = QueryPacketService(dst, dst_cap, dst_len);
                    break;
                case cid::kSignalState:
                    st = (cmd_type == kCommandTypeQuery) ? QuerySignalState(dst, dst_cap, dst_len)
                                                         : SetSignalState(info, info_len, dst, dst_cap, dst_len);
                    break;
                case cid::kConnect:
                    st = (cmd_type == kCommandTypeQuery) ? QueryConnect(info, info_len, dst, dst_cap, dst_len)
                                                         : SetConnect(info, info_len, dst, dst_cap, dst_len);
                    break;
                case cid::kIpConfiguration:
                    st = (cmd_type == kCommandTypeQuery) ? QueryIpConfiguration(info, info_len, dst, dst_cap, dst_len)
                                                         : status::kInvalidDeviceServiceOperation;
                    break;
                default:
                    st = status::kNoDeviceSupport;
                    break;
            }
        } else if (UuidEqual(uuid, kUuidSms)) {
            switch (cmd_cid) {
                case cid::kSmsConfiguration:
                    st = (cmd_type == kCommandTypeQuery) ? QuerySmsConfiguration(dst, dst_cap, dst_len)
                                                         : SetSmsConfiguration(info, info_len, dst, dst_cap, dst_len);
                    break;
                case cid::kSmsRead:
                    st = (cmd_type == kCommandTypeQuery) ? QuerySmsRead(info, info_len, dst, dst_cap, dst_len)
                                                         : status::kInvalidDeviceServiceOperation;
                    break;
                case cid::kSmsSend:
                    st = (cmd_type == kCommandTypeSet) ? SetSmsSend(info, info_len, dst, dst_cap, dst_len)
                                                       : status::kInvalidDeviceServiceOperation;
                    break;
                case cid::kSmsDelete:
                    st = (cmd_type == kCommandTypeSet) ? SetSmsDelete(info, info_len)
                                                       : status::kInvalidDeviceServiceOperation;
                    break;
                case cid::kSmsMessageStoreStatus:
                    st = (cmd_type == kCommandTypeQuery) ? QuerySmsMessageStoreStatus(dst, dst_cap, dst_len)
                                                         : status::kInvalidDeviceServiceOperation;
                    break;
                default:
                    st = status::kNoDeviceSupport;
                    break;
            }
        } else if (UuidEqual(uuid, kUuidMsBasicConnectExt)) {
            switch (cmd_cid) {
                case cid::kMsVersion:
                    st = HandleMsVersion(info, info_len, dst, dst_cap, dst_len);
                    break;
                case cid::kMsSysCaps:
                    st = (cmd_type == kCommandTypeQuery) ? QueryMsSysCaps(dst, dst_cap, dst_len)
                                                         : status::kInvalidDeviceServiceOperation;
                    break;
                case cid::kMsDeviceCapsV2:
                    st = (cmd_type == kCommandTypeQuery) ? BuildDeviceCaps(true, dst, dst_cap, dst_len)
                                                         : status::kInvalidDeviceServiceOperation;
                    break;
                case cid::kMsDeviceSlotMappings:
                    st = (cmd_type == kCommandTypeQuery) ? QuerySlotMappings(dst, dst_cap, dst_len)
                                                         : SetSlotMappings(info, info_len, dst, dst_cap, dst_len);
                    break;
                case cid::kMsSlotInfoStatus:
                    st = (cmd_type == kCommandTypeQuery) ? QuerySlotInfoStatus(info, info_len, dst, dst_cap, dst_len)
                                                         : status::kInvalidDeviceServiceOperation;
                    break;
                default:
                    st = status::kNoDeviceSupport;
                    break;
            }
        } else if (UuidEqual(uuid, kUuidMsLteAttachContext)) {
            switch (cmd_cid) {
                case cid::kMsLteAttachConfig:
                    st = (cmd_type == kCommandTypeQuery) ? QueryMsLteAttachConfig(dst, dst_cap, dst_len)
                                                         : SetMsLteAttachConfig(info, info_len, dst, dst_cap, dst_len);
                    break;
                case cid::kMsLteAttachStatus:
                    st = (cmd_type == kCommandTypeQuery) ? QueryMsLteAttachStatus(dst, dst_cap, dst_len)
                                                         : status::kInvalidDeviceServiceOperation;
                    break;
                default:
                    st = status::kNoDeviceSupport;
                    break;
            }
        }

        return WriteCommandDone(txn_id, uuid, cmd_cid, st, (dst_len > 0u) ? dst : nullptr,
                                dst_len, out_buf, out_cap, out_len);
    }

    // ------------------------------------------------------------------------
    // MBIM_CID_DEVICE_SERVICES (16)
    // ------------------------------------------------------------------------
    uint32_t BuildDeviceServices(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        static constexpr uint32_t kBcCids[] = {
            cid::kDeviceCaps, cid::kSubscriberReadyStatus, cid::kRadioState, cid::kPin,
            cid::kHomeProvider, cid::kVisibleProviders, cid::kRegisterState, cid::kPacketService,
            cid::kSignalState, cid::kConnect, cid::kIpConfiguration, cid::kDeviceServices,
            cid::kDeviceServiceSubscribeList};
        static constexpr uint32_t kSmsCids[] = {
            cid::kSmsConfiguration, cid::kSmsRead, cid::kSmsSend,
            cid::kSmsDelete, cid::kSmsMessageStoreStatus};
        static constexpr uint32_t kExtCids[] = {
            cid::kMsSysCaps, cid::kMsDeviceCapsV2, cid::kMsDeviceSlotMappings,
            cid::kMsSlotInfoStatus, cid::kMsVersion};
        static constexpr uint32_t kLteAttachCids[] = {
            cid::kMsLteAttachConfig, cid::kMsLteAttachStatus};

        struct SvcSpec {
            const uint8_t* uuid;
            const uint32_t* cids;
            uint32_t count;
        };
        const SvcSpec specs[4] = {
            {kUuidBasicConnect, kBcCids, static_cast<uint32_t>(sizeof(kBcCids) / sizeof(kBcCids[0]))},
            {kUuidSms, kSmsCids, static_cast<uint32_t>(sizeof(kSmsCids) / sizeof(kSmsCids[0]))},
            {kUuidMsBasicConnectExt, kExtCids, static_cast<uint32_t>(sizeof(kExtCids) / sizeof(kExtCids[0]))},
            {kUuidMsLteAttachContext, kLteAttachCids, static_cast<uint32_t>(sizeof(kLteAttachCids) / sizeof(kLteAttachCids[0]))},
        };

        // Header: Count(4) + MaxDssSessions(4) + 4 * OL_PAIR(8) = 40 bytes.
        InfoBufWriter w(dst, cap, 40u);
        w.PutU32(0u, 4u);
        w.PutU32(4u, 0u);  // MaxDssSessions = 0

        for (size_t i = 0; i < 4u; ++i) {
            // MBIM_DEVICE_SERVICE_ELEMENT (MBIM 1.0 Table 10-70):
            //   +0  DeviceServiceId (16 B)
            //   +16 DssPayload      (4 B)
            //   +20 MaxDssInstances (4 B)
            //   +24 CidCount        (4 B)
            //   +28 CidList[CidCount] (4 * CidCount B)
            const size_t elem_size = 28u + static_cast<size_t>(specs[i].count) * 4u;
            uint32_t off = 0;
            if (!w.ReserveAligned(elem_size, off)) return status::kFailure;
            memcpy(dst + off, specs[i].uuid, kUuidSize);
            StoreU32(dst + off + 16u, 0u);  // DssPayload
            StoreU32(dst + off + 20u, 0u);  // MaxDssInstances
            StoreU32(dst + off + 24u, specs[i].count);
            for (uint32_t c = 0; c < specs[i].count; ++c) {
                StoreU32(dst + off + 28u + c * 4u, specs[i].cids[c]);
            }
            w.PutU32(8u + i * 8u, off);
            w.PutU32(12u + i * 8u, static_cast<uint32_t>(elem_size));
        }
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    // ------------------------------------------------------------------------
    // MBIM_CID_DEVICE_CAPS (1) / MBIM_CID_MS_DEVICE_CAPS_V2 (6)
    // ------------------------------------------------------------------------
    uint32_t BuildDeviceCaps(bool v2, uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        char imei[32] = {};
        char fw[96] = {};
        char sw[96] = {};
        size_t rlen = 0;
        uint16_t res = 0, err = 0;

        {
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kDmsGetIds);
            if (CallQmi(qmi_k::kSvcDms, qmi_k::kDmsGetIds, qb, rlen, res, err) && res == 0u) {
                QmiTlv t{};
                if (QmiFindTlv(m_resp, rlen, 0x11u, t)) {
                    CopyTlvString(t, imei, sizeof(imei));
                    CopyStr(m_last_imei, sizeof(m_last_imei), imei);
                }
            }
        }
        {
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kDmsGetSwVersion);
            if (CallQmi(qmi_k::kSvcDms, qmi_k::kDmsGetSwVersion, qb, rlen, res, err) && res == 0u) {
                QmiTlv t{};
                if (QmiFindTlv(m_resp, rlen, 0x01u, t)) CopyTlvString(t, sw, sizeof(sw));
            }
        }
        if (sw[0] == '\0') {
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kDmsGetRev);
            if (CallQmi(qmi_k::kSvcDms, qmi_k::kDmsGetRev, qb, rlen, res, err) && res == 0u) {
                QmiTlv t{};
                if (QmiFindTlv(m_resp, rlen, 0x01u, t)) CopyTlvString(t, fw, sizeof(fw));
            }
        }
        const char* raw_fw = sw[0] ? sw : (fw[0] ? fw : "MPSS.SM7325");
        // Windows WWAN_DEVICE_CAPS enforces WWAN_FIRMWARE_LEN = 32 WCHARs including NUL (max 31 chars),
        // and WWAN_DEVICEID_LEN = 18 WCHARs including NUL (max 17 chars). Exceeding these causes MbbCx
        // to fail OID_WWAN_DEVICE_CAPS with WWAN_STATUS_FAILURE!
        char fw_clamped[31] = {};
        CopyStr(fw_clamped, sizeof(fw_clamped), raw_fw);
        char imei_clamped[18] = {};
        CopyStr(imei_clamped, sizeof(imei_clamped), imei[0] ? imei : "000000000000000");

        uint32_t dclass = data_class::kGprs | data_class::kEdge | data_class::kUmts |
                          data_class::kHsdpa | data_class::kHsupa | data_class::kLte;
        if (m_ex_version >= kMbimExVersion20) {
            dclass |= data_class::k5gNsa | data_class::k5gSa;
        }

        InfoBufWriter w(dst, cap, v2 ? 68u : 64u);
        w.PutU32(0u, 1u);               // Embedded
        w.PutU32(4u, 1u);               // GSM
        w.PutU32(8u, 3u);               // SimultaneousVoiceData
        w.PutU32(12u, 2u);              // Removable SIM
        w.PutU32(16u, dclass);
        w.PutU32(20u, 0x03u);           // SMS PDU receive + send
        w.PutU32(24u, 0x01u);           // Manual reg
        w.PutU32(28u, static_cast<uint32_t>(kMaxSessions));
        w.AppendAsciiUtf16Le(32u, "");  // CustomDataClass
        w.AppendAsciiUtf16Le(40u, imei_clamped);
        w.AppendAsciiUtf16Le(48u, fw_clamped);
        w.AppendAsciiUtf16Le(56u, "SM7325-X53");
        if (v2) w.PutU32(64u, 0u);      // ExecutorIndex = 0
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    // ------------------------------------------------------------------------
    // MBIM_CID_SUBSCRIBER_READY_STATUS (2)
    // ------------------------------------------------------------------------
    uint32_t BuildSubscriberReady(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        uint8_t card_state = 0u;
        uint8_t app_state = 0u;
        uint8_t pin1_state = 0u;
        bool has_card = false;
        uint32_t rstate = ready_state::kNotInitialized;
        if (FetchUimPrimaryState(card_state, app_state, pin1_state, has_card)) {
            m_diag.uim_fetch_ok = 1u;
            m_diag.uim_card_state = card_state;
            m_diag.uim_app_state = app_state;
            if (!has_card || card_state == 0u) {
                rstate = ready_state::kSimNotInserted;
            } else if (card_state == 2u || app_state == 6u) {
                rstate = ready_state::kBadSim;
            } else if (app_state == 2u || app_state == 3u || app_state == 5u) {
                rstate = ready_state::kDeviceLocked;
            } else if (app_state == 7u) {
                rstate = ready_state::kInitialized;
            }
        } else {
            m_diag.uim_fetch_ok = 0u;
        }
        m_diag.ready_state = rstate;
        m_last_ready_state = rstate;

        char imsi[32] = {};
        char iccid[32] = {};
        char msisdn[32] = {};
        const uint8_t iccid_sess = (m_active_logical_slot == 0u) ? 6u : 7u;  // CARD_ON_SLOT1 / CARD_ON_SLOT2
        const uint8_t gw_sess = (m_active_logical_slot == 0u) ? 0u : 2u;     // PRIMARY_GW / SECONDARY_GW
        if (rstate == ready_state::kInitialized || rstate == ready_state::kDeviceLocked) {
            static constexpr uint8_t kMfPath[2] = {0x00u, 0x3Fu};
            ReadUimTransparentBcd(iccid_sess, 0x2FE2u, kMfPath, sizeof(kMfPath), false, iccid, sizeof(iccid));
            if (iccid[0] == '\0') {
                ReadUimTransparentBcd(gw_sess, 0x2FE2u, kMfPath, sizeof(kMfPath), false, iccid, sizeof(iccid));
            }
        }
        if (rstate == ready_state::kInitialized) {
            static constexpr uint8_t kUsimPath[4] = {0x00u, 0x3Fu, 0xFFu, 0x7Fu};
            ReadUimTransparentBcd(gw_sess, 0x6F07u, kUsimPath, sizeof(kUsimPath), true, imsi, sizeof(imsi));
            if (m_active_logical_slot == 0u) {
                size_t rlen = 0;
                uint16_t res = 0, err = 0;
                QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kDmsGetMsisdn);
                if (CallQmi(qmi_k::kSvcDms, qmi_k::kDmsGetMsisdn, qb, rlen, res, err) && res == 0u) {
                    QmiTlv t{};
                    if (QmiFindTlv(m_resp, rlen, 0x01u, t)) CopyTlvString(t, msisdn, sizeof(msisdn));
                }
            }
        }

        char imsi_c[16] = {};
        char iccid_c[21] = {};
        char msisdn_c[16] = {};
        CopyStr(imsi_c, sizeof(imsi_c), imsi);
        CopyStr(iccid_c, sizeof(iccid_c), iccid);
        CopyStr(msisdn_c, sizeof(msisdn_c), msisdn);
        m_diag.imsi_len = static_cast<uint32_t>(strlen(imsi_c));
        m_diag.iccid_len = static_cast<uint32_t>(strlen(iccid_c));

        const bool has_msisdn = (msisdn_c[0] != '\0');
        InfoBufWriter w(dst, cap, has_msisdn ? 36u : 28u);
        w.PutU32(0u, rstate);
        w.AppendAsciiUtf16Le(4u, imsi_c);
        w.AppendAsciiUtf16Le(12u, iccid_c);
        w.PutU32(20u, 0u);  // ReadyInfo
        w.PutU32(24u, has_msisdn ? 1u : 0u);
        if (has_msisdn) {
            w.AppendAsciiUtf16Le(28u, msisdn_c);
        }
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    // ------------------------------------------------------------------------
    // MBIM_CID_RADIO_STATE (3)
    // ------------------------------------------------------------------------
    bool FetchDmsOpMode(uint8_t& out_mode) noexcept {
        out_mode = 0xFFu;
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kDmsGetOpMode);
        size_t rlen = 0;
        uint16_t res = 0, err = 0;
        if (!CallQmi(qmi_k::kSvcDms, qmi_k::kDmsGetOpMode, qb, rlen, res, err) || res != 0u) {
            return false;
        }
        QmiTlv t{};
        if (!QmiFindTlv(m_resp, rlen, 0x01u, t) || t.len != 1u) {
            return false;
        }
        out_mode = t.data[0];
        m_diag.op_mode = out_mode;
        return true;
    }

    uint32_t QueryRadioState(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        uint32_t hw = 1u;
        uint32_t sw = 0u;
        uint8_t mode = 0xFFu;
        if (FetchDmsOpMode(mode)) {
            switch (mode) {
                case 0u:  // ONLINE
                    hw = 1u;
                    sw = 1u;
                    break;
                case 1u:  // LOW_POWER (Airplane)
                case 3u:  // OFFLINE
                case 6u:  // PERSISTENT_LOW_POWER
                case 7u:  // MODE_ONLY_LOW_POWER
                    hw = 1u;
                    sw = 0u;
                    break;
                case 4u:  // RESETTING
                case 5u:  // SHUTTING_DOWN
                    hw = 0u;
                    sw = 0u;
                    break;
                default:
                    hw = 1u;
                    sw = 0u;
                    break;
            }
        }

        InfoBufWriter w(dst, cap, 8u);
        w.PutU32(0u, hw);
        w.PutU32(4u, sw);
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    uint32_t SetRadioState(const uint8_t* info, size_t info_len,
                           uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (!info || info_len < 4u) return status::kInvalidParameters;
        const uint32_t desired_sw = LoadU32(info + 0u);
        if (desired_sw > 1u) return status::kInvalidParameters;

        m_diag.last_set_radio_sw = desired_sw;
        uint8_t mode = 0xFFu;
        const bool got_mode = FetchDmsOpMode(mode);

        if (desired_sw == 1u) {
            if (!got_mode || mode != 0u) {
                // If transitioning to ONLINE (0) from SHUTTING_DOWN (5), step 5 -> 1 -> 0
                // and wait briefly for MPSS to settle in LPM (1) before sending ONLINE (0).
                if (got_mode && mode == 5u) {
                    QmiBuilder lqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kDmsSetOpMode);
                    lqb.AddU8(0x01u, 1u);  // LOW_POWER
                    if (CallQmiOk(qmi_k::kSvcDms, qmi_k::kDmsSetOpMode, lqb)) {
                        for (unsigned i = 0; i < 6u; ++i) {
                            m_qmi.SleepMs(100u);
                            if (FetchDmsOpMode(mode) && mode != 5u) break;
                        }
                    }
                }

                // Attempt LPM -> ONLINE (0) and verify DMS actually reached ONLINE (0).
                bool online_ok = (mode == 0u);
                for (unsigned attempt = 0; attempt < 2u && !online_ok; ++attempt) {
                    QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kDmsSetOpMode);
                    qb.AddU8(0x01u, 0u);  // ONLINE
                    size_t rlen = 0;
                    uint16_t res = 1u, err = 3u;
                    const bool call_ok = CallQmi(qmi_k::kSvcDms, qmi_k::kDmsSetOpMode, qb, rlen, res, err);
                    m_diag.last_set_radio_res = call_ok ? static_cast<uint32_t>(res | (static_cast<uint32_t>(err) << 16))
                                                        : 0xFFFFFFFFu;
                    for (unsigned poll = 0; poll < 15u; ++poll) {
                        if (FetchDmsOpMode(mode) && mode == 0u) {
                            online_ok = true;
                            break;
                        }
                        if (poll + 1u < 15u) m_qmi.SleepMs(100u);
                    }
                }
                if (!online_ok) {
                    // NEVER report Sw=On if DMS failed to reach ONLINE (0)!
                    return status::kFailure;
                }
            } else {
                // Already ONLINE (0): preserve it without toggling.
                m_diag.last_set_radio_res = 0u;
            }

            // Emit unsolicited updates so WwanSvc transitions immediately out of Stack is off.
            QueueIndications(ind_bit::kRadioState | ind_bit::kSubscriberReady | ind_bit::kHomeProvider |
                             ind_bit::kRegisterState | ind_bit::kPacketService | ind_bit::kSignalState);
            return QueryRadioState(dst, cap, out_len);
        }

        // desired_sw == 0u (Radio OFF -> LOW_POWER = 1)
        // Tear down any active WDS sessions cleanly before transitioning RF to LPM.
        for (uint32_t s = 0u; s < kMaxSessions; ++s) {
            if (m_sessions[s].active) {
                (void)DeactivateSession(s);
            }
        }
        if (!got_mode || mode != 1u) {
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kDmsSetOpMode);
            qb.AddU8(0x01u, 1u);  // LOW_POWER
            size_t rlen = 0;
            uint16_t res = 1u, err = 3u;
            const bool call_ok = CallQmi(qmi_k::kSvcDms, qmi_k::kDmsSetOpMode, qb, rlen, res, err);
            m_diag.last_set_radio_res = call_ok ? static_cast<uint32_t>(res | (static_cast<uint32_t>(err) << 16))
                                                : 0xFFFFFFFFu;
            if (!call_ok || res != 0u) {
                return status::kFailure;
            }
            // SM7325 MPSS transitions ONLINE -> LOW_POWER asynchronously (~200-1500 ms while
            // detaching from the cell tower); poll FetchDmsOpMode instead of checking once immediately!
            bool lpm_ok = false;
            for (unsigned poll = 0; poll < 20u; ++poll) {
                if (FetchDmsOpMode(mode) && mode != 0u) {
                    lpm_ok = true;
                    break;
                }
                if (poll + 1u < 20u) m_qmi.SleepMs(100u);
            }
            if (!lpm_ok) {
                return status::kFailure;
            }
        } else {
            m_diag.last_set_radio_res = 0u;
        }
        QueueIndications(ind_bit::kRadioState);
        return QueryRadioState(dst, cap, out_len);
    }

    // ------------------------------------------------------------------------
    // MBIM_CID_PIN (4)
    // ------------------------------------------------------------------------
    uint32_t QueryPin(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        uint8_t card_state = 0u, app_state = 0u, pin1_state = 0u;
        uint8_t pin1_retries = 0u, puk1_retries = 0u;
        bool has_card = false;
        if (!FetchUimPrimaryState(card_state, app_state, pin1_state, has_card, &pin1_retries, &puk1_retries)) {
            return status::kNotInitialized;
        }
        if (!has_card || card_state == 0u) return status::kSimNotInserted;

        uint32_t ptype = pin_type::kNone;
        uint32_t pstate = pin_state::kUnlocked;
        uint32_t rem = 0u;
        if (app_state == 3u) {
            ptype = pin_type::kPuk1;
            pstate = pin_state::kLocked;
            rem = puk1_retries;
        } else if (app_state == 2u) {
            ptype = pin_type::kPin1;
            pstate = pin_state::kLocked;
            rem = pin1_retries;
        } else {
            ptype = pin_type::kPin1;
            pstate = pin_state::kUnlocked;
            rem = pin1_retries;
        }

        InfoBufWriter w(dst, cap, 12u);
        w.PutU32(0u, ptype);
        w.PutU32(4u, pstate);
        w.PutU32(8u, rem);
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    uint32_t SetPin(const uint8_t* info, size_t info_len,
                    uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (!info || info_len < 24u) return status::kInvalidParameters;
        const uint32_t ptype = LoadU32(info + 0u);
        const uint32_t op = LoadU32(info + 4u);
        char pin[24] = {};
        char new_pin[24] = {};
        size_t pin_len = 0, new_pin_len = 0;
        if (!ReadUtf16LeAsAscii(info, info_len, LoadU32(info + 8u), LoadU32(info + 12u),
                                pin, sizeof(pin), pin_len) ||
            !ReadUtf16LeAsAscii(info, info_len, LoadU32(info + 16u), LoadU32(info + 20u),
                                new_pin, sizeof(new_pin), new_pin_len)) {
            return status::kInvalidParameters;
        }

        if (op != pin_op::kEnter) return status::kNoDeviceSupport;

        uint8_t logical_slot = 0u;
        if (!VerifyActiveLogicalSubscription(logical_slot)) {
            return status::kFailure;
        }
        uint8_t card_state = 0u, app_state = 0u, pin1_state = 0u;
        bool has_card = false;
        if (!FetchUimPrimaryState(card_state, app_state, pin1_state, has_card) || !has_card || card_state != 1u) {
            return status::kFailure;
        }
        const uint8_t gw_sess = (logical_slot == 0u) ? 0u : 2u;
        if (ptype == pin_type::kPin1) {
            if (pin_len < 4u || pin_len > 8u) return status::kInvalidParameters;
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kUimVerifyPin);
            const uint8_t sess[2] = {gw_sess, 0u};
            qb.AddTlv(0x01u, sess, sizeof(sess));
            uint8_t info_tlv[2 + 8] = {1u, static_cast<uint8_t>(pin_len)};  // pin_id = PIN1 (1)
            memcpy(info_tlv + 2u, pin, pin_len);
            qb.AddTlv(0x02u, info_tlv, 2u + pin_len);
            if (!CallQmiOk(qmi_k::kSvcUim, qmi_k::kUimVerifyPin, qb)) {
                (void)QueryPin(dst, cap, out_len);
                return status::kAuthIncorrect;
            }
            return QueryPin(dst, cap, out_len);
        }

        if (ptype == pin_type::kPuk1) {
            if (pin_len != 8u || new_pin_len < 4u || new_pin_len > 8u) return status::kInvalidParameters;
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kUimUnblockPin);
            const uint8_t sess[2] = {gw_sess, 0u};
            qb.AddTlv(0x01u, sess, sizeof(sess));
            uint8_t ub[3 + 16] = {};
            ub[0] = 1u;  // PIN1
            ub[1] = static_cast<uint8_t>(pin_len);
            memcpy(ub + 2u, pin, pin_len);
            ub[2u + pin_len] = static_cast<uint8_t>(new_pin_len);
            memcpy(ub + 3u + pin_len, new_pin, new_pin_len);
            qb.AddTlv(0x02u, ub, 3u + pin_len + new_pin_len);
            if (!CallQmiOk(qmi_k::kSvcUim, qmi_k::kUimUnblockPin, qb)) {
                return status::kAuthIncorrect;
            }
            return QueryPin(dst, cap, out_len);
        }

        return status::kNoDeviceSupport;
    }

    // ------------------------------------------------------------------------
    // MBIM_CID_HOME_PROVIDER (7)
    // ------------------------------------------------------------------------
    uint32_t QueryHomeProvider(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kNasGetHomeNetwork);
        size_t rlen = 0;
        uint16_t res = 0, err = 0;
        char plmn[12] = {};
        char op_name[64] = {};
        bool got_home = false;

        if (CallQmi(qmi_k::kSvcNas, qmi_k::kNasGetHomeNetwork, qb, rlen, res, err) && res == 0u) {
            QmiTlv t{};
            if (QmiFindTlv(m_resp, rlen, 0x01u, t) && t.len >= 5u) {
                const uint16_t mcc = LoadU16(t.data + 0u);
                const uint16_t mnc = LoadU16(t.data + 2u);
                const uint8_t desc_len = t.data[4u];
                if (t.len >= 5u + desc_len) {
                    bool mnc_3digit = false;
                    QmiTlv pcs{};
                    if (QmiFindTlv(m_resp, rlen, 0x11u, pcs) && pcs.len >= 3u) {
                        mnc_3digit = (pcs.data[2u] != 0u);
                    }
                    FormatPlmn(mcc, mnc, mnc_3digit, plmn, sizeof(plmn));
                    size_t copy_n = desc_len < sizeof(op_name) - 1u ? desc_len : sizeof(op_name) - 1u;
                    if (copy_n > 0u) memcpy(op_name, t.data + 5u, copy_n);
                    op_name[copy_n] = '\0';
                    got_home = (plmn[0] != '\0');
                }
            }
        }
        if (!got_home) {
            uint32_t rs = 0, ps = 0, dc = 0;
            uint64_t ul = 0, dl = 0;
            if (FetchServingAndDsd(rs, ps, dc, ul, dl, plmn, sizeof(plmn), op_name, sizeof(op_name)) &&
                plmn[0] != '\0') {
                got_home = true;
            }
        }
        if (!got_home) {
            m_diag.home_plmn_ok = 0u;
            m_last_ind_home_ok = false;
            return status::kProviderNotVisible;
        }
        m_diag.home_plmn_ok = 1u;
        m_last_ind_home_ok = true;

        // Windows WWAN_PROVIDER limits: ProviderId = 7 WCHARs (max 6 chars), ProviderName = 21 WCHARs (max 20 chars).
        char plmn_c[7] = {};
        char op_c[21] = {};
        CopyStr(plmn_c, sizeof(plmn_c), plmn);
        CopyStr(op_c, sizeof(op_c), op_name);

        // MBIM_PROVIDER fixed header = 32 bytes (MBIM 1.0 Table 10-50).
        InfoBufWriter w(dst, cap, 32u);
        w.AppendAsciiUtf16Le(0u, plmn_c);
        w.PutU32(8u, 1u);   // ProviderState = HOME
        w.AppendAsciiUtf16Le(12u, op_c);
        w.PutU32(20u, 1u);  // CellularClass = GSM
        w.PutU32(24u, 99u); // RSSI unknown
        w.PutU32(28u, 99u); // ErrorRate unknown
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    // ------------------------------------------------------------------------
    // MBIM_CID_VISIBLE_PROVIDERS (8) — Manual 3GPP Network Scan (QMI_NAS_NETWORK_SCAN 0x0021)
    // ------------------------------------------------------------------------
    static uint32_t MapQmiScanStatusToMbimState(uint8_t st) noexcept {
        // MBIM 1.0 Table 10-53 (MBIM_PROVIDER_STATE):
        //   0x01=Home, 0x02=Forbidden, 0x04=Preferred, 0x08=Visible, 0x10=Registered, 0x20=PreferredMulticarrier
        uint32_t mbim = 0x08u;  // MBIMProviderStateVisible
        const uint8_t avail = static_cast<uint8_t>(st & 0x03u);
        const uint8_t home  = static_cast<uint8_t>((st >> 2) & 0x03u);
        const uint8_t pref  = static_cast<uint8_t>((st >> 4) & 0x03u);
        if (avail == 2u) mbim |= 0x10u;      // Current -> Registered
        else if (avail == 3u) mbim |= 0x02u; // Forbidden
        if (home == 1u) mbim |= 0x01u;       // Home
        if (pref == 1u) mbim |= 0x04u;       // Preferred
        return mbim;
    }

    uint32_t QueryVisibleProviders(const uint8_t* info, size_t info_len,
                                   uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (m_slot_mapping_unknown) return status::kFailure;
        if (info_len > 0u && info_len < 4u) return status::kInvalidParameters;
        if (info && info_len >= 4u) {
            const uint32_t action = LoadU32(info + 0u);
            if (action > 1u) return status::kInvalidParameters;
        }
        uint8_t mode = 0xFFu;
        if (FetchDmsOpMode(mode) && mode != 0u) {
            return status::kRadioPowerOff;
        }

        // Send QMI_NAS_NETWORK_SCAN (0x0021) with empty request (full 3GPP band scan).
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kNasNetworkScan);
        size_t rlen = 0;
        uint16_t res = 0, err = 0;
        if (!CallQmiTimeout(qmi_k::kSvcNas, qmi_k::kNasNetworkScan, qb, 35000u, rlen, res, err) || res != 0u) {
            return status::kFailure;
        }

        struct ScannedPlmn {
            uint16_t mcc;
            uint16_t mnc;
            uint32_t state;
            bool     pcs_3digit;
            char     id[8];
            char     name[24];
        };
        static constexpr size_t kMaxScanned = 24u;
        ScannedPlmn list[kMaxScanned] = {};
        size_t count = 0u;

        QmiTlv t10{};
        if (QmiFindTlv(m_resp, rlen, 0x10u, t10) && t10.len >= 2u) {
            const uint16_t raw_cnt = LoadU16(t10.data);
            size_t pos = 2u;
            for (uint16_t i = 0; i < raw_cnt; ++i) {
                if (t10.len - pos < 6u) break;
                const uint16_t mcc = LoadU16(t10.data + pos + 0u);
                const uint16_t mnc = LoadU16(t10.data + pos + 2u);
                const uint8_t nst  = t10.data[pos + 4u];
                const uint8_t dlen = t10.data[pos + 5u];
                pos += 6u;
                if (t10.len - pos < dlen) break;
                if (count < kMaxScanned && mcc != 0u) {
                    ScannedPlmn& e = list[count++];
                    e.mcc = mcc;
                    e.mnc = mnc;
                    e.state = MapQmiScanStatusToMbimState(nst);
                    e.pcs_3digit = false;
                    const size_t cn = dlen < (sizeof(e.name) - 1u) ? dlen : (sizeof(e.name) - 1u);
                    if (cn > 0u) memcpy(e.name, t10.data + pos, cn);
                    e.name[cn] = '\0';
                }
                pos += dlen;
            }
        }

        // Cross-reference optional TLV 0x12 (mnc_includes_pcs_digit: u16 count + {u16 mcc, u16 mnc, u8 pcs})
        QmiTlv t12{};
        if (QmiFindTlv(m_resp, rlen, 0x12u, t12) && t12.len >= 2u) {
            const uint16_t pc_cnt = LoadU16(t12.data);
            size_t pos = 2u;
            for (uint16_t i = 0; i < pc_cnt && (t12.len - pos) >= 5u; ++i, pos += 5u) {
                const uint16_t mcc = LoadU16(t12.data + pos + 0u);
                const uint16_t mnc = LoadU16(t12.data + pos + 2u);
                const bool pcs = (t12.data[pos + 4u] != 0u);
                for (size_t j = 0; j < count; ++j) {
                    if (list[j].mcc == mcc && list[j].mnc == mnc) {
                        list[j].pcs_3digit = pcs;
                    }
                }
            }
        }

        for (size_t j = 0; j < count; ++j) {
            FormatPlmn(list[j].mcc, list[j].mnc, list[j].pcs_3digit, list[j].id, sizeof(list[j].id));
            if (list[j].name[0] == '\0') {
                CopyStr(list[j].name, sizeof(list[j].name), list[j].id);
            }
        }

        // MBIM_VISIBLE_PROVIDERS_INFO: ElementCount(4) + count * OL_PAIR(8) + MBIM_PROVIDER elements.
        const size_t fixed_hdr = 4u + count * 8u;
        InfoBufWriter w(dst, cap, fixed_hdr);
        w.PutU32(0u, static_cast<uint32_t>(count));
        for (size_t j = 0; j < count; ++j) {
            char id_c[7] = {};
            char nm_c[21] = {};
            CopyStr(id_c, sizeof(id_c), list[j].id);
            CopyStr(nm_c, sizeof(nm_c), list[j].name);

            uint8_t elem[128] = {};
            InfoBufWriter ew(elem, sizeof(elem), 32u);
            ew.AppendAsciiUtf16Le(0u, id_c);
            ew.PutU32(8u, list[j].state);
            ew.AppendAsciiUtf16Le(12u, nm_c);
            ew.PutU32(20u, 1u);   // CellularClass = GSM
            ew.PutU32(24u, 99u);  // RSSI unknown
            ew.PutU32(28u, 99u);  // ErrorRate unknown
            if (!ew.Ok()) return status::kFailure;

            uint32_t elem_off = 0u;
            if (!w.AppendRawAt(elem, ew.Size(), elem_off)) return status::kFailure;
            w.PutU32(4u + j * 8u, elem_off);
            w.PutU32(8u + j * 8u, static_cast<uint32_t>(ew.Size()));
        }
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    // ------------------------------------------------------------------------
    // MBIM_CID_REGISTER_STATE (9) & MBIM_CID_PACKET_SERVICE (10)
    // ------------------------------------------------------------------------
    bool FetchServingAndDsd(uint32_t& mbim_reg, uint32_t& ps_state, uint32_t& avail_dc,
                            uint64_t& ul_bps, uint64_t& dl_bps,
                            char* plmn, size_t plmn_cap, char* op_name, size_t op_cap) noexcept {
        mbim_reg = reg_state::kUnknown;
        ps_state = pkt_state::kDetached;
        avail_dc = data_class::kNone;
        ul_bps = 0ULL;
        dl_bps = 0ULL;
        plmn[0] = '\0';
        op_name[0] = '\0';

        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kNasGetServingSystem);
        size_t rlen = 0;
        uint16_t res = 0, err = 0;
        if (!CallQmi(qmi_k::kSvcNas, qmi_k::kNasGetServingSystem, qb, rlen, res, err) || res != 0u) {
            return false;
        }
        QmiTlv ss{};
        if (!QmiFindTlv(m_resp, rlen, 0x01u, ss) || ss.len < 5u) return false;

        const uint8_t qreg = ss.data[0u];
        const uint8_t qps = ss.data[2u];
        const uint8_t n_if = ss.data[4u];
        if (ss.len < 5u + n_if) return false;

        bool is_roaming = false;
        QmiTlv roam{};
        if (QmiFindTlv(m_resp, rlen, 0x10u, roam) && roam.len >= 1u) {
            is_roaming = (roam.data[0] == 0u);  // QMI: 0=ROAMING, 1=OFF(HOME)
        }

        switch (qreg) {
            case 0u: mbim_reg = reg_state::kDeregistered; break;
            case 1u: mbim_reg = is_roaming ? reg_state::kRoaming : reg_state::kHome; break;
            case 2u: mbim_reg = reg_state::kSearching; break;
            case 3u: mbim_reg = reg_state::kDenied; break;
            default: mbim_reg = reg_state::kUnknown; break;
        }

        ps_state = (qps == 1u) ? pkt_state::kAttached : pkt_state::kDetached;

        for (uint8_t i = 0; i < n_if; ++i) {
            switch (ss.data[5u + i]) {
                case 4u: avail_dc |= data_class::kGprs | data_class::kEdge; break;
                case 5u: avail_dc |= data_class::kUmts | data_class::kHsdpa | data_class::kHsupa; break;
                case 8u: avail_dc |= data_class::kLte; break;
                case 12u:
                    if (m_ex_version >= kMbimExVersion20) avail_dc |= data_class::k5gSa;
                    else avail_dc |= data_class::kLte;
                    break;
                default: break;
            }
        }

        QmiTlv pt{};
        if (QmiFindTlv(m_resp, rlen, 0x12u, pt) && pt.len >= 5u) {
            const uint16_t mcc = LoadU16(pt.data + 0u);
            const uint16_t mnc = LoadU16(pt.data + 2u);
            const uint8_t dlen = pt.data[4u];
            if (pt.len >= 5u + dlen) {
                FormatPlmn(mcc, mnc, false, plmn, plmn_cap);
                size_t cn = dlen < op_cap - 1u ? dlen : op_cap - 1u;
                if (cn > 0u) memcpy(op_name, pt.data + 5u, cn);
                op_name[cn] = '\0';
            }
        }

        // Note: Do NOT call QMI_DSD_GET_SYSTEM_STATUS (0x2A:0x0024) here — on SM7325 MPSS it
        // does not reply on the shared \Device\IPC control port, causing a 1500 ms WAIT_DATA
        // timeout/cancel that poisons subsequent QMI transactions.
        // Instead, when registered on LTE under MBIMEx >= 2.0, probe NAS_GET_SYS_INFO (0x004D)
        // for EN-DC / DCNR / NR5G service status, and fall back to NR5G signal TLV 0x17 if needed.
        if (m_ex_version >= kMbimExVersion20 &&
            (mbim_reg == reg_state::kHome || mbim_reg == reg_state::kRoaming) &&
            (avail_dc & data_class::kLte) != 0u &&
            (avail_dc & (data_class::k5gNsa | data_class::k5gSa)) == 0u) {
            bool detected_nsa = false;
            {
                QmiBuilder sqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kNasGetSysInfo);
                size_t srlen = 0u;
                uint16_t sres = 1u, serr = 0u;
                if (CallQmi(qmi_k::kSvcNas, qmi_k::kNasGetSysInfo, sqb, srlen, sres, serr) && sres == 0u) {
                    bool endc_avail = false;
                    bool dcnr_restricted = false;
                    bool nr5g_srv_avail = false;
                    QmiTlv t4e{}, t4f{}, t4a{};
                    if (QmiFindTlv(m_resp, srlen, 0x4Eu, t4e) && t4e.len >= 1u) {
                        endc_avail = (t4e.data[0u] == 1u);
                    }
                    if (QmiFindTlv(m_resp, srlen, 0x4Fu, t4f) && t4f.len >= 1u) {
                        dcnr_restricted = (t4f.data[0u] != 0u);
                    }
                    if (QmiFindTlv(m_resp, srlen, 0x4Au, t4a) && t4a.len >= 3u) {
                        nr5g_srv_avail = (t4a.data[0u] == 2u);
                    }
                    if ((endc_avail && !dcnr_restricted) || nr5g_srv_avail) {
                        detected_nsa = true;
                    }
                }
            }
            if (!detected_nsa) {
                QmiBuilder sigqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kNasGetSignalInfo);
                size_t siglen = 0u;
                uint16_t sigres = 1u, sigerr = 0u;
                if (CallQmi(qmi_k::kSvcNas, qmi_k::kNasGetSignalInfo, sigqb, siglen, sigres, sigerr) && sigres == 0u) {
                    QmiTlv t17{};
                    if (QmiFindTlv(m_resp, siglen, 0x17u, t17) && t17.len >= 4u) {
                        const int16_t nr_rsrp = LoadI16(t17.data);
                        if (nr_rsrp > -200 && nr_rsrp < 0) {
                            detected_nsa = true;
                        }
                    }
                }
            }
            if (detected_nsa) {
                avail_dc |= data_class::k5gNsa;
            }
        }

        m_available_data_classes = avail_dc;
        m_highest_data_class = HighestDataClass(avail_dc);

        // Integer max bitrates per highest available RAT (zero FP!).
        if ((avail_dc & (data_class::k5gSa | data_class::k5gNsa)) != 0u) {
            ul_bps = 150000000ULL;
            dl_bps = 1500000000ULL;
        } else if ((avail_dc & data_class::kLte) != 0u) {
            ul_bps = 50000000ULL;
            dl_bps = 300000000ULL;
        } else if ((avail_dc & data_class::kUmts) != 0u) {
            ul_bps = 5760000ULL;
            dl_bps = 21000000ULL;
        } else if ((avail_dc & (data_class::kGprs | data_class::kEdge)) != 0u) {
            ul_bps = 236000ULL;
            dl_bps = 473000ULL;
        }
        return true;
    }

    uint32_t QueryRegisterState(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        uint32_t rstate = reg_state::kDeregistered, ps = pkt_state::kDetached, dc = data_class::kNone;
        uint64_t ul = 0, dl = 0;
        char plmn[12] = {}, op[64] = {};
        if (!FetchServingAndDsd(rstate, ps, dc, ul, dl, plmn, sizeof(plmn), op, sizeof(op))) {
            rstate = reg_state::kDeregistered;
            dc = data_class::kNone;
        }
        // On shared-RAN MOCN networks (e.g. KDDI/SoftBank), NAS_GET_SERVING_SYSTEM can leave the
        // PLMN description empty while RegState == HOME; fall back to NAS_GET_HOME_NETWORK name.
        if (rstate == reg_state::kHome && op[0] == '\0') {
            QmiBuilder hqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kNasGetHomeNetwork);
            size_t hrlen = 0;
            uint16_t hres = 0, herr = 0;
            if (CallQmi(qmi_k::kSvcNas, qmi_k::kNasGetHomeNetwork, hqb, hrlen, hres, herr) && hres == 0u) {
                QmiTlv ht{};
                if (QmiFindTlv(m_resp, hrlen, 0x01u, ht) && ht.len >= 5u) {
                    const uint8_t dlen = ht.data[4u];
                    if (ht.len >= 5u + dlen && dlen > 0u) {
                        size_t cn = dlen < sizeof(op) - 1u ? dlen : sizeof(op) - 1u;
                        memcpy(op, ht.data + 5u, cn);
                        op[cn] = '\0';
                    }
                }
            }
        }
        m_diag.reg_state = rstate;
        m_last_ind_reg_state = rstate;

        char plmn_c[7] = {};
        char op_c[21] = {};
        CopyStr(plmn_c, sizeof(plmn_c), plmn);
        CopyStr(op_c, sizeof(op_c), op);

        const bool is_v2 = (m_ex_version >= kMbimExVersion20);
        InfoBufWriter w(dst, cap, is_v2 ? 52u : 48u);
        w.PutU32(0u, 0u);  // NwError
        w.PutU32(4u, rstate);
        w.PutU32(8u, 1u);  // RegisterMode = Automatic
        w.PutU32(12u, dc);
        w.PutU32(16u, 1u); // CurrentCellularClass = GSM
        w.AppendAsciiUtf16Le(20u, plmn_c);
        w.AppendAsciiUtf16Le(28u, op_c);
        w.AppendAsciiUtf16Le(36u, "");
        w.PutU32(44u, 0x02u);  // PacketServiceAutoAttach
        if (is_v2) {
            w.PutU32(48u, data_class::kLte | data_class::k5gNsa | data_class::k5gSa);
        }
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    uint32_t SetRegisterState(const uint8_t* info, size_t info_len,
                              uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (m_slot_mapping_unknown) return status::kFailure;
        if (!info || info_len < 16u) return status::kInvalidParameters;
        const uint32_t pid_off = LoadU32(info + 0u);
        const uint32_t pid_sz  = LoadU32(info + 4u);
        const uint32_t action  = LoadU32(info + 8u);   // 0=Automatic, 1=Manual
        const uint32_t dclass  = LoadU32(info + 12u);
        if (action > 1u) return status::kInvalidParameters;

        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kNasInitiateNetworkRegister);
        if (action == 0u) {
            qb.AddU8(0x01u, 1u);  // QMI_NAS_REGISTER_ACTION_AUTOMATIC = 1
        } else {
            char plmn[16] = {};
            size_t plen = 0u;
            if (!ReadUtf16LeAsAscii(info, info_len, pid_off, pid_sz, plmn, sizeof(plmn), plen) ||
                (plen != 5u && plen != 6u)) {
                return status::kInvalidParameters;
            }
            uint32_t mcc = 0u, mnc = 0u;
            for (size_t i = 0; i < 3u; ++i) {
                if (plmn[i] < '0' || plmn[i] > '9') return status::kInvalidParameters;
                mcc = mcc * 10u + static_cast<uint32_t>(plmn[i] - '0');
            }
            for (size_t i = 3u; i < plen; ++i) {
                if (plmn[i] < '0' || plmn[i] > '9') return status::kInvalidParameters;
                mnc = mnc * 10u + static_cast<uint32_t>(plmn[i] - '0');
            }
            uint8_t rat = 8u;  // LTE default
            if ((dclass & data_class::k5gSa) != 0u) rat = 12u;
            else if ((dclass & data_class::kLte) != 0u) rat = 8u;
            else if ((dclass & (data_class::kUmts | data_class::kHsdpa | data_class::kHsupa)) != 0u) rat = 5u;
            else if ((dclass & (data_class::kGprs | data_class::kEdge)) != 0u) rat = 4u;

            qb.AddU8(0x01u, 2u);  // QMI_NAS_REGISTER_ACTION_MANUAL = 2
            uint8_t man[5] = {};
            StoreU16(man + 0u, static_cast<uint16_t>(mcc));
            StoreU16(man + 2u, static_cast<uint16_t>(mnc));
            man[4u] = rat;
            qb.AddTlv(0x10u, man, sizeof(man));
            qb.AddU8(0x11u, 0u);  // change_duration = PERMANENT
            qb.AddU8(0x12u, (plen == 6u) ? 1u : 0u);  // mnc_includes_pcs_digit
        }

        size_t rlen = 0;
        uint16_t res = 0, err = 0;
        if (!CallQmiTimeout(qmi_k::kSvcNas, qmi_k::kNasInitiateNetworkRegister, qb, 15000u, rlen, res, err) ||
            res != 0u) {
            return status::kFailure;
        }
        QueueIndications(ind_bit::kRegisterState | ind_bit::kPacketService | ind_bit::kSignalState);
        return QueryRegisterState(dst, cap, out_len);
    }

    uint32_t QueryPacketService(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        uint32_t rstate = reg_state::kDeregistered, ps = pkt_state::kDetached, dc = data_class::kNone;
        uint64_t ul = 0, dl = 0;
        char plmn[12] = {}, op[64] = {};
        if (!FetchServingAndDsd(rstate, ps, dc, ul, dl, plmn, sizeof(plmn), op, sizeof(op))) {
            ps = pkt_state::kDetached;
            dc = data_class::kNone;
            ul = 0ULL;
            dl = 0ULL;
        }

        m_last_ind_pkt_state = ps;
        // MBIM_PACKET_SERVICE_INFO: 28 bytes (v1) or 32 bytes (MBIMEx 2.0: +FrequencyRange at +28).
        const bool is_v2 = (m_ex_version >= kMbimExVersion20);
        InfoBufWriter w(dst, cap, is_v2 ? 32u : 28u);
        w.PutU32(0u, 0u);
        w.PutU32(4u, ps);
        w.PutU32(8u, HighestDataClass(dc));
        w.PutU64(12u, ul);
        w.PutU64(20u, dl);
        if (is_v2) {
            const uint32_t freq_range = ((dc & (data_class::k5gNsa | data_class::k5gSa)) != 0u) ? 1u : 0u;
            w.PutU32(28u, freq_range);
        }
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    // ------------------------------------------------------------------------
    // MBIM_CID_SIGNAL_STATE (11)
    // ------------------------------------------------------------------------
    struct SignalDetails {
        uint32_t rssi = 99u;
        bool has_lte = false;
        int16_t lte_rsrp = 0;
        int16_t lte_snr_tenth_db = -32768;
        bool has_nr5g = false;
        int16_t nr5g_rsrp = 0;
        int16_t nr5g_snr_tenth_db = -32768;
    };

    static uint32_t EncodeMbimRsrp(bool valid, int16_t rsrp_dbm) noexcept {
        if (!valid || rsrp_dbm <= -200 || rsrp_dbm >= 0) return 127u;
        int32_t v = static_cast<int32_t>(rsrp_dbm) + 157;
        if (v < 0) v = 0;
        if (v > 126) v = 126;
        return static_cast<uint32_t>(v);
    }

    static uint32_t EncodeMbimSnr(bool valid, int16_t snr_tenth_db) noexcept {
        if (!valid || snr_tenth_db < -250 || snr_tenth_db > 500) return 128u;
        int32_t v = (static_cast<int32_t>(snr_tenth_db) + 235) / 5;
        if (v < 0) v = 0;
        if (v > 127) v = 127;
        return static_cast<uint32_t>(v);
    }

    void FetchSignalDetails(SignalDetails& out) noexcept {
        out = SignalDetails{};
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kNasGetSignalInfo);
        size_t rlen = 0;
        uint16_t res = 0, err = 0;
        if (CallQmi(qmi_k::kSvcNas, qmi_k::kNasGetSignalInfo, qb, rlen, res, err) && res == 0u) {
            QmiTlv t{};
            if (QmiFindTlv(m_resp, rlen, 0x17u, t) && t.len >= 4u) {
                const int16_t nr_rsrp = LoadI16(t.data);
                const int16_t nr_snr = LoadI16(t.data + 2u);
                if (nr_rsrp > -200 && nr_rsrp < 0) {
                    out.has_nr5g = true;
                    out.nr5g_rsrp = nr_rsrp;
                    out.nr5g_snr_tenth_db = nr_snr;
                    if (nr_rsrp >= -156 && nr_rsrp <= -31) out.rssi = RsrpToMbimRssi(nr_rsrp);
                }
            }
            if (QmiFindTlv(m_resp, rlen, 0x14u, t) && t.len >= 6u) {
                const int16_t lte_rsrp = LoadI16(t.data + 2u);
                const int16_t lte_snr = LoadI16(t.data + 4u);
                if (lte_rsrp > -200 && lte_rsrp < 0) {
                    out.has_lte = true;
                    out.lte_rsrp = lte_rsrp;
                    out.lte_snr_tenth_db = lte_snr;
                }
                if (out.rssi == 99u) {
                    if (lte_rsrp >= -140 && lte_rsrp <= -44) out.rssi = RsrpToMbimRssi(lte_rsrp);
                    else out.rssi = DbmToMbimRssi(static_cast<int8_t>(t.data[0u]));
                }
            }
            if (out.rssi == 99u && QmiFindTlv(m_resp, rlen, 0x13u, t) && t.len >= 3u) {
                out.rssi = DbmToMbimRssi(static_cast<int8_t>(t.data[0u]));
            }
            if (out.rssi == 99u && QmiFindTlv(m_resp, rlen, 0x12u, t) && t.len >= 1u) {
                out.rssi = DbmToMbimRssi(static_cast<int8_t>(t.data[0u]));
            }
        }
    }

    uint32_t FetchSignalRssi() noexcept {
        SignalDetails details{};
        FetchSignalDetails(details);
        return details.rssi;
    }

    uint32_t QuerySignalState(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        SignalDetails sig{};
        FetchSignalDetails(sig);
        m_diag.sig_rssi = sig.rssi;
        m_last_ind_rssi = sig.rssi;
        // MBIMEx 2.0 (MBIM_SIGNAL_STATE_INFO_V2) requires 28 bytes (+20 RsrpSnrOffset, +24 RsrpSnrSize).
        // Keep legacy Rssi (0..31) when only LTE/UMTS/GSM is active so netsh shows Signal % & bars;
        // when 5G NSA/SA is active with valid NR5G RSRP, populate MBIM_RSRP_SNR and set Rssi = 99.
        const bool is_v2 = (m_ex_version >= kMbimExVersion20);
        const bool is_5g_active =
            sig.has_nr5g || ((m_highest_data_class & (data_class::k5gNsa | data_class::k5gSa)) != 0u);
        const bool emit_rsrp_snr = is_v2 && is_5g_active && sig.has_nr5g;

        if (!emit_rsrp_snr) {
            InfoBufWriter w(dst, cap, is_v2 ? 28u : 20u);
            w.PutU32(0u, sig.rssi);
            w.PutU32(4u, 99u);
            w.PutU32(8u, m_sig_interval);
            w.PutU32(12u, m_rssi_threshold);
            w.PutU32(16u, m_err_threshold);
            if (is_v2) {
                w.PutU32(20u, 0u);
                w.PutU32(24u, 0u);
            }
            if (!w.Ok()) return status::kFailure;
            out_len = w.Size();
            return status::kSuccess;
        }

        const uint32_t nr_sys_type =
            (m_highest_data_class == data_class::k5gSa) ? data_class::k5gSa : data_class::k5gNsa;
        const uint32_t elem_count = sig.has_lte ? 2u : 1u;
        const uint32_t rsrp_snr_size = 4u + elem_count * 20u;

        InfoBufWriter w(dst, cap, 28u);
        w.PutU32(0u, 99u);  // Rssi = unknown when RsrpSnr carries 5G metrics
        w.PutU32(4u, 99u);
        w.PutU32(8u, m_sig_interval);
        w.PutU32(12u, m_rssi_threshold);
        w.PutU32(16u, m_err_threshold);
        uint32_t arr_off = 0u;
        if (!w.ReserveAligned(rsrp_snr_size, arr_off)) return status::kFailure;
        w.PutU32(20u, arr_off);
        w.PutU32(24u, rsrp_snr_size);
        StoreU32(dst + arr_off, elem_count);
        size_t epos = arr_off + 4u;
        if (sig.has_lte) {
            StoreU32(dst + epos + 0u, EncodeMbimRsrp(true, sig.lte_rsrp));
            StoreU32(dst + epos + 4u, EncodeMbimSnr(true, sig.lte_snr_tenth_db));
            StoreU32(dst + epos + 8u, 0u);
            StoreU32(dst + epos + 12u, 0u);
            StoreU32(dst + epos + 16u, data_class::kLte);
            epos += 20u;
        }
        StoreU32(dst + epos + 0u, EncodeMbimRsrp(true, sig.nr5g_rsrp));
        StoreU32(dst + epos + 4u, EncodeMbimSnr(true, sig.nr5g_snr_tenth_db));
        StoreU32(dst + epos + 8u, 0u);
        StoreU32(dst + epos + 12u, 0u);
        StoreU32(dst + epos + 16u, nr_sys_type);
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    uint32_t SetSignalState(const uint8_t* info, size_t info_len,
                            uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (!info || info_len < 12u) return status::kInvalidParameters;
        m_sig_interval = LoadU32(info + 0u);
        m_rssi_threshold = LoadU32(info + 4u);
        m_err_threshold = LoadU32(info + 8u);
        return QuerySignalState(dst, cap, out_len);
    }

    // ------------------------------------------------------------------------
    // MBIM_CID_CONNECT (12)
    // ------------------------------------------------------------------------
    uint32_t QueryConnect(const uint8_t* info, size_t info_len,
                          uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (!info || info_len < 4u) return status::kInvalidParameters;
        const uint32_t sid = LoadU32(info + 0u);
        if (sid >= kMaxSessions) return status::kMaxActivatedContexts;
        return WriteConnectInfo(sid, dst, cap, out_len);
    }

    uint32_t SetConnect(const uint8_t* info, size_t info_len,
                        uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (!info || info_len < 60u) return status::kInvalidParameters;
        const uint32_t sid = LoadU32(info + 0u);
        if (sid >= kMaxSessions) return status::kMaxActivatedContexts;
        const uint32_t cmd = LoadU32(info + 4u);

        char apn[104] = {};
        char user[64] = {};
        char pass[64] = {};
        size_t apn_len = 0, user_len = 0, pass_len = 0;
        if (!ReadUtf16LeAsAscii(info, info_len, LoadU32(info + 8u), LoadU32(info + 12u),
                                apn, sizeof(apn), apn_len) ||
            !ReadUtf16LeAsAscii(info, info_len, LoadU32(info + 16u), LoadU32(info + 20u),
                                user, sizeof(user), user_len) ||
            !ReadUtf16LeAsAscii(info, info_len, LoadU32(info + 24u), LoadU32(info + 28u),
                                pass, sizeof(pass), pass_len)) {
            return status::kInvalidParameters;
        }
        const uint32_t auth_proto = LoadU32(info + 36u);
        const uint32_t ipt = LoadU32(info + 40u);
        const uint8_t* ctx_uuid = info + 44u;

        if (cmd == 0u) {
            if (!DeactivateSession(sid)) return status::kFailure;
            return WriteConnectInfo(sid, dst, cap, out_len);
        }
        if (cmd != 1u) return status::kInvalidParameters;

        uint8_t mux_id = 0;
        if (!SessionIdToMuxId(sid, mux_id)) return status::kMaxActivatedContexts;

        // Idempotent duplicate Activate on an already-active session: preserve live handles/link.
        if (m_sessions[sid].active && (m_sessions[sid].pkt_handle_v4 != 0u || m_sessions[sid].pkt_handle_v6 != 0u)) {
            return WriteConnectInfo(sid, dst, cap, out_len);
        }

        EnsureDataPortOpened();

        const bool want_v4 = (ipt == ip_type::kDefault || ipt == ip_type::kIpv4 ||
                              ipt == ip_type::kIpv4v6 || ipt == ip_type::kIpv4AndIpv6);
        const bool want_v6 = (ipt == ip_type::kDefault || ipt == ip_type::kIpv6 ||
                              ipt == ip_type::kIpv4v6 || ipt == ip_type::kIpv4AndIpv6);

        uint32_t handle_v4 = 0u, handle_v6 = 0u;
        if (want_v4) {
            (void)StartWdsFamily(sid, mux_id, 4u, apn, user, pass, auth_proto, handle_v4);
        }
        if (want_v6) {
            (void)StartWdsFamily(sid, mux_id, 6u, apn, user, pass, auth_proto, handle_v6);
        }
        if (handle_v4 == 0u && handle_v6 == 0u) {
            const bool was_active = m_sessions[sid].active;
            m_sessions[sid].active = false;
            m_sessions[sid].last_nw_error = 33u;  // requested service option not subscribed / failed
            if (was_active && m_session_cb) {
                m_session_cb(m_session_ctx, sid, false, 0ULL, 0ULL, kDefaultMtu);
            }
            return status::kFailure;
        }

        SessionState& s = m_sessions[sid];
        s.active = true;
        s.ip_type = (handle_v4 && handle_v6)
                        ? ((ipt == ip_type::kIpv4AndIpv6) ? ip_type::kIpv4AndIpv6 : ip_type::kIpv4v6)
                        : (handle_v4 ? ip_type::kIpv4 : ip_type::kIpv6);
        memcpy(s.context_type, ctx_uuid, kUuidSize);
        s.pkt_handle_v4 = handle_v4;
        s.pkt_handle_v6 = handle_v6;
        s.last_nw_error = 0u;
        s.mtu = kDefaultMtu;

        RuntimeIpConfig ipcfg{};
        if (FetchRuntimeIpConfig(sid, ipcfg)) {
            if (ipcfg.v4_mtu >= 576u && ipcfg.v4_mtu <= 1500u) s.mtu = ipcfg.v4_mtu;
            else if (ipcfg.v6_mtu >= 1280u && ipcfg.v6_mtu <= 1500u) s.mtu = ipcfg.v6_mtu;
        }
        if (m_session_cb) m_session_cb(m_session_ctx, sid, true, s.uplink_bps, s.downlink_bps, s.mtu);
        return WriteConnectInfo(sid, dst, cap, out_len);
    }

    bool StartWdsFamily(uint32_t sid, uint8_t mux_id, uint8_t ip_family, const char* apn,
                        const char* user, const char* pass, uint32_t auth_proto,
                        uint32_t& out_handle) noexcept {
        out_handle = 0u;
        const uint8_t scope = WdsScope(sid, ip_family);
        uint8_t logical_slot = 0u;
        if (!VerifyActiveLogicalSubscription(logical_slot)) {
            m_diag.bind_ok = 0u;
            return false;
        }
        if (!EnsureDdsSubscription(logical_slot)) {
            m_diag.bind_ok = 0u;
            return false;
        }
        {
            // Bind this scoped WDS client to the verified logical subscription (1=Primary, 2=Secondary).
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWdsBindSubscription);
            const uint32_t wds_subs = (logical_slot == 0u) ? qmi_k::kWdsSubsPrimary : qmi_k::kWdsSubsSecondary;
            qb.AddU32(0x01u, wds_subs);
            if (!CallQmiScopedOk(qmi_k::kSvcWds, scope, qmi_k::kWdsBindSubscription, qb)) {
                m_diag.bind_ok = 0u;
                return false;
            }
        }
        {
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWdsBindMuxDataPort);
            uint8_t ep[8];
            StoreU32(ep + 0u, qmi_k::kEpTypeEmbedded);
            StoreU32(ep + 4u, qmi_k::kDefaultIfaceId);
            qb.AddTlv(0x10u, ep, sizeof(ep));
            qb.AddU8(0x11u, mux_id);
            qb.AddU32(0x13u, qmi_k::kWdsClientTypeTethered);
            if (!CallQmiScopedOk(qmi_k::kSvcWds, scope, qmi_k::kWdsBindMuxDataPort, qb)) {
                m_diag.bind_ok = 0u;
                return false;
            }
            m_diag.bind_ok = 1u;
        }
        {
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWdsSetIpFamilyPref);
            qb.AddU8(0x01u, ip_family);
            if (!CallQmiScopedOk(qmi_k::kSvcWds, scope, qmi_k::kWdsSetIpFamilyPref, qb)) return false;
        }
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWdsStartNetwork);
        if (apn && apn[0] != '\0') qb.AddString(0x14u, apn);
        const uint8_t qmi_auth = MapMbimAuthToQmi(auth_proto);
        const bool has_creds = (user && user[0] != '\0') || (pass && pass[0] != '\0');
        if (qmi_auth != 0u || has_creds) {
            qb.AddU8(0x16u, qmi_auth);
            if (user && user[0] != '\0') qb.AddString(0x17u, user);
            if (pass && pass[0] != '\0') qb.AddString(0x18u, pass);
        }
        qb.AddU8(0x19u, ip_family);  // ip_family_preference

        size_t rlen = 0;
        uint16_t res = 0, err = 0;
        if (!CallQmiScopedTimeout(qmi_k::kSvcWds, scope, qmi_k::kWdsStartNetwork, qb,
                                  kWdsStartTimeoutMs, rlen, res, err) || res != 0u) {
            m_diag.wds_start_ok = 0u;
            m_diag.wds_start_err = err;
            return false;
        }
        QmiTlv h{};
        if (!QmiFindTlv(m_resp, rlen, 0x01u, h) || h.len != 4u) {
            m_diag.wds_start_ok = 0u;
            return false;
        }
        out_handle = LoadU32(h.data);
        m_diag.wds_start_ok = (out_handle != 0u) ? 1u : 0u;
        m_diag.wds_start_err = 0u;
        return out_handle != 0u;
    }

    bool DeactivateSession(uint32_t sid) noexcept {
        if (sid >= kMaxSessions) return false;
        SessionState& s = m_sessions[sid];
        bool ok = true;
        if (s.pkt_handle_v4 != 0u) {
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWdsStopNetwork);
            qb.AddU32(0x01u, s.pkt_handle_v4);
            if (CallQmiScopedOk(qmi_k::kSvcWds, WdsScope(sid, 4u), qmi_k::kWdsStopNetwork, qb)) {
                s.pkt_handle_v4 = 0u;
            } else {
                ok = false;
            }
        }
        if (s.pkt_handle_v6 != 0u) {
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWdsStopNetwork);
            qb.AddU32(0x01u, s.pkt_handle_v6);
            if (CallQmiScopedOk(qmi_k::kSvcWds, WdsScope(sid, 6u), qmi_k::kWdsStopNetwork, qb)) {
                s.pkt_handle_v6 = 0u;
            } else {
                ok = false;
            }
        }
        const bool was_active = s.active;
        if (s.pkt_handle_v4 == 0u && s.pkt_handle_v6 == 0u) {
            s.active = false;
            if (was_active && m_session_cb) {
                m_session_cb(m_session_ctx, sid, false, 0ULL, 0ULL, kDefaultMtu);
            }
        }
        return ok;
    }

    uint32_t WriteConnectInfo(uint32_t sid, uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        const SessionState& s = m_sessions[sid];
        InfoBufWriter w(dst, cap, 36u);
        w.PutU32(0u, sid);
        w.PutU32(4u, s.active ? activation_state::kActivated : activation_state::kDeactivated);
        w.PutU32(8u, 0u);  // VoiceCallState = None
        w.PutU32(12u, s.ip_type);
        w.PutBytes(16u, s.context_type, kUuidSize);
        w.PutU32(32u, s.last_nw_error);
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    // ------------------------------------------------------------------------
    // MBIM_CID_IP_CONFIGURATION (15)
    // ------------------------------------------------------------------------
    static void StoreQmiIpv4ToBe(uint32_t qmi_host_ip, uint8_t out[4]) noexcept {
        out[0] = static_cast<uint8_t>((qmi_host_ip >> 24) & 0xFFu);
        out[1] = static_cast<uint8_t>((qmi_host_ip >> 16) & 0xFFu);
        out[2] = static_cast<uint8_t>((qmi_host_ip >> 8) & 0xFFu);
        out[3] = static_cast<uint8_t>(qmi_host_ip & 0xFFu);
    }

    bool FetchRuntimeIpConfig(uint32_t sid, RuntimeIpConfig& out) noexcept {
        out = RuntimeIpConfig{};
        const SessionState& s = m_sessions[sid];
        bool ok = false;

        if (s.pkt_handle_v4 != 0u) {
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWdsGetRuntimeSettings);
            qb.AddU32(0x10u, qmi_k::kWdsRuntimeMask);
            size_t rlen = 0;
            uint16_t res = 0, err = 0;
            if (CallQmiScoped(qmi_k::kSvcWds, WdsScope(sid, 4u), qmi_k::kWdsGetRuntimeSettings,
                              qb, rlen, res, err) && res == 0u) {
                QmiTlv t{};
                if (QmiFindTlv(m_resp, rlen, 0x1Eu, t) && t.len == 4u) {
                    StoreQmiIpv4ToBe(LoadU32(t.data), out.v4_addr);
                    out.has_v4 = true;
                    out.v4_prefix = 32u;
                    ok = true;
                }
                if (QmiFindTlv(m_resp, rlen, 0x21u, t) && t.len == 4u) {
                    out.v4_prefix = CountLeadingOnes32(LoadU32(t.data));
                }
                if (QmiFindTlv(m_resp, rlen, 0x20u, t) && t.len == 4u) {
                    StoreQmiIpv4ToBe(LoadU32(t.data), out.v4_gw);
                    out.has_v4_gw = true;
                }
                if (QmiFindTlv(m_resp, rlen, 0x15u, t) && t.len == 4u) {
                    StoreQmiIpv4ToBe(LoadU32(t.data), out.v4_dns[out.v4_dns_count++]);
                }
                if (QmiFindTlv(m_resp, rlen, 0x16u, t) && t.len == 4u && out.v4_dns_count < 2u) {
                    StoreQmiIpv4ToBe(LoadU32(t.data), out.v4_dns[out.v4_dns_count++]);
                }
                if (QmiFindTlv(m_resp, rlen, 0x29u, t) && t.len == 4u) {
                    out.v4_mtu = LoadU32(t.data);
                }
            }
        }

        if (s.pkt_handle_v6 != 0u) {
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWdsGetRuntimeSettings);
            qb.AddU32(0x10u, qmi_k::kWdsRuntimeMask);
            size_t rlen = 0;
            uint16_t res = 0, err = 0;
            if (CallQmiScoped(qmi_k::kSvcWds, WdsScope(sid, 6u), qmi_k::kWdsGetRuntimeSettings,
                              qb, rlen, res, err) && res == 0u) {
                QmiTlv t{};
                if (QmiFindTlv(m_resp, rlen, 0x25u, t) && t.len == 17u) {
                    memcpy(out.v6_addr, t.data, 16u);
                    out.v6_prefix = t.data[16u];
                    out.has_v6 = true;
                    ok = true;
                }
                if (QmiFindTlv(m_resp, rlen, 0x26u, t) && t.len >= 16u) {
                    memcpy(out.v6_gw, t.data, 16u);
                    out.has_v6_gw = true;
                }
                if (QmiFindTlv(m_resp, rlen, 0x27u, t) && t.len == 16u) {
                    memcpy(out.v6_dns[out.v6_dns_count++], t.data, 16u);
                }
                if (QmiFindTlv(m_resp, rlen, 0x28u, t) && t.len == 16u && out.v6_dns_count < 2u) {
                    memcpy(out.v6_dns[out.v6_dns_count++], t.data, 16u);
                }
                if (QmiFindTlv(m_resp, rlen, 0x29u, t) && t.len == 4u) {
                    out.v6_mtu = LoadU32(t.data);
                }
            }
        }
        return ok;
    }

    uint32_t QueryIpConfiguration(const uint8_t* info, size_t info_len,
                                  uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (!info || info_len < 4u) return status::kInvalidParameters;
        const uint32_t sid = LoadU32(info + 0u);
        if (sid >= kMaxSessions) return status::kMaxActivatedContexts;
        if (!m_sessions[sid].active) return status::kContextNotActivated;

        RuntimeIpConfig cfg{};
        if (!FetchRuntimeIpConfig(sid, cfg)) return status::kFailure;

        uint32_t v4_avail = ip_avail::kNone;
        uint32_t v6_avail = ip_avail::kNone;
        if (cfg.has_v4) v4_avail |= ip_avail::kAddress;
        if (cfg.has_v4_gw) v4_avail |= ip_avail::kGateway;
        if (cfg.v4_dns_count > 0u) v4_avail |= ip_avail::kDns;
        if (cfg.v4_mtu > 0u) v4_avail |= ip_avail::kMtu;
        if (cfg.has_v6) v6_avail |= ip_avail::kAddress;
        if (cfg.has_v6_gw) v6_avail |= ip_avail::kGateway;
        if (cfg.v6_dns_count > 0u) v6_avail |= ip_avail::kDns;
        if (cfg.v6_mtu > 0u) v6_avail |= ip_avail::kMtu;

        InfoBufWriter w(dst, cap, 60u);
        w.PutU32(0u, sid);
        w.PutU32(4u, v4_avail);
        w.PutU32(8u, v6_avail);

        if (cfg.has_v4) {
            uint8_t elem[8];
            StoreU32(elem + 0u, cfg.v4_prefix);
            memcpy(elem + 4u, cfg.v4_addr, 4u);
            uint32_t off = 0;
            w.AppendRawAt(elem, sizeof(elem), off);
            w.PutU32(12u, 1u);
            w.PutU32(16u, off);
        }
        if (cfg.has_v6) {
            uint8_t elem[20];
            StoreU32(elem + 0u, cfg.v6_prefix);
            memcpy(elem + 4u, cfg.v6_addr, 16u);
            uint32_t off = 0;
            w.AppendRawAt(elem, sizeof(elem), off);
            w.PutU32(20u, 1u);
            w.PutU32(24u, off);
        }
        if (cfg.has_v4_gw) {
            uint32_t off = 0;
            w.AppendRawAt(cfg.v4_gw, 4u, off);
            w.PutU32(28u, off);
        }
        if (cfg.has_v6_gw) {
            uint32_t off = 0;
            w.AppendRawAt(cfg.v6_gw, 16u, off);
            w.PutU32(32u, off);
        }
        if (cfg.v4_dns_count > 0u) {
            uint8_t dns_buf[8] = {};
            for (uint32_t i = 0; i < cfg.v4_dns_count; ++i) memcpy(dns_buf + i * 4u, cfg.v4_dns[i], 4u);
            uint32_t off = 0;
            w.AppendRawAt(dns_buf, cfg.v4_dns_count * 4u, off);
            w.PutU32(36u, cfg.v4_dns_count);
            w.PutU32(40u, off);
        }
        if (cfg.v6_dns_count > 0u) {
            uint8_t dns_buf[32] = {};
            for (uint32_t i = 0; i < cfg.v6_dns_count; ++i) memcpy(dns_buf + i * 16u, cfg.v6_dns[i], 16u);
            uint32_t off = 0;
            w.AppendRawAt(dns_buf, cfg.v6_dns_count * 16u, off);
            w.PutU32(44u, cfg.v6_dns_count);
            w.PutU32(48u, off);
        }
        w.PutU32(52u, cfg.v4_mtu);
        w.PutU32(56u, cfg.v6_mtu);

        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    // ------------------------------------------------------------------------
    // MBIM_UUID_SMS (CIDs 1..5) <-> QMI WMS (0x05)
    // ------------------------------------------------------------------------
    static uint32_t MapQmiTagToMbimStatus(uint8_t tag) noexcept {
        switch (tag) {
            case qmi_k::kWmsTagMtRead: return 1u;     // Old
            case qmi_k::kWmsTagMtNotRead: return 0u;  // New
            case qmi_k::kWmsTagMoSent: return 3u;     // Sent
            case qmi_k::kWmsTagMoNotSent: return 2u;  // Draft
            default: return 1u;
        }
    }

    static bool MapMbimFlagToQmiTag(uint32_t flag, uint8_t& out_tag) noexcept {
        switch (flag) {
            case 2u: out_tag = qmi_k::kWmsTagMtNotRead; return true;  // New
            case 3u: out_tag = qmi_k::kWmsTagMtRead; return true;     // Old
            case 4u: out_tag = qmi_k::kWmsTagMoSent; return true;     // Sent
            case 5u: out_tag = qmi_k::kWmsTagMoNotSent; return true;  // Draft
            default: return false;
        }
    }

    void PushPendingSmsRead(uint32_t msg_index, uint32_t mbim_status,
                            const uint8_t* pdu, uint32_t pdu_len) noexcept {
        if (!m_opened || !pdu || pdu_len == 0u || pdu_len > kMaxSmsPduBytes) return;
        if (m_pending_sms_count >= kMaxPendingSmsInds) {
            m_pending_sms_head = static_cast<uint32_t>((m_pending_sms_head + 1u) % kMaxPendingSmsInds);
            --m_pending_sms_count;
        }
        PendingSmsInd& dst = m_pending_sms[m_pending_sms_tail];
        dst.is_store_status = false;
        dst.msg_index = msg_index;
        dst.flag_or_status = mbim_status;
        dst.pdu_len = pdu_len;
        memcpy(dst.pdu, pdu, pdu_len);
        m_pending_sms_tail = static_cast<uint32_t>((m_pending_sms_tail + 1u) % kMaxPendingSmsInds);
        ++m_pending_sms_count;
        ++m_diag.ind_queued;
    }

    void PushPendingSmsStoreStatus(uint32_t store_flag, uint32_t msg_index) noexcept {
        if (!m_opened) return;
        if (m_pending_sms_count >= kMaxPendingSmsInds) {
            m_pending_sms_head = static_cast<uint32_t>((m_pending_sms_head + 1u) % kMaxPendingSmsInds);
            --m_pending_sms_count;
        }
        PendingSmsInd& dst = m_pending_sms[m_pending_sms_tail];
        dst.is_store_status = true;
        dst.msg_index = msg_index;
        dst.flag_or_status = store_flag;
        dst.pdu_len = 0u;
        m_pending_sms_tail = static_cast<uint32_t>((m_pending_sms_tail + 1u) % kMaxPendingSmsInds);
        ++m_pending_sms_count;
        ++m_diag.ind_queued;
    }

    bool FetchWmsStoreMaxSize(uint8_t storage_type, uint32_t& out_max, uint32_t& out_free,
                              bool& out_has_free) noexcept {
        out_max = 0u;
        out_free = 0u;
        out_has_free = false;
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsGetStoreMaxSize);
        qb.AddU8(0x01u, storage_type);
        qb.AddU8(0x10u, qmi_k::kWmsModeGw);
        size_t rlen = 0u;
        uint16_t res = 1u, err = 3u;
        if (!CallWms(qmi_k::kWmsGetStoreMaxSize, qb, rlen, res, err) || res != 0u) return false;
        QmiTlv t01{};
        if (!QmiFindTlv(m_resp, rlen, 0x01u, t01) || t01.len != 4u) return false;
        out_max = LoadU32(t01.data);
        QmiTlv t10{};
        if (QmiFindTlv(m_resp, rlen, 0x10u, t10) && t10.len == 4u) {
            out_free = LoadU32(t10.data);
            out_has_free = true;
        }
        return true;
    }

    bool FetchWmsSmscAddress(char* out, size_t out_cap) noexcept {
        if (out_cap == 0u) return false;
        out[0] = '\0';
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsGetSmscAddress);
        qb.AddU8(0x10u, 0u);  // index = 0
        size_t rlen = 0u;
        uint16_t res = 1u, err = 3u;
        if (!CallWms(qmi_k::kWmsGetSmscAddress, qb, rlen, res, err) || res != 0u) return false;
        QmiTlv t01{};
        if (!QmiFindTlv(m_resp, rlen, 0x01u, t01) || t01.len < 4u) return false;
        const bool is_intl = (t01.data[0u] == '1' && t01.data[1u] == '4' && t01.data[2u] == '5');
        const uint8_t dlen = t01.data[3u];
        if (static_cast<size_t>(dlen) > static_cast<size_t>(t01.len - 4u)) return false;
        size_t pos = 0u;
        if (is_intl && dlen > 0u && t01.data[4u] != '+' && pos + 1u < out_cap) {
            out[pos++] = '+';
        }
        size_t copy_n = dlen;
        if (copy_n >= out_cap - pos) copy_n = out_cap - pos - 1u;
        if (copy_n > 0u) memcpy(out + pos, t01.data + 4u, copy_n);
        out[pos + copy_n] = '\0';
        return true;
    }

    bool EnsureWmsInitialized() noexcept {
        if (m_wms_initialized) return true;

        // 1. Bind WMS subscription (best-effort; SM7325 candidate 0x004C: 0=PRI, 1=SEC).
        {
            QmiBuilder bqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsBindSubscription);
            bqb.AddU8(0x01u, m_active_logical_slot);
            (void)CallWmsOk(qmi_k::kWmsBindSubscription, bqb);
        }

        // 2. Claim primary client on persistent kPortWms.
        {
            QmiBuilder pqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsSetPrimaryClient);
            pqb.AddU8(0x01u, 1u);
            (void)CallWmsOk(qmi_k::kWmsSetPrimaryClient, pqb);
        }

        // 3. Pick preferred storage (UIM=0 preferred, fallback NV=1).
        uint32_t max_msgs = 0u, free_slots = 0u;
        bool has_free = false;
        if (FetchWmsStoreMaxSize(qmi_k::kWmsStorageUim, max_msgs, free_slots, has_free) && max_msgs > 0u) {
            m_wms_storage = qmi_k::kWmsStorageUim;
        } else if (FetchWmsStoreMaxSize(qmi_k::kWmsStorageNv, max_msgs, free_slots, has_free) && max_msgs > 0u) {
            m_wms_storage = qmi_k::kWmsStorageNv;
        } else {
            m_wms_storage = qmi_k::kWmsStorageUim;
        }

        // 4. Configure GW PP MT SMS routes (STORE_AND_NOTIFY on preferred storage).
        {
            QmiBuilder rqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsSetRoutes);
            uint8_t routes[2u + 5u * 4u] = {};
            StoreU16(routes + 0u, 5u);
            // Class 0: transfer-only to client (no storage).
            routes[2u] = 0u; routes[3u] = 0u; routes[4u] = qmi_k::kWmsStorageNone; routes[5u] = 2u;
            // Class 1: store and notify on preferred storage.
            routes[6u] = 0u; routes[7u] = 1u; routes[8u] = m_wms_storage; routes[9u] = 1u;
            // Class 2: store and notify on UIM.
            routes[10u] = 0u; routes[11u] = 2u; routes[12u] = qmi_k::kWmsStorageUim; routes[13u] = 1u;
            // Class 3: store and notify on preferred storage.
            routes[14u] = 0u; routes[15u] = 3u; routes[16u] = m_wms_storage; routes[17u] = 1u;
            // Class NONE (4): store and notify on preferred storage.
            routes[18u] = 0u; routes[19u] = 4u; routes[20u] = m_wms_storage; routes[21u] = 1u;
            rqb.AddTlv(0x01u, routes, sizeof(routes));
            rqb.AddU8(0x10u, 1u);  // transfer_ind = CLIENT
            if (!CallWmsOk(qmi_k::kWmsSetRoutes, rqb)) {
                // Fallback to minimal single class-NONE route.
                QmiBuilder fqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsSetRoutes);
                uint8_t min_route[6] = {1u, 0u, 0u, 4u, m_wms_storage, 1u};
                fqb.AddTlv(0x01u, min_route, sizeof(min_route));
                fqb.AddU8(0x10u, 1u);
                (void)CallWmsOk(qmi_k::kWmsSetRoutes, fqb);
            }
        }

        // 5. Enable MT SMS event reporting indications (0x0001).
        QmiBuilder eqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsSetEventReport);
        eqb.AddU8(0x10u, 1u);
        eqb.AddU8(0x11u, 1u);
        eqb.AddU8(0x12u, 1u);
        eqb.AddU8(0x13u, 1u);
        m_wms_initialized = CallWmsOk(qmi_k::kWmsSetEventReport, eqb);
        return m_wms_initialized;
    }

    uint32_t QuerySmsConfiguration(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        (void)EnsureWmsInitialized();

        uint32_t max_msgs = 0u, free_slots = 0u;
        bool has_free = false;
        bool got_store = FetchWmsStoreMaxSize(qmi_k::kWmsStorageUim, max_msgs, free_slots, has_free);
        if (got_store && max_msgs > 0u) {
            m_wms_storage = qmi_k::kWmsStorageUim;
        } else {
            uint32_t nv_max = 0u, nv_free = 0u;
            bool nv_has_free = false;
            if (FetchWmsStoreMaxSize(qmi_k::kWmsStorageNv, nv_max, nv_free, nv_has_free) && nv_max > 0u) {
                max_msgs = nv_max;
                free_slots = nv_free;
                has_free = nv_has_free;
                got_store = true;
                m_wms_storage = qmi_k::kWmsStorageNv;
            }
        }

        char smsc[40] = {};
        (void)FetchWmsSmscAddress(smsc, sizeof(smsc));

        uint32_t ready = m_last_ready_state;
        if (ready != ready_state::kInitialized) {
            uint8_t cs = 0u, as = 0u, p1 = 0u;
            bool has_card = false;
            if (FetchUimPrimaryState(cs, as, p1, has_card) && has_card && cs == 1u && as == 7u) {
                ready = ready_state::kInitialized;
                m_last_ready_state = ready;
            }
        }
        const uint32_t storage_state = (ready == ready_state::kInitialized) ? 1u : 0u;

        InfoBufWriter w(dst, cap, 24u);
        w.PutU32(0u, storage_state);
        w.PutU32(4u, 0u);  // Format = PDU
        w.PutU32(8u, max_msgs);
        w.PutU32(12u, 0u);  // CdmaShortMessageSize = 0
        w.AppendAsciiUtf16Le(16u, smsc);
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    uint32_t SetSmsConfiguration(const uint8_t* info, size_t info_len,
                                 uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (!info || info_len < 12u) return status::kInvalidParameters;
        const uint32_t fmt = LoadU32(info + 0u);
        if (fmt != 0u) return status::kInvalidParameters;  // Only PDU supported
        char sc[40] = {};
        size_t sc_len = 0u;
        if (!ReadUtf16LeAsAscii(info, info_len, LoadU32(info + 4u), LoadU32(info + 8u),
                                sc, sizeof(sc), sc_len)) {
            return status::kInvalidParameters;
        }
        (void)EnsureWmsInitialized();
        if (sc_len > 0u) {
            const char* addr_type = "129";
            const char* digits = sc;
            if (sc[0u] == '+') {
                addr_type = "145";
                digits = sc + 1u;
            }
            if (digits[0u] == '\0') return status::kInvalidParameters;
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsSetSmscAddress);
            qb.AddString(0x01u, digits);
            qb.AddTlv(0x10u, reinterpret_cast<const uint8_t*>(addr_type), 3u);
            qb.AddU8(0x11u, 0u);
            if (!CallWmsOk(qmi_k::kWmsSetSmscAddress, qb)) {
                return status::kFailure;
            }
        }
        return QuerySmsConfiguration(dst, cap, out_len);
    }

    uint32_t QuerySmsRead(const uint8_t* info, size_t info_len,
                          uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (!info || info_len < 12u) return status::kInvalidParameters;
        const uint32_t fmt = LoadU32(info + 0u);
        const uint32_t flag = LoadU32(info + 4u);
        const uint32_t msg_idx = LoadU32(info + 8u);
        if (fmt != 0u || flag > 5u) return status::kInvalidParameters;

        (void)EnsureWmsInitialized();

        // Single message by 1-based MBIM index -> 0-based QMI memory_index.
        if (flag == 1u) {
            if (msg_idx == 0u) return status::kInvalidParameters;
            const uint32_t qmi_idx = msg_idx - 1u;
            QmiBuilder rqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsRawRead);
            uint8_t id_buf[5];
            id_buf[0u] = m_wms_storage;
            StoreU32(id_buf + 1u, qmi_idx);
            rqb.AddTlv(0x01u, id_buf, sizeof(id_buf));
            rqb.AddU8(0x10u, qmi_k::kWmsModeGw);
            size_t rlen = 0u;
            uint16_t res = 1u, err = 3u;
            if (!CallWms(qmi_k::kWmsRawRead, rqb, rlen, res, err) || res != 0u) {
                return status::kReadFailure;
            }
            QmiTlv rt{};
            if (!QmiFindTlv(m_resp, rlen, 0x01u, rt) || rt.len < 4u) return status::kReadFailure;
            const uint8_t tag = rt.data[0u];
            const uint8_t qfmt = rt.data[1u];
            const uint16_t raw_len = LoadU16(rt.data + 2u);
            if (qfmt != qmi_k::kWmsFormatGwPp || static_cast<size_t>(raw_len) > static_cast<size_t>(rt.len - 4u)) {
                return status::kReadFailure;
            }
            const size_t rec_size = 16u + raw_len;
            const size_t rec_aligned = (rec_size + 3u) & ~size_t(3u);
            if (16u + rec_aligned > cap) return status::kFailure;
            memset(dst, 0, 16u + rec_aligned);
            StoreU32(dst + 0u, 0u);  // SmsFormat = PDU
            StoreU32(dst + 4u, 1u);  // ElementCount = 1
            StoreU32(dst + 8u, 16u);
            StoreU32(dst + 12u, static_cast<uint32_t>(rec_size));
            StoreU32(dst + 16u, msg_idx);
            StoreU32(dst + 20u, MapQmiTagToMbimStatus(tag));
            StoreU32(dst + 24u, 16u);  // PduDataOffset relative to MBIM_SMS_PDU_RECORD
            StoreU32(dst + 28u, raw_len);
            if (raw_len > 0u) memcpy(dst + 32u, rt.data + 4u, raw_len);
            out_len = 16u + rec_aligned;
            return status::kSuccess;
        }

        // Batch read (All/New/Old/Sent/Draft) via WMS_LIST_MESSAGES (0x31).
        QmiBuilder lqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsListMessages);
        lqb.AddU8(0x01u, m_wms_storage);
        uint8_t req_tag = 0u;
        if (MapMbimFlagToQmiTag(flag, req_tag)) {
            lqb.AddU8(0x10u, req_tag);
        }
        lqb.AddU8(0x11u, qmi_k::kWmsModeGw);
        size_t llen = 0u;
        uint16_t res = 1u, err = 3u;
        if (!CallWms(qmi_k::kWmsListMessages, lqb, llen, res, err) || res != 0u) {
            return status::kReadFailure;
        }

        struct ListedMsg {
            uint32_t qmi_idx;
            uint8_t tag;
        };
        static constexpr size_t kMaxBatch = 48u;
        ListedMsg listed[kMaxBatch] = {};
        size_t listed_count = 0u;

        QmiTlv lt{};
        if (QmiFindTlv(m_resp, llen, 0x01u, lt) && lt.len >= 4u) {
            const uint32_t raw_count = LoadU32(lt.data);  // SM7325 wire format: u32 LE count!
            const uint32_t max_entries = static_cast<uint32_t>((lt.len - 4u) / 5u);
            if (raw_count > max_entries) return status::kReadFailure;
            for (uint32_t i = 0u; i < raw_count && listed_count < kMaxBatch; ++i) {
                const uint32_t qidx = LoadU32(lt.data + 4u + static_cast<size_t>(i) * 5u);
                const uint8_t tag = lt.data[4u + static_cast<size_t>(i) * 5u + 4u];
                if (qidx == 0xFFFFFFFFu) continue;
                listed[listed_count++] = ListedMsg{qidx, tag};
            }
        }

        if (cap < 8u) return status::kFailure;
        if (listed_count > (cap - 8u) / 8u) listed_count = (cap - 8u) / 8u;
        if (listed_count == 0u) {
            StoreU32(dst + 0u, 0u);
            StoreU32(dst + 4u, 0u);
            out_len = 8u;
            return status::kSuccess;
        }

        const size_t reserved_ol_end = 8u + listed_count * 8u;
        size_t write_pos = reserved_ol_end;
        uint32_t rec_offs[kMaxBatch] = {};
        uint32_t rec_sizes[kMaxBatch] = {};
        size_t actual = 0u;

        for (size_t i = 0u; i < listed_count; ++i) {
            QmiBuilder rqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsRawRead);
            uint8_t id_buf[5];
            id_buf[0u] = m_wms_storage;
            StoreU32(id_buf + 1u, listed[i].qmi_idx);
            rqb.AddTlv(0x01u, id_buf, sizeof(id_buf));
            rqb.AddU8(0x10u, qmi_k::kWmsModeGw);
            size_t rlen = 0u;
            uint16_t rres = 1u, rerr = 3u;
            if (!CallWms(qmi_k::kWmsRawRead, rqb, rlen, rres, rerr) || rres != 0u) continue;
            QmiTlv rt{};
            if (!QmiFindTlv(m_resp, rlen, 0x01u, rt) || rt.len < 4u) continue;
            const uint8_t tag = rt.data[0u];
            const uint8_t qfmt = rt.data[1u];
            const uint16_t raw_len = LoadU16(rt.data + 2u);
            if (qfmt != qmi_k::kWmsFormatGwPp || static_cast<size_t>(raw_len) > static_cast<size_t>(rt.len - 4u)) {
                continue;
            }
            const size_t rec_size = 16u + raw_len;
            const size_t rec_aligned = (rec_size + 3u) & ~size_t(3u);
            if (rec_aligned > cap - write_pos) break;
            memset(dst + write_pos, 0, rec_aligned);
            StoreU32(dst + write_pos + 0u, listed[i].qmi_idx + 1u);
            StoreU32(dst + write_pos + 4u, MapQmiTagToMbimStatus(tag));
            StoreU32(dst + write_pos + 8u, 16u);  // PduDataOffset relative to MBIM_SMS_PDU_RECORD
            StoreU32(dst + write_pos + 12u, raw_len);
            if (raw_len > 0u) memcpy(dst + write_pos + 16u, rt.data + 4u, raw_len);
            rec_offs[actual] = static_cast<uint32_t>(write_pos);
            rec_sizes[actual] = static_cast<uint32_t>(rec_size);
            write_pos += rec_aligned;
            ++actual;
        }

        const size_t final_ol_end = 8u + actual * 8u;
        const size_t shift = reserved_ol_end - final_ol_end;
        if (shift > 0u && write_pos > reserved_ol_end) {
            memmove(dst + final_ol_end, dst + reserved_ol_end, write_pos - reserved_ol_end);
        }
        StoreU32(dst + 0u, 0u);  // SmsFormat = PDU
        StoreU32(dst + 4u, static_cast<uint32_t>(actual));
        for (size_t j = 0u; j < actual; ++j) {
            StoreU32(dst + 8u + j * 8u, static_cast<uint32_t>(rec_offs[j] - shift));
            StoreU32(dst + 12u + j * 8u, rec_sizes[j]);
        }
        out_len = write_pos - shift;
        return status::kSuccess;
    }

    uint32_t SetSmsSend(const uint8_t* info, size_t info_len,
                        uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (!info || info_len < 12u) return status::kInvalidParameters;
        const uint32_t fmt = LoadU32(info + 0u);
        if (fmt != 0u) return status::kInvalidParameters;
        const uint32_t pdu_off = LoadU32(info + 4u);  // relative to offset +4 (MBIM_SMS_SEND_PDU)
        const uint32_t pdu_sz = LoadU32(info + 8u);
        if (pdu_off < 8u || pdu_sz == 0u || pdu_sz > kMaxSmsPduBytes ||
            !ValidateOlPair(info_len - 4u, pdu_off, pdu_sz)) {
            return status::kInvalidParameters;
        }
        const uint8_t* pdu = info + 4u + pdu_off;

        (void)EnsureWmsInitialized();

        QmiBuilder sqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsRawSend);
        uint8_t send_buf[3u + kMaxSmsPduBytes];
        send_buf[0u] = qmi_k::kWmsFormatGwPp;
        StoreU16(send_buf + 1u, static_cast<uint16_t>(pdu_sz));
        memcpy(send_buf + 3u, pdu, pdu_sz);
        sqb.AddTlv(0x01u, send_buf, 3u + pdu_sz);

        size_t rlen = 0u;
        uint16_t res = 1u, err = 3u;
        if (!CallWms(qmi_k::kWmsRawSend, sqb, rlen, res, err)) return status::kFailure;
        if (res != 0u) {
            return (err == 0x0003u || err == 0x0030u) ? status::kInvalidParameters : status::kFailure;
        }
        uint16_t msg_id = 0u;
        QmiTlv t01{};
        if (!QmiFindTlv(m_resp, rlen, 0x01u, t01) || t01.len < 2u) return status::kFailure;
        msg_id = LoadU16(t01.data);

        InfoBufWriter w(dst, cap, 4u);
        w.PutU32(0u, msg_id);
        if (!w.Ok()) return status::kFailure;
        out_len = 4u;
        return status::kSuccess;
    }

    uint32_t SetSmsDelete(const uint8_t* info, size_t info_len) noexcept {
        if (!info || info_len < 8u) return status::kInvalidParameters;
        const uint32_t flag = LoadU32(info + 0u);
        const uint32_t msg_idx = LoadU32(info + 4u);
        if (flag > 5u) return status::kInvalidParameters;
        if (flag == 1u && msg_idx == 0u) return status::kInvalidParameters;

        (void)EnsureWmsInitialized();

        QmiBuilder dqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsDelete);
        dqb.AddU8(0x01u, m_wms_storage);
        if (flag == 1u) {
            dqb.AddU32(0x10u, msg_idx - 1u);
        } else {
            uint8_t tag = 0u;
            if (MapMbimFlagToQmiTag(flag, tag)) {
                dqb.AddU8(0x11u, tag);
            }
        }
        dqb.AddU8(0x12u, qmi_k::kWmsModeGw);
        return CallWmsOk(qmi_k::kWmsDelete, dqb) ? status::kSuccess : status::kFailure;
    }

    uint32_t QuerySmsMessageStoreStatus(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        (void)EnsureWmsInitialized();

        uint32_t max_slots = 0u, free_slots = 0u;
        bool has_free = false;
        (void)FetchWmsStoreMaxSize(m_wms_storage, max_slots, free_slots, has_free);

        uint32_t store_flag = 0u;
        if (has_free && max_slots > 0u && free_slots == 0u) {
            store_flag |= 0x01u;  // MBIM_SMS_FLAG_STORE_FULL
        }

        uint32_t newest_idx = 0u;
        QmiBuilder lqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWmsListMessages);
        lqb.AddU8(0x01u, m_wms_storage);
        lqb.AddU8(0x10u, qmi_k::kWmsTagMtNotRead);
        lqb.AddU8(0x11u, qmi_k::kWmsModeGw);
        size_t llen = 0u;
        uint16_t res = 1u, err = 3u;
        if (CallWms(qmi_k::kWmsListMessages, lqb, llen, res, err) && res == 0u) {
            QmiTlv lt{};
            if (QmiFindTlv(m_resp, llen, 0x01u, lt) && lt.len >= 4u) {
                const uint32_t count = LoadU32(lt.data);  // u32 LE count!
                const uint32_t max_entries = static_cast<uint32_t>((lt.len - 4u) / 5u);
                if (count > 0u && count <= max_entries) {
                    bool found_valid = false;
                    uint32_t best_qmi_idx = 0u;
                    for (uint32_t i = 0u; i < count; ++i) {
                        const uint32_t qidx = LoadU32(lt.data + 4u + static_cast<size_t>(i) * 5u);
                        if (qidx == 0xFFFFFFFFu) continue;
                        if (!found_valid || qidx > best_qmi_idx) {
                            best_qmi_idx = qidx;
                            found_valid = true;
                        }
                    }
                    if (found_valid) {
                        store_flag |= 0x02u;  // MBIM_SMS_FLAG_NEW_MESSAGE
                        newest_idx = best_qmi_idx + 1u;
                    }
                }
            }
        }

        InfoBufWriter w(dst, cap, 8u);
        w.PutU32(0u, store_flag);
        w.PutU32(4u, newest_idx);
        if (!w.Ok()) return status::kFailure;
        out_len = 8u;
        return status::kSuccess;
    }

    // ------------------------------------------------------------------------
    // MS LTE Attach Context ({B578F036-50A1-4435-B5C1-98E4E25285A2})
    // ------------------------------------------------------------------------
    static uint8_t MapMbimAuthToQmi(uint32_t mbim_auth) noexcept {
        switch (mbim_auth) {
            case 1u: return 1u;  // PAP
            case 2u: return 2u;  // CHAP
            case 3u: return 3u;  // MsChapV2 -> PAP|CHAP
            default: return 0u;  // NONE
        }
    }

    static uint32_t MapQmiAuthToMbim(uint8_t qmi_auth) noexcept {
        if ((qmi_auth & 0x03u) == 0x03u) return 2u;  // prefer CHAP
        if ((qmi_auth & 0x02u) != 0u) return 2u;     // CHAP
        if ((qmi_auth & 0x01u) != 0u) return 1u;     // PAP
        return 0u;
    }

    static uint8_t MapMbimIpTypeToQmiPdp(uint32_t mbim_ip) noexcept {
        switch (mbim_ip) {
            case ip_type::kIpv4: return 0u;   // IPV4
            case ip_type::kIpv6: return 2u;   // IPV6
            default: return 3u;               // IPV4V6
        }
    }

    static uint32_t MapQmiPdpToMbimIpType(uint8_t pdp) noexcept {
        switch (pdp) {
            case 0u: return ip_type::kIpv4;
            case 2u: return ip_type::kIpv6;
            default: return ip_type::kIpv4v6;
        }
    }

    void BindControlWdsToActiveSub() noexcept {
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWdsBindSubscription);
        const uint32_t wds_subs =
            (m_active_logical_slot == 0u) ? qmi_k::kWdsSubsPrimary : qmi_k::kWdsSubsSecondary;
        qb.AddU32(0x01u, wds_subs);
        (void)CallQmiOk(qmi_k::kSvcWds, qmi_k::kWdsBindSubscription, qb);
    }

    void RefreshLteAttachCacheFromProfile1() noexcept {
        BindControlWdsToActiveSub();
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWdsGetProfileSettings);
        const uint8_t prof_id[2] = {qmi_k::kWdsProfileType3gpp, 1u};
        qb.AddTlv(0x01u, prof_id, sizeof(prof_id));
        size_t rlen = 0;
        uint16_t res = 0, err = 0;
        if (!CallQmi(qmi_k::kSvcWds, qmi_k::kWdsGetProfileSettings, qb, rlen, res, err) || res != 0u) {
            return;
        }
        LteAttachContextCache c{};
        c.valid = true;
        c.source = 1u;
        c.ip_type = ip_type::kIpv4v6;
        QmiTlv t{};
        if (QmiFindTlv(m_resp, rlen, 0x11u, t) && t.len == 1u) c.ip_type = MapQmiPdpToMbimIpType(t.data[0]);
        if (QmiFindTlv(m_resp, rlen, 0x14u, t)) CopyTlvString(t, c.apn, sizeof(c.apn));
        if (QmiFindTlv(m_resp, rlen, 0x1Bu, t)) CopyTlvString(t, c.user, sizeof(c.user));
        if (QmiFindTlv(m_resp, rlen, 0x1Cu, t)) CopyTlvString(t, c.pass, sizeof(c.pass));
        if (QmiFindTlv(m_resp, rlen, 0x1Du, t) && t.len == 1u) c.auth_proto = MapQmiAuthToMbim(t.data[0]);
        m_attach_cache = c;
    }

    uint32_t WriteLteAttachConfigInfo(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        // Header: Operation(4) + ElementCount(4) + 3 * OL_PAIR(8) = 32 bytes.
        InfoBufWriter w(dst, cap, 32u);
        w.PutU32(0u, 0u);  // MbimMsLteAttachContextOperationDefault
        w.PutU32(4u, 3u);  // Home(0), Partner(1), NonPartner(2)

        const size_t apn_bytes = strlen(m_attach_cache.apn) * 2u;
        const size_t user_bytes = strlen(m_attach_cache.user) * 2u;
        const size_t pass_bytes = strlen(m_attach_cache.pass) * 2u;

        for (uint32_t roaming = 0u; roaming < 3u; ++roaming) {
            uint8_t elem[512];
            InfoBufWriter ew(elem, sizeof(elem), 44u);
            ew.PutU32(0u, m_attach_cache.ip_type);
            ew.PutU32(4u, roaming);
            ew.PutU32(8u, m_attach_cache.source);
            ew.AppendAsciiUtf16Le(12u, apn_bytes ? m_attach_cache.apn : "");
            ew.AppendAsciiUtf16Le(20u, user_bytes ? m_attach_cache.user : "");
            ew.AppendAsciiUtf16Le(28u, pass_bytes ? m_attach_cache.pass : "");
            ew.PutU32(36u, 0u);  // Compression = None
            ew.PutU32(40u, m_attach_cache.auth_proto);
            if (!ew.Ok()) return status::kFailure;

            uint32_t elem_off = 0u;
            if (!w.AppendRawAt(elem, ew.Size(), elem_off)) return status::kFailure;
            w.PutU32(8u + roaming * 8u, elem_off);
            w.PutU32(12u + roaming * 8u, static_cast<uint32_t>(ew.Size()));
        }
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    uint32_t QueryMsLteAttachConfig(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        RefreshLteAttachCacheFromProfile1();
        return WriteLteAttachConfigInfo(dst, cap, out_len);
    }

    uint32_t SetMsLteAttachConfig(const uint8_t* info, size_t info_len,
                                  uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (!info || info_len < 8u) return status::kInvalidParameters;
        const uint32_t op = LoadU32(info + 0u);
        if (op == 1u) {
            // RestoreFactory: clear local cache and report success.
            memset(&m_attach_cache, 0, sizeof(m_attach_cache));
            m_attach_cache.ip_type = ip_type::kIpv4v6;
            m_attach_cache.source = 1u;
            return WriteLteAttachConfigInfo(dst, cap, out_len);
        }
        if (op != 0u) return status::kInvalidParameters;

        const uint32_t count = LoadU32(info + 4u);
        if (count == 0u || count > 8u || info_len < 8u + static_cast<size_t>(count) * 8u) {
            return status::kInvalidParameters;
        }

        // Parse contexts and prefer Roaming == 0 (Home), else first valid context.
        LteAttachContextCache chosen{};
        bool have_chosen = false;
        for (uint32_t i = 0u; i < count; ++i) {
            const uint32_t off = LoadU32(info + 8u + i * 8u);
            const uint32_t sz = LoadU32(info + 12u + i * 8u);
            if (!ValidateOlPair(info_len, off, sz) || sz < 44u) return status::kInvalidParameters;
            const uint8_t* ctx = info + off;
            LteAttachContextCache cand{};
            cand.valid = true;
            cand.ip_type = LoadU32(ctx + 0u);
            const uint32_t roaming = LoadU32(ctx + 4u);
            cand.source = LoadU32(ctx + 8u);
            size_t al = 0u, ul = 0u, pl = 0u;
            if (!ReadUtf16LeAsAscii(ctx, sz, LoadU32(ctx + 12u), LoadU32(ctx + 16u),
                                    cand.apn, sizeof(cand.apn), al) ||
                !ReadUtf16LeAsAscii(ctx, sz, LoadU32(ctx + 20u), LoadU32(ctx + 24u),
                                    cand.user, sizeof(cand.user), ul) ||
                !ReadUtf16LeAsAscii(ctx, sz, LoadU32(ctx + 28u), LoadU32(ctx + 32u),
                                    cand.pass, sizeof(cand.pass), pl)) {
                return status::kInvalidParameters;
            }
            cand.auth_proto = LoadU32(ctx + 40u);
            if (!have_chosen || roaming == 0u) {
                chosen = cand;
                have_chosen = true;
                if (roaming == 0u) break;
            }
        }
        if (!have_chosen) return status::kInvalidParameters;

        // Write 3GPP Profile 1 for the active subscription via WDS_MODIFY_PROFILE_SETTINGS (0x01:0x28).
        BindControlWdsToActiveSub();
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWdsModifyProfile);
        const uint8_t prof_id[2] = {qmi_k::kWdsProfileType3gpp, 1u};
        qb.AddTlv(0x01u, prof_id, sizeof(prof_id));
        qb.AddU8(0x11u, MapMbimIpTypeToQmiPdp(chosen.ip_type));
        qb.AddString(0x14u, chosen.apn);
        qb.AddString(0x1Bu, chosen.user);
        qb.AddString(0x1Cu, chosen.pass);
        qb.AddU8(0x1Du, MapMbimAuthToQmi(chosen.auth_proto));
        const bool mod_ok = CallQmiOk(qmi_k::kSvcWds, qmi_k::kWdsModifyProfile, qb);
        m_diag.attach_cfg_ok = mod_ok ? 1u : 0u;
        if (!mod_ok) return status::kFailure;

        // Best-effort: ensure Profile 1 is in the LTE Attach PDN List (0x01:0x93).
        QmiBuilder lqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kWdsSetLteAttachPdnList);
        const uint8_t plist[3] = {1u, 1u, 0u};  // count=1, profile_id=1 (uint16 LE)
        lqb.AddTlv(0x01u, plist, sizeof(plist));
        lqb.AddU8(0x10u, 1u);  // action = NONE
        (void)CallQmiOk(qmi_k::kSvcWds, qmi_k::kWdsSetLteAttachPdnList, lqb);

        m_attach_cache = chosen;
        return WriteLteAttachConfigInfo(dst, cap, out_len);
    }

    uint32_t QueryMsLteAttachStatus(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        uint32_t rstate = reg_state::kDeregistered, ps = pkt_state::kDetached, dc = data_class::kNone;
        uint64_t ul = 0, dl = 0;
        char plmn[12] = {}, op[64] = {};
        (void)FetchServingAndDsd(rstate, ps, dc, ul, dl, plmn, sizeof(plmn), op, sizeof(op));
        if (!m_attach_cache.valid) RefreshLteAttachCacheFromProfile1();

        InfoBufWriter w(dst, cap, 40u);
        w.PutU32(0u, (ps == pkt_state::kAttached) ? 1u : 0u);  // MbimMsLteAttachStateAttached=1
        w.PutU32(4u, m_attach_cache.ip_type);
        w.AppendAsciiUtf16Le(8u, m_attach_cache.apn);
        w.AppendAsciiUtf16Le(16u, m_attach_cache.user);
        w.AppendAsciiUtf16Le(24u, m_attach_cache.pass);
        w.PutU32(32u, 0u);  // Compression = None
        w.PutU32(36u, m_attach_cache.auth_proto);
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    // ------------------------------------------------------------------------
    // MS Basic Connect Extensions (MBIMEx 2.0/3.0 + Dual-SIM)
    // ------------------------------------------------------------------------
    uint32_t HandleMsVersion(const uint8_t* info, size_t info_len,
                             uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (info && info_len >= 4u) {
            const uint16_t host_ex = LoadU16(info + 2u);
            if (host_ex >= kMbimExVersion10) {
                m_ex_version = (host_ex < m_max_ex_version) ? host_ex : m_max_ex_version;
            }
        }
        InfoBufWriter w(dst, cap, 4u);
        w.PutU16(0u, kMbimVersion10);
        w.PutU16(2u, m_ex_version);
        if (!w.Ok()) return status::kFailure;
        out_len = 4u;
        return status::kSuccess;
    }

    uint32_t QueryMsSysCaps(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        uint32_t num_slots = 2u;
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kUimGetSlotsStatus);
        size_t rlen = 0;
        uint16_t res = 0, err = 0;
        if (CallQmi(qmi_k::kSvcUim, qmi_k::kUimGetSlotsStatus, qb, rlen, res, err) && res == 0u) {
            QmiTlv t{};
            if (QmiFindTlv(m_resp, rlen, 0x10u, t) && t.len >= 1u && t.data[0] > 0u) {
                num_slots = t.data[0];
            }
        }
        const uint64_t dev_id = Fnv1a64(m_last_imei[0] ? m_last_imei : "SM7325-EPIMBB",
                                        strlen(m_last_imei[0] ? m_last_imei : "SM7325-EPIMBB"));

        InfoBufWriter w(dst, cap, 20u);
        w.PutU32(0u, 1u);         // NumberOfExecutors = 1 (Windows WwanSvc DSSA)
        w.PutU32(4u, num_slots);  // NumberOfSlots (2 physical on Spacewar)
        w.PutU32(8u, 1u);         // Concurrency = 1
        w.PutU64(12u, dev_id);    // DeviceId
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    void WipeAttachCache() noexcept {
        memset(&m_attach_cache, 0, sizeof(m_attach_cache));
        m_attach_cache.ip_type = ip_type::kIpv4v6;
        m_attach_cache.source = 1u;
    }

    uint32_t QuerySlotMappings(uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (m_slot_mapping_unknown) {
            // Re-verify actual hardware slot state before reporting a mapping; refuse to report stale state.
            bool is_active = false;
            uint8_t logical_zero_based = 0u;
            bool out_of_range = false;
            if (ResolvePhysicalSlotStatus(m_active_slot, is_active, logical_zero_based, out_of_range) && is_active) {
                m_active_logical_slot = logical_zero_based;
                m_slot_mapping_unknown = false;
            } else {
                const uint32_t other = (m_active_slot == 0u) ? 1u : 0u;
                if (ResolvePhysicalSlotStatus(other, is_active, logical_zero_based, out_of_range) && is_active) {
                    m_active_slot = other;
                    m_active_logical_slot = logical_zero_based;
                    m_slot_mapping_unknown = false;
                } else {
                    out_len = 0u;
                    return status::kFailure;
                }
            }
        }
        // MBIM_MS_DEVICE_SLOT_MAPPING_INFO: MapCount(0)=1, OlOffset(4)=12, OlSize(8)=4, SlotIndex(12).
        InfoBufWriter w(dst, cap, 16u);
        w.PutU32(0u, 1u);
        w.PutU32(4u, 12u);
        w.PutU32(8u, 4u);
        w.PutU32(12u, m_active_slot);
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    bool ResolvePhysicalSlotStatus(uint32_t phys_slot, bool& out_is_active,
                                   uint8_t& out_logical_zero_based,
                                   bool& out_slot_out_of_range) noexcept {
        out_is_active = false;
        out_logical_zero_based = 0u;
        out_slot_out_of_range = false;

        QmiBuilder sqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kUimGetSlotsStatus);
        size_t rlen = 0;
        uint16_t res = 0, err = 0;
        if (!CallQmi(qmi_k::kSvcUim, qmi_k::kUimGetSlotsStatus, sqb, rlen, res, err) || res != 0u) {
            return false;
        }
        QmiTlv t{};
        if (!QmiFindTlv(m_resp, rlen, 0x10u, t) || t.len < 1u) {
            return false;
        }
        const uint8_t num_slots = t.data[0];
        if (phys_slot >= num_slots) {
            out_slot_out_of_range = true;
            return false;
        }
        size_t pos = 1u;
        for (uint8_t i = 0; i < num_slots; ++i) {
            if (t.len - pos < 10u) return false;
            pos += 4u;  // physical_card_status
            const uint32_t slot_st = LoadU32(t.data + pos);
            pos += 4u;
            const uint8_t logical_1based = t.data[pos++];
            const uint8_t iccid_len = t.data[pos++];
            if (t.len - pos < iccid_len) return false;
            pos += iccid_len;
            if (i == phys_slot) {
                if (slot_st == 1u) {
                    if (logical_1based < 1u || logical_1based > 2u) return false;
                    out_is_active = true;
                    out_logical_zero_based = static_cast<uint8_t>(logical_1based - 1u);
                    return true;
                }
                if (slot_st == 0u) {
                    out_is_active = false;
                    out_logical_zero_based = 0u;
                    return true;
                }
                return false;  // Malformed physical_slot_status
            }
        }
        return false;
    }

    bool QueryCurrentDds(uint32_t& out_dds) noexcept {
        out_dds = 0u;
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kDsdGetCurrentDds);
        size_t rlen = 0;
        uint16_t res = 0, err = 0;
        if (!CallQmi(qmi_k::kSvcDsd, qmi_k::kDsdGetCurrentDds, qb, rlen, res, err) || res != 0u) {
            return false;
        }
        QmiTlv t{};
        if (!QmiFindTlv(m_resp, rlen, 0x10u, t) || t.len != 4u) {
            return false;
        }
        out_dds = LoadU32(t.data);
        return out_dds == qmi_k::kDsdSubsPrimary || out_dds == qmi_k::kDsdSubsSecondary;
    }

    bool EnsureDdsSubscription(uint8_t logical_zero_based) noexcept {
        const uint32_t want_dds = (logical_zero_based == 0u) ? qmi_k::kDsdSubsPrimary : qmi_k::kDsdSubsSecondary;
        uint32_t cur_dds = 0u;
        if (QueryCurrentDds(cur_dds) && cur_dds == want_dds) {
            return true;
        }
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kDsdSwitchDds);
        qb.AddU32(0x01u, want_dds);
        qb.AddU32(0x10u, qmi_k::kDsdSwitchPermanent);
        if (!CallQmiOk(qmi_k::kSvcDsd, qmi_k::kDsdSwitchDds, qb)) {
            return false;
        }
        // DSD_SWITCH_DDS completes asynchronously on SM7325 MPSS (typically ~0.5-1.5s);
        // poll DSD_GET_CURRENT_DDS until MPSS confirms the new DDS.
        for (unsigned poll = 0; poll < 15u; ++poll) {
            if (QueryCurrentDds(cur_dds) && cur_dds == want_dds) {
                return true;
            }
            m_qmi.SleepMs(200u);
        }
        return false;
    }

    bool VerifyActiveLogicalSubscription(uint8_t& out_logical_zero_based) noexcept {
        if (m_slot_mapping_unknown) {
            return false;
        }
        bool is_active = false;
        uint8_t resolved = 0u;
        bool out_of_range = false;
        if (!ResolvePhysicalSlotStatus(m_active_slot, is_active, resolved, out_of_range) || !is_active) {
            return false;
        }
        m_active_logical_slot = resolved;
        out_logical_zero_based = resolved;
        return true;
    }

    void ReconcileAfterFailedSwitch(uint32_t prev_slot, uint32_t attempted_slot) noexcept {
        // Always wipe cached SIM attach credentials whenever a physical remap occurred.
        WipeAttachCache();

        // Attempt to roll back physical remap to prev_slot on logical slot 1.
        QmiBuilder rb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kUimSwitchSlot);
        rb.AddU8(0x01u, 1u);
        rb.AddU32(0x02u, prev_slot + 1u);
        (void)CallQmiOk(qmi_k::kSvcUim, qmi_k::kUimSwitchSlot, rb);

        // Reconcile m_active_slot / m_active_logical_slot with actual hardware slot status;
        // if BOTH reconciliation reads fail, mark mapping unknown so QuerySlotMappings/PIN/data
        // never use or report a stale slot until re-verified!
        bool is_active = false;
        uint8_t logical_zero_based = 0u;
        bool out_of_range = false;
        if (ResolvePhysicalSlotStatus(prev_slot, is_active, logical_zero_based, out_of_range) && is_active) {
            m_active_slot = prev_slot;
            m_active_logical_slot = logical_zero_based;
            m_slot_mapping_unknown = false;
            return;
        }
        if (ResolvePhysicalSlotStatus(attempted_slot, is_active, logical_zero_based, out_of_range) && is_active) {
            m_active_slot = attempted_slot;
            m_active_logical_slot = logical_zero_based;
            m_slot_mapping_unknown = false;
            return;
        }
        m_slot_mapping_unknown = true;
    }

    uint32_t SetSlotMappings(const uint8_t* info, size_t info_len,
                             uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        auto fail_with_current = [&](uint32_t err_st) noexcept -> uint32_t {
            if (m_slot_mapping_unknown) {
                out_len = 0u;
            } else {
                (void)QuerySlotMappings(dst, cap, out_len);
            }
            return err_st;
        };

        if (!info || info_len < 12u) return fail_with_current(status::kInvalidParameters);
        const uint32_t map_count = LoadU32(info + 0u);
        if (map_count != 1u) return fail_with_current(status::kInvalidParameters);
        const uint32_t off = LoadU32(info + 4u);
        const uint32_t sz = LoadU32(info + 8u);
        if (!ValidateOlPair(info_len, off, sz) || sz != 4u) return fail_with_current(status::kInvalidParameters);
        const uint32_t target_slot = LoadU32(info + off);
        if (target_slot >= 2u) return fail_with_current(status::kInvalidParameters);

        // Tear down any active data sessions on the previous subscription before switching slots.
        if (target_slot != m_active_slot) {
            for (uint32_t s = 0u; s < kMaxSessions; ++s) {
                if (m_sessions[s].active && !DeactivateSession(s)) {
                    return fail_with_current(status::kFailure);
                }
            }
        }

        // Query UIM_GET_SLOTS_STATUS (0x0047) strictly (fail closed on QMI error or malformed TLV)
        // to learn whether target_slot is already active and which logical subscription it occupies.
        bool is_active = false;
        uint8_t target_logical = 0u;
        bool out_of_range = false;
        if (!ResolvePhysicalSlotStatus(target_slot, is_active, target_logical, out_of_range)) {
            return fail_with_current(out_of_range ? status::kInvalidParameters : status::kFailure);
        }

        bool did_phys_remap = false;
        if (!is_active) {
            // Binary-verified SM7325 UIM IDL: QMI_UIM_SWITCH_SLOT = 0x0046,
            //   TLV 0x01 u8 logical_slot (1-based), TLV 0x02 u32 physical_slot (1-based).
            QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kUimSwitchSlot);
            qb.AddU8(0x01u, 1u);
            qb.AddU32(0x02u, target_slot + 1u);
            if (!CallQmiOk(qmi_k::kSvcUim, qmi_k::kUimSwitchSlot, qb)) {
                return fail_with_current(status::kFailure);
            }
            did_phys_remap = true;
            // Re-verify the post-remap logical slot (remapping onto logical 1 means Primary=0!).
            if (!ResolvePhysicalSlotStatus(target_slot, is_active, target_logical, out_of_range) || !is_active) {
                ReconcileAfterFailedSwitch(m_active_slot, target_slot);
                return fail_with_current(status::kFailure);
            }
        }

        // Bind the NAS control port to the verified logical subscription (0=Primary, 1=Secondary).
        {
            QmiBuilder nqb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kNasBindSubscription);
            nqb.AddU8(0x01u, target_logical);
            if (!CallQmiOk(qmi_k::kSvcNas, qmi_k::kNasBindSubscription, nqb)) {
                if (did_phys_remap) {
                    ReconcileAfterFailedSwitch(m_active_slot, target_slot);
                }
                return fail_with_current(status::kFailure);
            }
        }

        // Move the Default Data Subscription (DDS) to the target logical subscription via
        // QMI_DSD_SWITCH_DDS (0x004E) so WDS_START_NETWORK_INTERFACE succeeds on DSDS SIM2!
        if (!EnsureDdsSubscription(target_logical)) {
            // Roll back NAS bind (and physical remap if performed) so state stays consistent.
            if (!m_slot_mapping_unknown) {
                QmiBuilder rb_nas(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kNasBindSubscription);
                rb_nas.AddU8(0x01u, m_active_logical_slot);
                (void)CallQmiOk(qmi_k::kSvcNas, qmi_k::kNasBindSubscription, rb_nas);
            }
            if (did_phys_remap) {
                ReconcileAfterFailedSwitch(m_active_slot, target_slot);
            }
            return fail_with_current(status::kFailure);
        }

        const bool slot_changed = (target_slot != m_active_slot);
        const bool was_wms_init = m_wms_initialized;
        m_active_slot = target_slot;
        m_active_logical_slot = target_logical;
        m_slot_mapping_unknown = false;
        m_last_ind_reg_state = reg_state::kUnknown;
        m_last_ind_pkt_state = pkt_state::kDetached;
        m_last_ind_rssi = 99u;
        m_last_ind_home_ok = false;
        m_available_data_classes = data_class::kNone;
        m_highest_data_class = data_class::kNone;
        m_wms_initialized = false;
        m_pending_sms_head = 0u;
        m_pending_sms_tail = 0u;
        m_pending_sms_count = 0u;
        BindControlWdsToActiveSub();
        WipeAttachCache();
        if (was_wms_init) {
            (void)EnsureWmsInitialized();
        }

        // Notify WwanSvc: emit NotInitialized -> Initialized (new IMSI/ICCID) on slot change so
        // WwanSvc flushes the previous SIM's cached profile/APN and auto-switches to the new SIM's profile!
        QueueIndications((slot_changed ? ind_bit::kSubscriberReset : 0u) |
                         ind_bit::kSubscriberReady | ind_bit::kHomeProvider |
                         ind_bit::kRegisterState | ind_bit::kPacketService | ind_bit::kSignalState);
        return QuerySlotMappings(dst, cap, out_len);
    }

    uint32_t QuerySlotInfoStatus(const uint8_t* info, size_t info_len,
                                 uint8_t* dst, size_t cap, size_t& out_len) noexcept {
        if (!info || info_len < 4u) return status::kInvalidParameters;
        const uint32_t req_slot = LoadU32(info + 0u);

        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kUimGetSlotsStatus);
        size_t rlen = 0;
        uint16_t res = 0, err = 0;
        if (!CallQmi(qmi_k::kSvcUim, qmi_k::kUimGetSlotsStatus, qb, rlen, res, err) || res != 0u) {
            if (req_slot >= 2u) return status::kInvalidParameters;
            InfoBufWriter w(dst, cap, 8u);
            w.PutU32(0u, req_slot);
            w.PutU32(4u, slot_state::kNotReady);
            if (!w.Ok()) return status::kFailure;
            out_len = w.Size();
            return status::kSuccess;
        }
        QmiTlv t{};
        if (!QmiFindTlv(m_resp, rlen, 0x10u, t) || t.len < 1u) return status::kFailure;
        const uint8_t num_slots = t.data[0];
        if (req_slot >= num_slots) return status::kInvalidParameters;

        size_t pos = 1u;
        uint32_t state = slot_state::kUnknown;
        for (uint8_t i = 0; i < num_slots; ++i) {
            // SM7325 QMI_UIM_GET_SLOTS_STATUS TLV 0x10 wire layout per slot:
            //   uint32 physical_card_status (0=Unknown, 1=Absent, 2=Present)
            //   uint32 physical_slot_status (0=Inactive, 1=Active)
            //   uint8  logical_slot         (1-based when active)
            //   uint8  iccid_len
            //   uint8  iccid[iccid_len]
            if (t.len - pos < 10u) return status::kFailure;
            const uint32_t card_st = LoadU32(t.data + pos);
            pos += 4u;
            const uint32_t slot_st = LoadU32(t.data + pos);
            pos += 4u;
            pos += 1u;  // logical_slot
            const uint8_t iccid_len = t.data[pos++];
            if (t.len - pos < iccid_len) return status::kFailure;
            pos += iccid_len;
            if (i == req_slot) {
                if (card_st == 1u) {
                    state = (slot_st == 1u) ? slot_state::kEmpty : slot_state::kOffEmpty;
                } else if (card_st == 2u) {
                    state = (slot_st == 1u) ? slot_state::kActive : slot_state::kOff;
                } else {
                    state = slot_state::kUnknown;
                }
                break;
            }
        }

        InfoBufWriter w(dst, cap, 8u);
        w.PutU32(0u, req_slot);
        w.PutU32(4u, state);
        if (!w.Ok()) return status::kFailure;
        out_len = w.Size();
        return status::kSuccess;
    }

    // ------------------------------------------------------------------------
    // Internal QMI Helpers
    // ------------------------------------------------------------------------
    bool FetchUimPrimaryState(uint8_t& card_state, uint8_t& app_state, uint8_t& pin1_state,
                              bool& has_card, uint8_t* pin1_retries = nullptr,
                              uint8_t* puk1_retries = nullptr) noexcept {
        card_state = 0u;
        app_state = 0u;
        pin1_state = 0u;
        has_card = false;
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kUimGetCardStatus);
        size_t rlen = 0;
        uint16_t res = 0, err = 0;
        const bool ok = CallQmi(qmi_k::kSvcUim, qmi_k::kUimGetCardStatus, qb, rlen, res, err);
        m_diag.uim_qmi_result = ok ? res : 0xFFFFu;
        m_diag.uim_qmi_error = ok ? err : 0xFFFFu;
        if (!ok || res != 0u) {
            return false;
        }
        QmiTlv t{};
        if (!QmiFindTlv(m_resp, rlen, 0x10u, t) || t.len < 9u) return false;
        const uint8_t* p = t.data;
        const size_t end = t.len;
        const uint16_t idx_gw_pri = LoadU16(p + 0u);
        const uint16_t idx_gw_sec = LoadU16(p + 4u);
        const uint16_t idx_gw = (m_active_logical_slot == 0u) ? idx_gw_pri : idx_gw_sec;
        const uint8_t num_cards = p[8u];
        size_t pos = 9u;
        const uint8_t target_card = (idx_gw == 0xFFFFu) ? static_cast<uint8_t>(m_active_logical_slot)
                                                        : static_cast<uint8_t>((idx_gw >> 8) & 0xFFu);
        const uint8_t target_app = (idx_gw == 0xFFFFu) ? 0u : static_cast<uint8_t>(idx_gw & 0xFFu);

        for (uint8_t c = 0; c < num_cards; ++c) {
            if (end - pos < 6u) return false;
            const uint8_t cs = p[pos++];
            pos += 4u;  // upin_state, upin_retries, upuk_retries, error_code
            const uint8_t num_apps = p[pos++];
            if (c == target_card) {
                has_card = true;
                card_state = cs;
            }
            for (uint8_t a = 0; a < num_apps; ++a) {
                if (end - pos < 7u) return false;
                pos++;  // app_type
                const uint8_t as = p[pos++];
                pos += 4u;  // perso_*
                const uint8_t aid_len = p[pos++];
                if (end - pos < static_cast<size_t>(aid_len) + 7u) return false;
                pos += aid_len;
                pos++;  // upin_replaces_pin1
                const uint8_t p1s = p[pos++];
                const uint8_t p1r = p[pos++];
                const uint8_t u1r = p[pos++];
                pos += 3u;  // pin2_*
                if (c == target_card && a == target_app) {
                    app_state = as;
                    pin1_state = p1s;
                    if (pin1_retries) *pin1_retries = p1r;
                    if (puk1_retries) *puk1_retries = u1r;
                }
            }
        }
        return true;
    }

    void ReadUimTransparentBcd(uint8_t session_type, uint16_t file_id, const uint8_t* path,
                               size_t path_len, bool is_imsi, char* out, size_t out_cap) noexcept {
        out[0] = '\0';
        QmiBuilder qb(m_req, sizeof(m_req), qmi_k::kFlagRequest, NextTxn(), qmi_k::kUimReadTransparent);
        const uint8_t sess[2] = {session_type, 0u};
        qb.AddTlv(0x01u, sess, sizeof(sess));
        uint8_t fid[16];
        if (path_len + 3u > sizeof(fid)) return;
        StoreU16(fid + 0u, file_id);
        fid[2u] = static_cast<uint8_t>(path_len);
        if (path_len > 0u && path) memcpy(fid + 3u, path, path_len);
        qb.AddTlv(0x02u, fid, 3u + path_len);
        const uint8_t rt[4] = {0u, 0u, 0u, 0u};
        qb.AddTlv(0x03u, rt, sizeof(rt));

        size_t rlen = 0;
        uint16_t res = 0, err = 0;
        if (!CallQmi(qmi_k::kSvcUim, qmi_k::kUimReadTransparent, qb, rlen, res, err) || res != 0u) return;
        QmiTlv rr{};
        if (!QmiFindTlv(m_resp, rlen, 0x11u, rr) || rr.len < 2u) return;
        const uint16_t clen = LoadU16(rr.data);
        if (rr.len < 2u + clen) return;
        if (is_imsi) DecodeEfImsi(rr.data + 2u, clen, out, out_cap);
        else DecodeSwappedBcd(rr.data + 2u, clen, out, out_cap);
    }

    static uint32_t HighestDataClass(uint32_t dc) noexcept {
        if (dc & data_class::k5gSa) return data_class::k5gSa;
        if (dc & data_class::k5gNsa) return data_class::k5gNsa;
        if (dc & data_class::kLte) return data_class::kLte;
        if (dc & data_class::kHsupa) return data_class::kHsupa;
        if (dc & data_class::kHsdpa) return data_class::kHsdpa;
        if (dc & data_class::kUmts) return data_class::kUmts;
        if (dc & data_class::kEdge) return data_class::kEdge;
        if (dc & data_class::kGprs) return data_class::kGprs;
        return data_class::kNone;
    }

    static void FormatPlmn(uint16_t mcc, uint16_t mnc, bool mnc_3digit, char* out, size_t cap) noexcept {
        if (cap < 7u) {
            if (cap > 0u) out[0] = '\0';
            return;
        }
        out[0] = static_cast<char>('0' + ((mcc / 100u) % 10u));
        out[1] = static_cast<char>('0' + ((mcc / 10u) % 10u));
        out[2] = static_cast<char>('0' + (mcc % 10u));
        if (mnc_3digit || mnc >= 100u) {
            out[3] = static_cast<char>('0' + ((mnc / 100u) % 10u));
            out[4] = static_cast<char>('0' + ((mnc / 10u) % 10u));
            out[5] = static_cast<char>('0' + (mnc % 10u));
            out[6] = '\0';
        } else {
            out[3] = static_cast<char>('0' + ((mnc / 10u) % 10u));
            out[4] = static_cast<char>('0' + (mnc % 10u));
            out[5] = '\0';
        }
    }

    static void CopyStr(char* dst, size_t cap, const char* src) noexcept {
        if (cap == 0u) return;
        size_t n = src ? strlen(src) : 0u;
        if (n >= cap) n = cap - 1u;
        if (n > 0u) memcpy(dst, src, n);
        dst[n] = '\0';
    }

    void QueueIndications(uint32_t mask) noexcept {
        if (!m_opened) return;
        const uint32_t added = mask & ~m_pending_ind_mask;
        m_pending_ind_mask |= mask;
        for (uint32_t b = 0; b < 32u; ++b) {
            if ((added & (1u << b)) != 0u) ++m_diag.ind_queued;
        }
    }

    IQmiInvoker& m_qmi;
    uint16_t m_max_ex_version;
    uint16_t m_ex_version;
    bool m_opened = false;
    uint32_t m_max_control_transfer = kMaxControlTransfer;
    uint32_t m_active_slot = 0u;
    uint8_t m_active_logical_slot = 0u;
    bool m_slot_mapping_unknown = false;
    uint16_t m_next_txn = 1u;
    bool m_data_port_opened = false;
    uint32_t m_sig_interval = 0u;
    uint32_t m_rssi_threshold = 0u;
    uint32_t m_err_threshold = 0u;
    uint32_t m_last_ready_state = ready_state::kNotInitialized;
    uint32_t m_last_ind_reg_state = reg_state::kUnknown;
    uint32_t m_last_ind_pkt_state = pkt_state::kDetached;
    uint32_t m_last_ind_rssi = 99u;
    bool m_last_ind_home_ok = false;
    uint8_t m_last_ind_op_mode = 0xFFu;
    uint32_t m_pending_ind_mask = 0u;
    uint32_t m_available_data_classes = data_class::kNone;
    uint32_t m_highest_data_class = data_class::kNone;

    static constexpr size_t kMaxSmsPduBytes = 320u;
    static constexpr size_t kMaxPendingSmsInds = 16u;
    struct PendingSmsInd {
        bool is_store_status = false;
        uint32_t msg_index = 0u;
        uint32_t flag_or_status = 0u;
        uint32_t pdu_len = 0u;
        uint8_t pdu[kMaxSmsPduBytes] = {};
    };
    bool m_wms_initialized = false;
    uint8_t m_wms_storage = qmi_k::kWmsStorageUim;
    uint32_t m_pending_sms_head = 0u;
    uint32_t m_pending_sms_tail = 0u;
    uint32_t m_pending_sms_count = 0u;
    PendingSmsInd m_pending_sms[kMaxPendingSmsInds] = {};
    uint8_t m_wms_ind_buf[1024] = {};

    LteAttachContextCache m_attach_cache{};
    EngineDiag m_diag{};
    char m_last_imei[32] = {};
    SessionState m_sessions[kMaxSessions] = {};
    SessionStateCallback m_session_cb = nullptr;
    void* m_session_ctx = nullptr;

    uint8_t m_req[512] = {};
    uint8_t m_resp[4096] = {};
};

}  // namespace epi::modem::mbim_map
