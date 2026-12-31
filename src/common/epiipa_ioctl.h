// SPDX-License-Identifier: MIT
// Shared kernel/user IOCTL diagnostic & control contract and direct-call WDF interface
// for EpiIpa.sys (Stage 1A/1B IPA v4.11 + GSI KMDF 1.33 driver for Nothing Phone (1) "spacewar").
// Compatible with KMDF (<ntddk.h>), Win32 (<windows.h>/<winioctl.h>), and pure C++17 host tests.
#pragma once

#include <stdint.h>

#ifndef CTL_CODE
#define FILE_DEVICE_UNKNOWN 0x00000022U
#define METHOD_BUFFERED     0U
#define FILE_ANY_ACCESS     0U
#define FILE_READ_ACCESS    1U
#define FILE_WRITE_ACCESS   2U
#define CTL_CODE(DeviceType, Function, Method, Access) \
    (((uint32_t)(DeviceType) << 16) | ((uint32_t)(Access) << 14) | ((uint32_t)(Function) << 2) | (uint32_t)(Method))
#endif

#define EPIIPA_DEVICE_NAME       L"\\Device\\EpiIpa"
#define EPIIPA_DOS_NAME          L"\\DosDevices\\EpiIpa"
#define EPIIPA_USER_PATH         L"\\\\.\\EpiIpa"
#define EPIIPA_MBB_CHILD_HWID    L"IPAB\\EPIMBB"
#define EPIIPA_MBB_CHILD_COMPAT  L"IPAB\\EPIMBB_COMPAT"
#define EPIIPA_DEFAULT_FW_PATH   L"\\SystemRoot\\System32\\drivers\\Firmware\\EpiModem\\yupik_ipa_fws.elf"
#define EPIIPA_LEGACY_FW_PATH    L"\\??\\C:\\ProgramData\\spacewar-modem\\fw\\yupik_ipa_fws.elf"

#define EPIIPA_ABI_VERSION       5U
#define EPIIPA_DATA_IFACE_VER    1U
#define EPIIPA_DATA_IFACE_MAGIC  0x45415049U  // 'IPAE'
#define EPIIPA_SMMU_SID_COUNT    5U           // SIDs 0x480..0x484
#define EPIIPA_GSI_TRACK_CHANS   4U           // AP EE0: ch 5, 2, 7, 14 (ep 7, 2, 16, 9)
#define EPIIPA_MMUI_MAX_RECORDS  12U

// {7A4E9C12-3B61-4F28-9E0D-5C8B2A14F601} — direct-call WDF query interface for EpiMbb.sys
// {9C2D4E71-6A18-4B95-8F34-2E7B1C5D8A02} — EpiIpa device interface class (distinct from
//   Qualcomm consumer-side GUID_DEVINTERFACE_IPA {58BAB996-0512-470B-B731-E4F71D47A790})
#ifdef GUID_DEFINED
static const GUID GUID_EPIIPA_DATA_INTERFACE = {
    0x7A4E9C12U, 0x3B61U, 0x4F28U, {0x9EU, 0x0DU, 0x5CU, 0x8BU, 0x2AU, 0x14U, 0xF6U, 0x01U}};
static const GUID GUID_DEVINTERFACE_EPIIPA = {
    0x9C2D4E71U, 0x6A18U, 0x4B95U, {0x8FU, 0x34U, 0x2EU, 0x7BU, 0x1CU, 0x5DU, 0x8AU, 0x02U}};
#endif

// Staged bring-up modes (Services\EpiIpa\Parameters\BringUpMode)
typedef enum _EPIIPA_BRINGUP_MODE {
    EPIIPA_MODE_SAFE_AUDIT   = 0U,  // Default: map BARs, audit SMMU, optional opt-in reg read, no FW/DMA
    EPIIPA_MODE_FW_AND_GSI   = 1U   // Load & auth yupik_ipa_fws.elf (PAS 15), init GSI EE0 rings & data path
} EPIIPA_BRINGUP_MODE;

// Firmware authentication / load state machine
typedef enum _EPIIPA_FW_STATE {
    EPIIPA_FW_NOT_LOADED       = 0U,
    EPIIPA_FW_FILE_ERROR       = 1U,
    EPIIPA_FW_ELF_INVALID      = 2U,
    EPIIPA_FW_CARVEOUT_INVALID = 3U,
    EPIIPA_FW_TREE_UNAVAILABLE = 4U,
    EPIIPA_FW_INIT_FAILED      = 5U,
    EPIIPA_FW_MEMSETUP_FAILED  = 6U,
    EPIIPA_FW_AUTH_FAILED      = 7U,
    EPIIPA_FW_AUTHENTICATED    = 8U,
    EPIIPA_FW_SHUTDOWN         = 9U
} EPIIPA_FW_STATE;

// Firmware loader step diagnostics (EPIIPA_FW_INFO.fwStep)
typedef enum _EPIIPA_FW_STEP {
    EPIIPA_FW_STEP_NONE           = 0U,
    EPIIPA_FW_STEP_FILE_READ      = 1U,
    EPIIPA_FW_STEP_ELF_PARSE      = 2U,
    EPIIPA_FW_STEP_TREE_OPEN      = 3U,
    EPIIPA_FW_STEP_TREE_QUERY     = 4U,
    EPIIPA_FW_STEP_MDT_ALLOC      = 5U,
    EPIIPA_FW_STEP_PAS_INIT_IMAGE = 6U,
    EPIIPA_FW_STEP_PAS_MEM_SETUP  = 7U,
    EPIIPA_FW_STEP_CARVEOUT_MAP   = 8U,
    EPIIPA_FW_STEP_PAS_AUTH_RESET = 9U,
    EPIIPA_FW_STEP_DONE           = 10U
} EPIIPA_FW_STEP;

// APPS SMMU-500 verdict for IPA SID 0x480..0x484
typedef enum _EPIIPA_SMMU_VERDICT {
    EPIIPA_SMMU_NOT_AUDITED = 0U,
    EPIIPA_SMMU_OFF         = 1U,
    EPIIPA_SMMU_BYPASS      = 2U,
    EPIIPA_SMMU_TRANSLATE   = 3U,
    EPIIPA_SMMU_FAULT       = 4U,
    EPIIPA_SMMU_UNMAPPED    = 5U,
    EPIIPA_SMMU_MIXED       = 6U,
    EPIIPA_SMMU_MAP_FAILED  = 7U
} EPIIPA_SMMU_VERDICT;

// Context bank stage decode
typedef enum _EPIIPA_CB_STAGE {
    EPIIPA_STAGE_UNKNOWN          = 0U,
    EPIIPA_STAGE1_ACTIVE          = 1U,
    EPIIPA_STAGE1_DISABLED_BYPASS = 2U,
    EPIIPA_STAGE1_ACTIVE_NESTED   = 3U,
    EPIIPA_STAGE1_DISABLED_NESTED = 4U,
    EPIIPA_STAGE2_ACTIVE          = 5U,
    EPIIPA_STAGE2_DISABLED_BYPASS = 6U,
    EPIIPA_STAGE2_FAULT           = 7U
} EPIIPA_CB_STAGE;

// Per-channel software/hardware state reported in diagnostics
typedef enum _EPIIPA_CH_STATE {
    EPIIPA_CH_NOT_ALLOCATED = 0U,
    EPIIPA_CH_ALLOCATED     = 1U,
    EPIIPA_CH_STARTED       = 2U,
    EPIIPA_CH_STOPPED       = 3U,
    EPIIPA_CH_ERROR         = 4U
} EPIIPA_CH_STATE;

// Diagnostic status flags in EPIIPA_DIAG_INFO.flags
#define EPIIPA_FLAG_BAR0_MAPPED          0x00000001U
#define EPIIPA_FLAG_BAR1_MAPPED          0x00000002U
#define EPIIPA_FLAG_IPA_IRQ_CONNECTED    0x00000004U
#define EPIIPA_FLAG_GSI_IRQ_CONNECTED    0x00000008U
#define EPIIPA_FLAG_INTERRUPTS_ARMED     0x00000010U
#define EPIIPA_FLAG_IN_D0                0x00000020U
#define EPIIPA_FLAG_MMIO_READ_PERFORMED  0x00000040U
#define EPIIPA_FLAG_MMIO_READ_ALLOWED    0x00000080U
#define EPIIPA_FLAG_MMUI_PROVIDER_OPEN   0x00000100U
#define EPIIPA_FLAG_MMUI_IS_IOMMU        0x00000200U
#define EPIIPA_FLAG_MMUI_CONFIG_OK       0x00000400U
#define EPIIPA_FLAG_TREE_PT_OPEN         0x00000800U
#define EPIIPA_FLAG_TREE_MS_OPEN         0x00001000U
#define EPIIPA_FLAG_DATA_PATH_ACTIVE     0x00002000U
#define EPIIPA_FLAG_MBB_CHILD_ENUMERATED 0x00004000U
#define EPIIPA_FLAG_MBB_IFACE_BOUND      0x00008000U
#define EPIIPA_FLAG_FW_USED_FALLBACK     0x00010000U
#define EPIIPA_FLAG_SMP2P_IFACE_OPEN     0x00020000U
#define EPIIPA_FLAG_SMP2P_OUT_OPEN       0x00040000U
#define EPIIPA_FLAG_SMP2P_IN_OPEN        0x00080000U
#define EPIIPA_FLAG_RPEN_AVAILABLE       0x00100000U
#define EPIIPA_FLAG_QUERY_REMOVE_ENABLED 0x00200000U
#define EPIIPA_FLAG_PEP_RES_SENT         0x00400000U
#define EPIIPA_FLAG_POFX_REGISTERED      0x00800000U
#define EPIIPA_FLAG_POFX_STARTED         0x01000000U
#define EPIIPA_FLAG_POFX_ACTIVE          0x02000000U
#define EPIIPA_FLAG_MMUI_STATE_ON        0x04000000U
#define EPIIPA_FLAG_IPA_CORE_INITED      0x08000000U
#define EPIIPA_FLAG_SMP2P_WATCHER_ON     0x10000000U

// LOAD_FW request flags
#define EPIIPA_LOAD_FLAG_ALLOW_FALLBACK_ADDR  0x00000001U  // Try 0x8B100000 if overridden MEM_SETUP fails
#define EPIIPA_LOAD_FLAG_ALLOW_DHMS_OVERRIDE  0x00000002U  // Explicitly allow DHMS range [0x8B200000, 0x8B800000)

// IOCTLs (FILE_DEVICE_UNKNOWN, METHOD_BUFFERED)
#define IOCTL_EPIIPA_GET_DIAG \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801U, METHOD_BUFFERED, FILE_READ_ACCESS)

#define IOCTL_EPIIPA_LOAD_FW \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802U, METHOD_BUFFERED, FILE_WRITE_ACCESS)

#define IOCTL_EPIIPA_START_DATA \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803U, METHOD_BUFFERED, FILE_WRITE_ACCESS)

#define IOCTL_EPIIPA_STOP_DATA \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804U, METHOD_BUFFERED, FILE_WRITE_ACCESS)

#define IOCTL_EPIIPA_PROBE_REGS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805U, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#define IOCTL_EPIIPA_SET_SMP2P \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x806U, METHOD_BUFFERED, FILE_WRITE_ACCESS)

#define IOCTL_EPIIPA_AUDIT_SMMU \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x807U, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

#define IOCTL_EPIIPA_POWER_VOTE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x808U, METHOD_BUFFERED, FILE_WRITE_ACCESS)

#define IOCTL_EPIIPA_SMP2P_START \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x809U, METHOD_BUFFERED, FILE_WRITE_ACCESS)

#pragma pack(push, 1)

typedef struct _EPIIPA_MMIO_INFO {
    uint64_t physBase;
    uint32_t length;
    uint32_t mapped;
    uint64_t virtBase;  // Redacted/opaque diagnostic VA (Admin/SYSTEM only)
} EPIIPA_MMIO_INFO;

typedef struct _EPIIPA_IRQ_INFO {
    uint32_t gsiVector;
    uint32_t connected;
    uint32_t connectStatus;    // NTSTATUS from WdfInterruptCreate
    uint32_t isrCount;
    uint32_t dpcCount;
} EPIIPA_IRQ_INFO;

typedef struct _EPIIPA_SMMU_SID_INFO {
    uint32_t sid;
    uint32_t matchCount;
    uint32_t s2crType;   // 0=translate, 1=bypass, 2=fault, 0xFF=unmapped
    uint32_t cbIndex;
    uint32_t smr;
    uint32_t s2cr;
    uint32_t cbar;
    uint32_t sctlr;
    uint32_t ttbr0Low;
    uint32_t ttbr0High;
    uint32_t tcr;
    uint32_t fsr;
    uint32_t stage;      // EPIIPA_CB_STAGE
    uint32_t reserved;
} EPIIPA_SMMU_SID_INFO;

typedef struct _EPIIPA_SMMU_INFO {
    uint32_t verdict;          // EPIIPA_SMMU_VERDICT
    uint32_t idr0;
    uint32_t idr1;
    uint32_t cr0;
    uint32_t gfsr;
    uint32_t streamCount;
    uint32_t bankCount;
    uint32_t mmuiSize;
    uint32_t mmuiVersion;
    uint32_t mmuiTag;
    uint32_t mmuiClientId;
    uint32_t mmuiRecordCount;
    uint32_t mmuiBanks[EPIIPA_MMUI_MAX_RECORDS];
    uint32_t mmuiStatus;
    uint32_t ociMemAddr;
    uint32_t ociMemSize;
    uint32_t iovaPoolBase;
    uint32_t iovaPoolSize;
    uint32_t reserved;
    EPIIPA_SMMU_SID_INFO sids[EPIIPA_SMMU_SID_COUNT];
} EPIIPA_SMMU_INFO;

typedef struct _EPIIPA_FW_INFO {
    uint32_t state;            // EPIIPA_FW_STATE
    uint32_t pasId;            // 15 (0x0F)
    uint64_t loadPhysAddr;     // 0x8B100000 (PILC, default on Windows SM7325)
    uint32_t carveoutSize;     // 0x10000
    uint32_t fileSize;
    uint32_t mdtBytes;
    uint32_t loadSegCount;
    uint32_t totalLoadSpan;
    uint32_t lastNtStatus;
    uint32_t lastSmcRawStatus;
    uint32_t authAttempts;
    uint64_t mdtPhysAddr;      // < 4 GiB MmNonCached contiguous PA passed to PAS_INIT_IMAGE
    uint32_t fwStep;           // EPIIPA_FW_STEP
    uint32_t treeInterfaceVer;
    uint32_t treeMajorVer;
    uint32_t treeMinorVer;
} EPIIPA_FW_INFO;

typedef struct _EPIIPA_SMP2P_INFO {
    uint32_t inClockQuery;
    uint32_t inSetupReady;
    uint32_t outClockEnabledValid;
    uint32_t outClockEnabled;
    uint32_t queryTransitions;
    uint32_t readyTransitions;
    uint32_t ifaceStatus;      // NTSTATUS from qcglink SMP2P interface probe
    int32_t  outCreateStatus;  // SMP2P status from create(1, "ipa")
    int32_t  inRegStatus;      // SMP2P status from register(1, "ipa")
    int32_t  outWriteStatus;   // SMP2P status from write(bits)
    uint32_t outLastBits;
    uint32_t inLastBits;
} EPIIPA_SMP2P_INFO;

typedef struct _EPIIPA_GSI_CH_INFO {
    uint32_t ipaEp;
    uint32_t direction;        // 0=TX (AP->IPA), 1=RX (IPA->AP)
    uint32_t gsiCh;
    uint32_t evCh;
    uint32_t swState;          // EPIIPA_CH_STATE
    uint32_t hwChCntxt0;
    uint32_t ringCapacity;
    uint32_t pendingCount;
    uint64_t ringIova;
    uint32_t doorbellsRung;
    uint32_t completions;
    uint64_t hwChRp;           // GSI_EE0_GSI_CH_k_CNTXT_4/5
    uint64_t hwChWp;           // GSI_EE0_GSI_CH_k_CNTXT_6/7
    uint64_t hwEvWp;           // GSI_EE0_EV_CH_e_CNTXT_6/7
} EPIIPA_GSI_CH_INFO;

typedef struct _EPIIPA_POFX_INFO {
    uint32_t registered;       // PoFxRegisterDevice succeeded
    uint32_t started;          // PoFxStartDevicePowerManagement called
    uint32_t active;           // Component 0 currently in active condition (F0)
    uint32_t compCount;        // 1 (matching qcipa7325.sys)
    uint32_t idleState;        // Current F-state index (0=F0, 1=F1)
    uint32_t perfLevel;        // Current /ipa/pc P-state index (0 or 1)
    uint32_t activeMask;       // Bitmask of active components
    uint32_t mmuiStateOn;      // 1 iff MMUI SetStateEx/SetState(TRUE) succeeded
    uint32_t pepIfaceOpen;     // 1 iff qcpep7325.sys PEP QI v2 opened
    uint32_t mmuiVersion;      // Active MMUI power interface version (2 or 0, 0xFFFFFFFF=none)
    uint32_t powerControlCount;// PowerControlCallback invocation count
    uint32_t registerSt;       // NTSTATUS from PoFxRegisterDevice
    uint32_t perfRegSt;        // NTSTATUS from PoFxRegisterComponentPerfStates
    uint32_t perfSetSt;        // NTSTATUS from last perf state callback (STATUS_SUCCESS / UNSUCCESSFUL)
    uint32_t pepResSt;         // NTSTATUS from qcpep7325.sys AeoB resource registration
    uint32_t mmuiSetStateSt;   // NTSTATUS from last MMUI SetStateEx/SetState call
    uint32_t perfCbOkCount;    // PerfStateCallback Succeeded==TRUE count
    uint32_t perfCbFailCount;  // PerfStateCallback Succeeded==FALSE count
} EPIIPA_POFX_INFO;

typedef struct _EPIIPA_DIAG_INFO {
    uint32_t abiVersion;
    uint32_t structSize;
    uint32_t bringUpMode;      // EPIIPA_BRINGUP_MODE
    uint32_t flags;            // EPIIPA_FLAG_*
    uint32_t powerTransitions;
    uint32_t lastError;

    // ACPI BARs & sub-windows
    EPIIPA_MMIO_INFO bar0;     // 0x01E40000 len 0x60000 (ipa-reg + ipa-shared)
    EPIIPA_MMIO_INFO bar1;     // 0x01E00000 len 0x30000 (contains gsi @ +0x4000)
    uint64_t ipaRegPhys;       // 0x01E40000
    uint64_t ipaSramPhys;      // 0x01E50000
    uint64_t gsiPhys;          // 0x01E04000

    // Interrupts
    EPIIPA_IRQ_INFO ipaIrq;    // GSI 686 (SPI 654)
    EPIIPA_IRQ_INFO gsiIrq;    // GSI 464 (SPI 432)

    // Probed hardware registers (valid iff EPIIPA_FLAG_MMIO_READ_PERFORMED)
    uint32_t ipaHwVersion;     // 0x01E40030 (qcipa7325.sys ResetIPAHW 0x140008134)
    uint32_t ipaCompCfg;       // 0x01E4003C
    uint32_t ipaSharedMemSize; // 0x01E40054
    uint32_t gsiStatus;        // 0x01E04000 + GSI_EE0_GSI_STATUS

    // Subsystems
    EPIIPA_SMMU_INFO smmu;
    EPIIPA_FW_INFO fw;
    EPIIPA_SMP2P_INFO smp2p;
    EPIIPA_GSI_CH_INFO channels[EPIIPA_GSI_TRACK_CHANS];

    // Data plane counters
    uint64_t txPackets;
    uint64_t txBytes;
    uint64_t txDropped;
    uint64_t rxPackets;
    uint64_t rxBytes;
    uint64_t rxAggBuffers;
    uint64_t rxCtrlPackets;
    uint64_t rxMalformed;

    // PoFx / PEP / MMUI power voting diagnostics (ABI v3)
    EPIIPA_POFX_INFO pofx;

    // GSI / IPA hardware error & IRQ status diagnostics (ABI v4)
    uint32_t gsiErrorLog;      // GSI_EE0_ERROR_LOG (+0x12200)
    uint32_t gsiGlobIrqStts;   // GSI_EE0_CNTXT_GLOB_IRQ_STTS (+0x12100)
    uint32_t gsiGsiIrqStts;    // GSI_EE0_CNTXT_GSI_IRQ_STTS (+0x12118)
    uint32_t ipaIrqStts;       // IPA_IRQ_STTS (+0x4008)
    uint32_t gsiTypeIrqStts;   // GSI_EE0_CNTXT_TYPE_IRQ (+0x12080)
    uint32_t reservedAbi4;
    uint32_t pmState, idleCollapseMs, suspendCount, resumeCount;
    uint32_t smp2pWakeCount, irqWakeCount, ulWakeCount;
} EPIIPA_DIAG_INFO;

typedef struct _EPIIPA_POWER_VOTE_REQ {
    uint32_t enable;           // 0=idle/power-off, 1=activate F0
    uint32_t perfLevel;        // /ipa/pc P-state index (0=PC disabled/awake [default], 1=PC enabled)
} EPIIPA_POWER_VOTE_REQ;

typedef struct _EPIIPA_LOAD_FW_REQ {
    uint64_t fwLoadAddr;       // 0 = use registry/default (0x8B100000)
    uint32_t flags;            // EPIIPA_LOAD_FLAG_*
    uint32_t reserved;
} EPIIPA_LOAD_FW_REQ;

typedef struct _EPIIPA_START_DATA_REQ {
    uint32_t flags;            // Reserved (0)
    uint32_t reserved;
} EPIIPA_START_DATA_REQ;

typedef struct _EPIIPA_SET_SMP2P_REQ {
    uint32_t inClockQuery;
    uint32_t inSetupReady;
} EPIIPA_SET_SMP2P_REQ;

typedef struct _EPIIPA_DATA_STATE {
    uint32_t fwAuthenticated;
    uint32_t dataPathActive;
    uint32_t ulRingFree;
    uint32_t dlRingPosted;
    uint64_t txPackets;
    uint64_t rxPackets;
} EPIIPA_DATA_STATE;

#pragma pack(pop)

#ifdef __cplusplus
static_assert(sizeof(EPIIPA_MMIO_INFO) == 24, "EPIIPA_MMIO_INFO ABI");
static_assert(sizeof(EPIIPA_IRQ_INFO) == 20, "EPIIPA_IRQ_INFO ABI");
static_assert(sizeof(EPIIPA_SMMU_SID_INFO) == 56, "EPIIPA_SMMU_SID_INFO ABI");
static_assert(sizeof(EPIIPA_FW_INFO) == 72, "EPIIPA_FW_INFO ABI");
static_assert(sizeof(EPIIPA_SMP2P_INFO) == 48, "EPIIPA_SMP2P_INFO ABI");
static_assert(sizeof(EPIIPA_GSI_CH_INFO) == 72, "EPIIPA_GSI_CH_INFO ABI");
static_assert(sizeof(EPIIPA_LOAD_FW_REQ) == 16, "EPIIPA_LOAD_FW_REQ ABI");
static_assert(sizeof(EPIIPA_START_DATA_REQ) == 8, "EPIIPA_START_DATA_REQ ABI");
static_assert(sizeof(EPIIPA_SET_SMP2P_REQ) == 8, "EPIIPA_SET_SMP2P_REQ ABI");
static_assert(sizeof(EPIIPA_DATA_STATE) == 32, "EPIIPA_DATA_STATE ABI");
static_assert(sizeof(EPIIPA_POFX_INFO) == 72, "EPIIPA_POFX_INFO ABI");
static_assert(sizeof(EPIIPA_POWER_VOTE_REQ) == 8, "EPIIPA_POWER_VOTE_REQ ABI");
#endif

// ============================================================================
// Direct-call WDF kernel interface (EpiMbb.sys -> EpiIpa.sys)
// ============================================================================
#ifdef _NTDDK_
typedef VOID (*PFN_EPIIPA_DL_CALLBACK)(
    _In_opt_ PVOID          CallbackContext,
    _In_     uint8_t        MuxId,
    _In_reads_bytes_(IpLen) const uint8_t* IpBuf,
    _In_     uint32_t       IpLen,
    _In_     BOOLEAN        CsumValid);

typedef VOID (*PFN_EPIIPA_CTRL_CALLBACK)(
    _In_opt_ PVOID    CallbackContext,
    _In_     uint8_t  MuxId,
    _In_     uint8_t  CmdName,
    _In_     uint8_t  CmdType,
    _In_     uint32_t TxnId);

typedef NTSTATUS (*PFN_EPIIPA_SUBMIT_UL)(
    _In_ PVOID    Context,
    _In_ uint8_t  MuxId,
    _In_reads_bytes_(IpLen) const uint8_t* IpBuf,
    _In_ uint32_t IpLen);

typedef NTSTATUS (*PFN_EPIIPA_REGISTER_DL)(
    _In_     PVOID                  Context,
    _In_opt_ PFN_EPIIPA_DL_CALLBACK Callback,
    _In_opt_ PVOID                  CallbackContext);

typedef NTSTATUS (*PFN_EPIIPA_REGISTER_CTRL)(
    _In_     PVOID                    Context,
    _In_opt_ PFN_EPIIPA_CTRL_CALLBACK Callback,
    _In_opt_ PVOID                    CallbackContext);

typedef NTSTATUS (*PFN_EPIIPA_GET_DATA_STATE)(
    _In_  PVOID              Context,
    _Out_ EPIIPA_DATA_STATE* OutState);

typedef NTSTATUS (*PFN_EPIIPA_CONTROL_OP)(
    _In_ PVOID Context);

typedef struct _EPIIPA_DATA_INTERFACE {
    INTERFACE                   InterfaceHeader;
    ULONG                       Magic;             // EPIIPA_DATA_IFACE_MAGIC
    PFN_EPIIPA_SUBMIT_UL        SubmitUlPacket;
    PFN_EPIIPA_REGISTER_DL      RegisterDlCallback;
    PFN_EPIIPA_REGISTER_CTRL    RegisterCtrlCallback;
    PFN_EPIIPA_GET_DATA_STATE   GetDataState;
    PFN_EPIIPA_CONTROL_OP       StartData;
    PFN_EPIIPA_CONTROL_OP       StopData;
} EPIIPA_DATA_INTERFACE, *PEPIIPA_DATA_INTERFACE;
#endif
