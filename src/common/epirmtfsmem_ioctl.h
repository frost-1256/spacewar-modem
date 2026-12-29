// SPDX-License-Identifier: MIT
// Shared kernel/user IOCTL contract for EpiRmtfsMem.sys (Stage 0 RMTFS DMA shared-memory helper).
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

#define EPIRMTFSMEM_DEVICE_NAME    L"\\Device\\EpiRmtfsMem"
#define EPIRMTFSMEM_DOS_NAME       L"\\DosDevices\\EpiRmtfsMem"
#define EPIRMTFSMEM_USER_PATH      L"\\\\.\\EpiRmtfsMem"

// 3 MiB contiguous < 4 GiB physical DMA buffer for MPSS RMTFS (0x0E) EFS transfers.
#define EPIRMTFSMEM_BUFFER_SIZE    0x00300000U
// Maximum payload bytes per single METHOD_BUFFERED READ/WRITE IOCTL (256 KiB).
#define EPIRMTFSMEM_MAX_CHUNK_SIZE 0x00040000U
// Strict < 4 GiB physical address ceiling.
#define EPIRMTFSMEM_PHYS_MAX_ADDR  0x00000000FFFFFFFFULL

// Ownership state of the 3 MiB DMA buffer with respect to Qualcomm EL2 hypervisor VMID assignment.
typedef enum _EPIRMTFSMEM_ASSIGN_STATE {
    EPIRMTFSMEM_STATE_UNALLOCATED    = 0U,
    EPIRMTFSMEM_STATE_ALLOCATED_HLOS = 1U,
    EPIRMTFSMEM_STATE_SHARED_MSS     = 2U,
    EPIRMTFSMEM_STATE_RECLAIMED_HLOS = 3U
} EPIRMTFSMEM_ASSIGN_STATE;

// Diagnostic flags returned in EPIRMTFSMEM_INFO.reserved.
#define EPIRMTFSMEM_FLAG_TREE_PASSTHROUGH_OPEN  0x00000001U
#define EPIRMTFSMEM_FLAG_TREE_MEMSHARE_OPEN     0x00000002U
#define EPIRMTFSMEM_FLAG_RECLAIM_FAILED_LEAKED  0x00000004U
#define EPIRMTFSMEM_FLAG_AUTO_ASSIGN_CONFIGURED 0x00000008U
#define EPIRMTFSMEM_FLAG_GUARD_PAGES_ACTIVE     0x00000010U
#define EPIRMTFSMEM_FLAG_VMID_NAV_ASSIGNED      0x00000020U

// IOCTLs (FILE_DEVICE_UNKNOWN, METHOD_BUFFERED)
//   GET_INFO:     in = none,                    out = EPIRMTFSMEM_INFO (24 B)
//   READ:         in = EPIRMTFSMEM_READ_REQ,    out = uint8_t data[length]
//   WRITE:        in = EPIRMTFSMEM_WRITE_REQ + uint8_t data[length], out = none (optional)
//   ASSIGN_MSS:   in = none,                    out = optional EPIRMTFSMEM_INFO
//   RECLAIM_HLOS: in = none,                    out = optional EPIRMTFSMEM_INFO
#define IOCTL_EPIRMTFSMEM_GET_INFO \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x801U, METHOD_BUFFERED, FILE_READ_ACCESS)

#define IOCTL_EPIRMTFSMEM_READ \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x802U, METHOD_BUFFERED, FILE_READ_ACCESS)

#define IOCTL_EPIRMTFSMEM_WRITE \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x803U, METHOD_BUFFERED, FILE_WRITE_ACCESS)

#define IOCTL_EPIRMTFSMEM_ASSIGN_MSS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x804U, METHOD_BUFFERED, FILE_WRITE_ACCESS)

#define IOCTL_EPIRMTFSMEM_RECLAIM_HLOS \
    CTL_CODE(FILE_DEVICE_UNKNOWN, 0x805U, METHOD_BUFFERED, FILE_WRITE_ACCESS)

#pragma pack(push, 1)
typedef struct _EPIRMTFSMEM_INFO {
    uint64_t physAddr;
    uint32_t sizeBytes;
    uint32_t smcAssignStatus;
    uint32_t assignState;
    uint32_t reserved;
} EPIRMTFSMEM_INFO;

typedef struct _EPIRMTFSMEM_READ_REQ {
    uint32_t offset;
    uint32_t length;
} EPIRMTFSMEM_READ_REQ;

typedef struct _EPIRMTFSMEM_WRITE_REQ {
    uint32_t offset;
    uint32_t length;
    // Immediately followed by `length` raw bytes in the METHOD_BUFFERED input buffer.
} EPIRMTFSMEM_WRITE_REQ;
#pragma pack(pop)

#ifdef __cplusplus
static_assert(sizeof(EPIRMTFSMEM_INFO) == 24, "EPIRMTFSMEM_INFO ABI size");
static_assert(sizeof(EPIRMTFSMEM_READ_REQ) == 8, "EPIRMTFSMEM_READ_REQ ABI size");
static_assert(sizeof(EPIRMTFSMEM_WRITE_REQ) == 8, "EPIRMTFSMEM_WRITE_REQ ABI size");
#endif
