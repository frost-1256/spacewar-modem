// SPDX-License-Identifier: MIT
// Self-contained kernel-mode ABI definitions for SM7325 QcTrEE.sys PassThroughService & MemShareService.
// Verified directly against Spacewar live QcTrEE.sys and qcpil.sys (IOCTL_TR_EXECUTE_FUNCTION = 0x00568004).
#pragma once

#include <ntddk.h>
#include <stdint.h>

#ifndef FILE_DEVICE_TRUST_ENV
#define FILE_DEVICE_TRUST_ENV 0x00000056U
#endif

#ifndef IOCTL_TR_QUERY_SERVICE_INFO
#define IOCTL_TR_QUERY_SERVICE_INFO \
    CTL_CODE(FILE_DEVICE_TRUST_ENV, 0x000U, METHOD_BUFFERED, FILE_ANY_ACCESS)
#endif

#ifndef IOCTL_TR_EXECUTE_FUNCTION
#define IOCTL_TR_EXECUTE_FUNCTION \
    CTL_CODE(FILE_DEVICE_TRUST_ENV, 0x001U, METHOD_BUFFERED, FILE_WRITE_ACCESS)
#endif

// {AE865C08-4A07-404D-BE51-D9A0465E23E5} — QcTrEE PassThroughService (KM-only)
static const GUID kGuidQcTreePassThroughService = {
    0xAE865C08U, 0x4A07U, 0x404DU, {0xBEU, 0x51U, 0xD9U, 0xA0U, 0x46U, 0x5EU, 0x23U, 0xE5U}};

// {EB3C7242-1B1A-4D51-AB55-F268F018F860} — QcTrEE MemShareService (KM-only, < 4 GiB SMB)
static const GUID kGuidQcTreeMemShareService = {
    0xEB3C7242U, 0x1B1AU, 0x4D51U, {0xABU, 0x55U, 0xF2U, 0x68U, 0xF0U, 0x18U, 0xF8U, 0x60U}};

static constexpr ULONG kQcTreeInterfaceVersion       = 1UL;
static constexpr ULONG kQcTreePassThroughSipSyscall  = 0UL;
static constexpr ULONG kQcTreeMemShareAlloc          = 0UL;
static constexpr ULONG kQcTreeMemShareFree           = 1UL;

#pragma pack(push, 8)
struct QCTREE_SERVICE_INFO {
    ULONG InterfaceVersion;
    ULONG ServiceMajorVersion;
    ULONG ServiceMinorVersion;
};

struct QCTREE_TR_SERVICE_REQUEST {
    ULONG     InterfaceVersion;
    ULONG     ServiceMajorVersion;
    ULONG     ServiceMinorVersion;
    ULONG     FunctionCode;
    PVOID     InputBuffer;
    ULONG64   InputBufferSize;
    PVOID     OutputBuffer;
    ULONG64   OutputBufferSize;
};

struct QCTREE_TR_SERVICE_RESPONSE {
    ULONG     InterfaceVersion;
    ULONG     Reserved;
    ULONG64   BytesWritten;
};
#pragma pack(pop)

static_assert(sizeof(QCTREE_SERVICE_INFO) == 0x0C, "TR_SERVICE_INFO ABI");
static_assert(sizeof(QCTREE_TR_SERVICE_REQUEST) == 0x30, "TR_SERVICE_REQUEST ABI");
static_assert(sizeof(QCTREE_TR_SERVICE_RESPONSE) == 0x10, "TR_SERVICE_REQUEST_RESPONSE ABI");

#pragma pack(push, 1)
struct QCTREE_SIP_OUT {
    uint64_t Results[4];
};

struct QCTREE_MEMSHARE_ALLOC_IN {
    uint32_t Size;
};

struct QCTREE_MEMSHARE_ALLOC_OUT {
    uint64_t VirtualAddress;
    uint32_t AllocatedSize;
    uint32_t Cookie;
    uint64_t PhysicalAddress;
};

struct QCTREE_MEMSHARE_FREE_IN {
    uint64_t VirtualAddress;
    uint32_t Cookie;
    uint32_t Reserved;
};
#pragma pack(pop)

static_assert(sizeof(QCTREE_SIP_OUT) == 0x20, "QCTREE_SIP_OUT ABI");
static_assert(sizeof(QCTREE_MEMSHARE_ALLOC_IN) == 0x04, "QCTREE_MEMSHARE_ALLOC_IN ABI");
static_assert(sizeof(QCTREE_MEMSHARE_ALLOC_OUT) == 0x18, "QCTREE_MEMSHARE_ALLOC_OUT ABI");
static_assert(sizeof(QCTREE_MEMSHARE_FREE_IN) == 0x10, "QCTREE_MEMSHARE_FREE_IN ABI");
