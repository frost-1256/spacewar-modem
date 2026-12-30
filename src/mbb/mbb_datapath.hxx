// SPDX-License-Identifier: MIT
// NetAdapterCx 2.2 TX/RX NET_RING <-> QMAPv5 datapath helper for EpiMbb.sys.
// Supports optional direct-call binding to EpiIpa.sys (zero hard dependency on src/ipa/).
// When EpiIpa is not yet attached, TX packets cleanly drop with counter increment.
// Zero floating-point, zero allocations in DISPATCH_LEVEL Advance callbacks.
#pragma once

#include <ntddk.h>
#include <wdf.h>
#include <netadaptercx.h>
#include <net/virtualaddress.h>
#include <stdint.h>
#include <string.h>

#include "../common/mbim_qmi_map.hxx"

namespace epi::modem::mbb {

constexpr ULONG kMbbPoolTag = 'bbME';
constexpr size_t kMaxIpPacketBytes = 2048u;
constexpr size_t kQmapTxBufBytes = mbim_map::kQmapHeaderSize + kMaxIpPacketBytes + 4u;
constexpr size_t kRxBounceSlots = 64u;

// Optional direct-call interface provided by EpiIpa.sys (GUID_EPIIPA_DATA_INTERFACE).
struct EPIMBB_IPA_BINDING {
    void* Context;
    NTSTATUS (*SubmitUlPacket)(_In_ PVOID Context, _In_ uint8_t MuxId,
                               _In_reads_bytes_(IpLen) const uint8_t* IpBuf, _In_ uint32_t IpLen);
};

struct RX_BOUNCE_SLOT {
    uint32_t Length;
    uint8_t Data[kMaxIpPacketBytes];
};

struct ADAPTER_STATS {
    volatile LONG64 TxPackets;
    volatile LONG64 TxBytes;
    volatile LONG64 TxDroppedNoIpa;
    volatile LONG64 TxDroppedInvalid;
    volatile LONG64 RxPackets;
    volatile LONG64 RxBytes;
    volatile LONG64 RxDroppedFull;
    volatile LONG64 RxMalformed;
};

struct EPIMBB_ADAPTER_CTX {
    WDFDEVICE Device;
    NETADAPTER Adapter;
    ULONG SessionId;
    uint8_t MuxId;
    BOOLEAN LinkUp;

    NETPACKETQUEUE TxQueue;
    NETPACKETQUEUE RxQueue;
    NET_EXTENSION TxVaExt;
    NET_EXTENSION RxVaExt;

    // Optional EpiIpa attachment (synchronized by IpaLock for safe dynamic bind/unbind at <= DISPATCH_LEVEL).
    KSPIN_LOCK IpaLock;
    EPIMBB_IPA_BINDING Ipa;

    // Fixed RX bounce ring (allocated once at adapter creation, freed in cleanup).
    KSPIN_LOCK RxLock;
    RX_BOUNCE_SLOT* RxSlots;
    uint32_t RxHead;
    uint32_t RxTail;
    uint32_t RxCount;

    // Reusable TX scratch buffer (single TX queue serialized by NetAdapterCx).
    uint8_t TxIpScratch[kMaxIpPacketBytes];
    uint8_t TxQmapScratch[kQmapTxBufBytes];

    ADAPTER_STATS Stats;
};

struct EPIMBB_QUEUE_CTX {
    EPIMBB_ADAPTER_CTX* AdapterCtx;
};

WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(EPIMBB_ADAPTER_CTX, GetAdapterCtx)
WDF_DECLARE_CONTEXT_TYPE_WITH_NAME(EPIMBB_QUEUE_CTX, GetQueueCtx)

inline void AdapterCleanup(_In_ WDFOBJECT obj) {
    EPIMBB_ADAPTER_CTX* ctx = GetAdapterCtx(obj);
    if (ctx->RxSlots) {
        ExFreePoolWithTag(ctx->RxSlots, kMbbPoolTag);
        ctx->RxSlots = nullptr;
    }
}

inline NTSTATUS AdapterInitRxRing(_Inout_ EPIMBB_ADAPTER_CTX* ctx) noexcept {
    KeInitializeSpinLock(&ctx->IpaLock);
    KeInitializeSpinLock(&ctx->RxLock);
    ctx->RxHead = 0u;
    ctx->RxTail = 0u;
    ctx->RxCount = 0u;
    ctx->RxSlots = static_cast<RX_BOUNCE_SLOT*>(
        ExAllocatePool2(POOL_FLAG_NON_PAGED, sizeof(RX_BOUNCE_SLOT) * kRxBounceSlots, kMbbPoolTag));
    if (!ctx->RxSlots) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    return STATUS_SUCCESS;
}

inline bool AdapterEnqueueRxIp(_Inout_ EPIMBB_ADAPTER_CTX* ctx, _In_reads_bytes_(ip_len) const uint8_t* ip_data,
                               _In_ size_t ip_len) noexcept {
    if (!ctx->RxSlots || !ip_data || ip_len == 0u || ip_len > kMaxIpPacketBytes) {
        InterlockedIncrement64(&ctx->Stats.RxMalformed);
        return false;
    }
    if (mbim_map::DetectIpVersion(ip_data, ip_len) == 0u) {
        InterlockedIncrement64(&ctx->Stats.RxMalformed);
        return false;
    }

    KIRQL oldIrql = PASSIVE_LEVEL;
    KeAcquireSpinLock(&ctx->RxLock, &oldIrql);
    if (ctx->RxCount >= kRxBounceSlots) {
        KeReleaseSpinLock(&ctx->RxLock, oldIrql);
        InterlockedIncrement64(&ctx->Stats.RxDroppedFull);
        return false;
    }
    RX_BOUNCE_SLOT& slot = ctx->RxSlots[ctx->RxTail];
    slot.Length = static_cast<uint32_t>(ip_len);
    memcpy(slot.Data, ip_data, ip_len);
    ctx->RxTail = static_cast<uint32_t>((ctx->RxTail + 1u) % kRxBounceSlots);
    ++ctx->RxCount;
    KeReleaseSpinLock(&ctx->RxLock, oldIrql);

    if (ctx->RxQueue) {
        NetRxQueueNotifyMoreReceivedPacketsAvailable(ctx->RxQueue);
    }
    return true;
}

inline void NTAPI EvtTxQueueAdvance(_In_ NETPACKETQUEUE txQueue) {
    EPIMBB_QUEUE_CTX* qctx = GetQueueCtx(txQueue);
    EPIMBB_ADAPTER_CTX* actx = qctx->AdapterCtx;
    const NET_RING_COLLECTION* rings = NetTxQueueGetRingCollection(txQueue);
    NET_RING* pktRing = NetRingCollectionGetPacketRing(rings);
    NET_RING* fragRing = NetRingCollectionGetFragmentRing(rings);

    UINT32 pktIdx = pktRing->BeginIndex;
    const UINT32 pktEnd = pktRing->EndIndex;
    UINT32 fragIdx = fragRing->BeginIndex;

    while (pktIdx != pktEnd) {
        NET_PACKET* pkt = NetRingGetPacketAtIndex(pktRing, pktIdx);
        const UINT16 fragCount = pkt->FragmentCount;
        size_t totalIpLen = 0u;
        bool valid = !pkt->Ignore && (fragCount > 0u);

        for (UINT16 fi = 0; fi < fragCount; ++fi) {
            NET_FRAGMENT* frag = NetRingGetFragmentAtIndex(fragRing, fragIdx);
            if (valid) {
                const NET_FRAGMENT_VIRTUAL_ADDRESS* va =
                    NetExtensionGetFragmentVirtualAddress(&actx->TxVaExt, fragIdx);
                const size_t flen = static_cast<size_t>(frag->ValidLength);
                if (!va || !va->VirtualAddress || flen > kMaxIpPacketBytes - totalIpLen) {
                    valid = false;
                } else if (flen > 0u) {
                    memcpy(actx->TxIpScratch + totalIpLen,
                           static_cast<const uint8_t*>(va->VirtualAddress) + frag->Offset, flen);
                    totalIpLen += flen;
                }
            }
            fragIdx = NetRingIncrementIndex(fragRing, fragIdx);
        }

        if (valid && totalIpLen > 0u && mbim_map::DetectIpVersion(actx->TxIpScratch, totalIpLen) != 0u) {
            EPIMBB_IPA_BINDING ipa{};
            KIRQL ipaIrql = PASSIVE_LEVEL;
            KeAcquireSpinLock(&actx->IpaLock, &ipaIrql);
            ipa = actx->Ipa;
            if (ipa.SubmitUlPacket) {
                const NTSTATUS st = ipa.SubmitUlPacket(ipa.Context, actx->MuxId,
                                                       actx->TxIpScratch,
                                                       static_cast<uint32_t>(totalIpLen));
                KeReleaseSpinLock(&actx->IpaLock, ipaIrql);
                if (NT_SUCCESS(st)) {
                    InterlockedIncrement64(&actx->Stats.TxPackets);
                    InterlockedAdd64(&actx->Stats.TxBytes, static_cast<LONG64>(totalIpLen));
                } else {
                    InterlockedIncrement64(&actx->Stats.TxDroppedNoIpa);
                }
            } else {
                KeReleaseSpinLock(&actx->IpaLock, ipaIrql);
                InterlockedIncrement64(&actx->Stats.TxDroppedNoIpa);
            }
        } else if (!pkt->Ignore) {
            InterlockedIncrement64(&actx->Stats.TxDroppedInvalid);
        }

        pktIdx = NetRingIncrementIndex(pktRing, pktIdx);
    }

    fragRing->BeginIndex = fragIdx;
    pktRing->BeginIndex = pktIdx;
}

inline void NTAPI EvtTxQueueCancel(_In_ NETPACKETQUEUE txQueue) {
    const NET_RING_COLLECTION* rings = NetTxQueueGetRingCollection(txQueue);
    NET_RING* pktRing = NetRingCollectionGetPacketRing(rings);
    NET_RING* fragRing = NetRingCollectionGetFragmentRing(rings);
    pktRing->BeginIndex = pktRing->EndIndex;
    fragRing->BeginIndex = fragRing->EndIndex;
}

inline void NTAPI EvtRxQueueAdvance(_In_ NETPACKETQUEUE rxQueue) {
    EPIMBB_QUEUE_CTX* qctx = GetQueueCtx(rxQueue);
    EPIMBB_ADAPTER_CTX* actx = qctx->AdapterCtx;
    if (!actx->RxSlots) return;

    const NET_RING_COLLECTION* rings = NetRxQueueGetRingCollection(rxQueue);
    NET_RING* pktRing = NetRingCollectionGetPacketRing(rings);
    NET_RING* fragRing = NetRingCollectionGetFragmentRing(rings);

    UINT32 pktIdx = pktRing->BeginIndex;
    const UINT32 pktEnd = pktRing->EndIndex;
    UINT32 fragIdx = fragRing->BeginIndex;
    const UINT32 fragEnd = fragRing->EndIndex;

    while (pktIdx != pktEnd && fragIdx != fragEnd) {
        RX_BOUNCE_SLOT local{};
        bool havePkt = false;

        KIRQL oldIrql = PASSIVE_LEVEL;
        KeAcquireSpinLock(&actx->RxLock, &oldIrql);
        if (actx->RxCount > 0u) {
            const RX_BOUNCE_SLOT& head = actx->RxSlots[actx->RxHead];
            local.Length = head.Length;
            if (local.Length <= kMaxIpPacketBytes) {
                memcpy(local.Data, head.Data, local.Length);
                havePkt = true;
            }
            actx->RxHead = static_cast<uint32_t>((actx->RxHead + 1u) % kRxBounceSlots);
            --actx->RxCount;
        }
        KeReleaseSpinLock(&actx->RxLock, oldIrql);

        if (!havePkt) {
            break;
        }

        NET_PACKET* pkt = NetRingGetPacketAtIndex(pktRing, pktIdx);
        NET_FRAGMENT* frag = NetRingGetFragmentAtIndex(fragRing, fragIdx);
        const NET_FRAGMENT_VIRTUAL_ADDRESS* va =
            NetExtensionGetFragmentVirtualAddress(&actx->RxVaExt, fragIdx);

        const size_t avail = (frag->Capacity > frag->Offset)
            ? static_cast<size_t>(frag->Capacity - frag->Offset) : 0u;
        const uint8_t ipVer = mbim_map::DetectIpVersion(local.Data, local.Length);
        if (!va || !va->VirtualAddress || ipVer == 0u || local.Length > avail) {
            InterlockedIncrement64(&actx->Stats.RxMalformed);
            pkt->Ignore = 1u;
        } else {
            memcpy(static_cast<uint8_t*>(va->VirtualAddress) + frag->Offset, local.Data, local.Length);
            frag->ValidLength = local.Length;
            pkt->FragmentIndex = fragIdx;
            pkt->FragmentCount = 1u;
            pkt->Ignore = 0u;
            RtlZeroMemory(&pkt->Layout, sizeof(pkt->Layout));
            pkt->Layout.Layer2Type = NetPacketLayer2TypeNull;
            pkt->Layout.Layer2HeaderLength = 0u;
            if (ipVer == 4u) {
                pkt->Layout.Layer3Type = NetPacketLayer3TypeIPv4NoOptions;
                pkt->Layout.Layer3HeaderLength = static_cast<UINT16>((local.Data[0] & 0x0Fu) * 4u);
            } else {
                pkt->Layout.Layer3Type = NetPacketLayer3TypeIPv6NoExtensions;
                pkt->Layout.Layer3HeaderLength = 40u;
            }
            InterlockedIncrement64(&actx->Stats.RxPackets);
            InterlockedAdd64(&actx->Stats.RxBytes, static_cast<LONG64>(local.Length));
        }

        fragIdx = NetRingIncrementIndex(fragRing, fragIdx);
        pktIdx = NetRingIncrementIndex(pktRing, pktIdx);
    }

    fragRing->BeginIndex = fragIdx;
    pktRing->BeginIndex = pktIdx;
}

inline void NTAPI EvtRxQueueCancel(_In_ NETPACKETQUEUE rxQueue) {
    const NET_RING_COLLECTION* rings = NetRxQueueGetRingCollection(rxQueue);
    NET_RING* pktRing = NetRingCollectionGetPacketRing(rings);
    NET_RING* fragRing = NetRingCollectionGetFragmentRing(rings);
    UINT32 pktIdx = pktRing->BeginIndex;
    while (pktIdx != pktRing->EndIndex) {
        NET_PACKET* pkt = NetRingGetPacketAtIndex(pktRing, pktIdx);
        pkt->Ignore = 1u;
        pktIdx = NetRingIncrementIndex(pktRing, pktIdx);
    }
    pktRing->BeginIndex = pktRing->EndIndex;
    fragRing->BeginIndex = fragRing->EndIndex;
}

inline void NTAPI EvtQueueSetNotificationEnabled(_In_ NETPACKETQUEUE queue, _In_ BOOLEAN enabled) {
    UNREFERENCED_PARAMETER(queue);
    UNREFERENCED_PARAMETER(enabled);
}

inline NTSTATUS NTAPI EvtAdapterCreateTxQueue(_In_ NETADAPTER adapter, _Inout_ NETTXQUEUE_INIT* txQueueInit) {
    EPIMBB_ADAPTER_CTX* actx = GetAdapterCtx(adapter);

    NET_PACKET_QUEUE_CONFIG qCfg{};
    NET_PACKET_QUEUE_CONFIG_INIT(&qCfg, EvtTxQueueAdvance, EvtQueueSetNotificationEnabled, EvtTxQueueCancel);

    WDF_OBJECT_ATTRIBUTES qAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&qAttr, EPIMBB_QUEUE_CTX);

    NETPACKETQUEUE txQueue = nullptr;
    NTSTATUS st = NetTxQueueCreate(txQueueInit, &qAttr, &qCfg, &txQueue);
    if (!NT_SUCCESS(st)) return st;

    GetQueueCtx(txQueue)->AdapterCtx = actx;
    NET_EXTENSION_QUERY extQuery{};
    NET_EXTENSION_QUERY_INIT(&extQuery, NET_FRAGMENT_EXTENSION_VIRTUAL_ADDRESS_NAME,
                             NET_FRAGMENT_EXTENSION_VIRTUAL_ADDRESS_VERSION_1, NetExtensionTypeFragment);
    NetTxQueueGetExtension(txQueue, &extQuery, &actx->TxVaExt);
    actx->TxQueue = txQueue;
    return STATUS_SUCCESS;
}

inline NTSTATUS NTAPI EvtAdapterCreateRxQueue(_In_ NETADAPTER adapter, _Inout_ NETRXQUEUE_INIT* rxQueueInit) {
    EPIMBB_ADAPTER_CTX* actx = GetAdapterCtx(adapter);

    NET_PACKET_QUEUE_CONFIG qCfg{};
    NET_PACKET_QUEUE_CONFIG_INIT(&qCfg, EvtRxQueueAdvance, EvtQueueSetNotificationEnabled, EvtRxQueueCancel);

    WDF_OBJECT_ATTRIBUTES qAttr{};
    WDF_OBJECT_ATTRIBUTES_INIT_CONTEXT_TYPE(&qAttr, EPIMBB_QUEUE_CTX);

    NETPACKETQUEUE rxQueue = nullptr;
    NTSTATUS st = NetRxQueueCreate(rxQueueInit, &qAttr, &qCfg, &rxQueue);
    if (!NT_SUCCESS(st)) return st;

    GetQueueCtx(rxQueue)->AdapterCtx = actx;
    NET_EXTENSION_QUERY extQuery{};
    NET_EXTENSION_QUERY_INIT(&extQuery, NET_FRAGMENT_EXTENSION_VIRTUAL_ADDRESS_NAME,
                             NET_FRAGMENT_EXTENSION_VIRTUAL_ADDRESS_VERSION_1, NetExtensionTypeFragment);
    NetRxQueueGetExtension(rxQueue, &extQuery, &actx->RxVaExt);
    actx->RxQueue = rxQueue;
    return STATUS_SUCCESS;
}

}  // namespace epi::modem::mbb
