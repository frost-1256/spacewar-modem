/* SPDX-License-Identifier: MIT
 *
 * Control interface between EpiAudio.sys (\\.\EpiAudioVoice) and user-mode voice clients
 * (epivoiceprobe.exe / epiimsd.exe). Mirrored from spacewar-audio/src/driver/epi_audio_voice_ioctl.h
 * (EpiAudio.sys v1.3.0.6).
 *
 * All IOCTLs use METHOD_BUFFERED on a device secured with SDDL_DEVOBJ_SYS_ALL_ADM_ALL
 * (SYSTEM and Administrators only).
 *
 * Include <windows.h> and <winioctl.h>, or <ntddk.h>, first.
 */
#pragma once

#define EPIAV_DEVICE_NAME       L"\\Device\\EpiAudioVoice"
#define EPIAV_SYMLINK_NAME      L"\\DosDevices\\EpiAudioVoice"
#define EPIAV_WIN32_NAME        L"\\\\.\\EpiAudioVoice"

#define EPIAV_DEVICE_TYPE       0x8A71u
#define EPIAV_CTL(n)            CTL_CODE(EPIAV_DEVICE_TYPE, 0x940 + (n), METHOD_BUFFERED, FILE_READ_DATA | FILE_WRITE_DATA)

#define IOCTL_EPIAUDIO_VOICE_PROBE      EPIAV_CTL(0)    /* in: EPIAUDIO_VOICE_PROBE_INPUT (optional 0 bytes -> session 0), out: EPIAUDIO_VOICE_PROBE_RESULT */
#define IOCTL_EPIAUDIO_VOICE_START      EPIAV_CTL(1)    /* in: EPIAUDIO_VOICE_START_INPUT, out: EPIAUDIO_VOICE_STATUS */
#define IOCTL_EPIAUDIO_VOICE_UPDATE     EPIAV_CTL(2)    /* in: EPIAUDIO_VOICE_UPDATE_INPUT, out: EPIAUDIO_VOICE_STATUS */
#define IOCTL_EPIAUDIO_VOICE_STOP       EPIAV_CTL(3)    /* out: EPIAUDIO_VOICE_STATUS */
#define IOCTL_EPIAUDIO_VOICE_STATUS     EPIAV_CTL(4)    /* out: EPIAUDIO_VOICE_STATUS */
#define IOCTL_EPIAUDIO_VOICE_CVP_PROBE  EPIAV_CTL(5)    /* in: EPIAUDIO_VOICE_START_INPUT, out: EPIAUDIO_VOICE_CVP_PROBE_RESULT */

#define EPIAV_MAGIC             0x56495045u     /* 'EPIV' */
#define EPIAV_VERSION           1u

#define EPIAV_SESSION_MMODE1    0u              /* "11C05000" */
#define EPIAV_SESSION_MMODE2    1u              /* "11DC5000" */

#define EPIAV_ROUTE_HANDSET     0u              /* TFA9873 0x34 only, 0x35 Powerdown */
#define EPIAV_ROUTE_SPEAKER     1u              /* TFA9873 0x34 + 0x35 */

#define EPIAV_UPD_ROUTE         0x01u
#define EPIAV_UPD_TX_MUTE       0x02u
#define EPIAV_UPD_RX_VOLUME     0x04u

/* Diagnostic override flags for EPIAUDIO_VOICE_START_INPUT::Flags (0 = defaults). */
#define EPIAV_FLAG_USE_CVP_V2           0x0001u
#define EPIAV_FLAG_SKIP_EC_REF          0x0002u
#define EPIAV_FLAG_SEND_DEV_CH          0x0004u
#define EPIAV_FLAG_SEND_MEDIA_FMT       0x0008u
#define EPIAV_FLAG_SEND_TOPO_COMMIT     0x0010u
#define EPIAV_FLAG_ATTACH_BEFORE_ENABLE 0x0020u
#define EPIAV_FLAG_BEST_EFFORT_PRE_EN   0x0040u
#define EPIAV_FLAG_SET_CAL_BEFORE_EN    0x0080u
#define EPIAV_FLAG_RX_FMT_16BIT         0x0100u
#define EPIAV_FLAG_PROBE_WITH_MVM       0x0200u
#define EPIAV_FLAG_ATTACH_STREAM        0x0400u
#define EPIAV_FLAG_SET_CAL_NET          0x0800u
#define EPIAV_FLAG_SKIP_DUAL_CONTROL    0x1000u
#define EPIAV_FLAG_FORCE_CH_INFO_V2     0x2000u
#define EPIAV_FLAG_FORCE_LEGACY_FMT     0x4000u
#define EPIAV_FLAG_SEND_MFC             0x8000u

/* Step identifiers for VoiceStatus.LastStep / Probe. */
#define EPIAV_STEP_NONE             0u
#define EPIAV_STEP_INTERLOCK        1u
#define EPIAV_STEP_AFE_HUB          2u
#define EPIAV_STEP_PINS             3u
#define EPIAV_STEP_AFE_RX           4u
#define EPIAV_STEP_TFA              5u
#define EPIAV_STEP_LPASS_POWER      6u
#define EPIAV_STEP_CODEC            7u
#define EPIAV_STEP_AFE_TX           8u
#define EPIAV_STEP_GLINK_START      9u
#define EPIAV_STEP_GLINK_CONNECT    10u
#define EPIAV_STEP_CVD_VERSION      11u
#define EPIAV_STEP_MVM_CREATE       12u
#define EPIAV_STEP_CVS_CREATE       13u
#define EPIAV_STEP_CVP_CREATE       14u
#define EPIAV_STEP_MVM_NETWORK      15u
#define EPIAV_STEP_MVM_ATTACH_CVS   16u
#define EPIAV_STEP_MVM_ATTACH_CVP   17u
#define EPIAV_STEP_CVP_ENABLE       18u
#define EPIAV_STEP_MVM_START        19u
#define EPIAV_STEP_SET_MUTE         20u
#define EPIAV_STEP_SET_VOLUME       21u
#define EPIAV_STEP_SET_ROUTE        22u
#define EPIAV_STEP_RUNNING          23u
#define EPIAV_STEP_MVM_STOP         24u
#define EPIAV_STEP_MVM_DETACH_CVP   25u
#define EPIAV_STEP_CVP_DISABLE      26u
#define EPIAV_STEP_CVP_DESTROY      27u
#define EPIAV_STEP_MVM_DETACH_CVS   28u
#define EPIAV_STEP_CVS_DESTROY      29u
#define EPIAV_STEP_MVM_DESTROY      30u
#define EPIAV_STEP_GLINK_STOP       31u
#define EPIAV_STEP_CVP_DEV_CH       32u
#define EPIAV_STEP_CVP_MEDIA_FMT    33u
#define EPIAV_STEP_CVP_TOPO_COMMIT  34u
#define EPIAV_STEP_MVM_MEDIA_TYPE   35u
#define EPIAV_STEP_MVM_DUAL_CONTROL 36u
#define EPIAV_STEP_CVP_CH_INFO_V2   37u
#define EPIAV_STEP_CVP_MFC          38u
#define EPIAV_STEP_CVP_MUTE         39u

typedef struct _EPIAUDIO_VOICE_STEP
{
    UINT32 Ran;
    INT32  Code;
    UINT32 DspStatus;
    UINT32 Opcode;
} EPIAUDIO_VOICE_STEP;

typedef struct _EPIAUDIO_VOICE_PROBE_INPUT
{
    UINT32 SessionId;
} EPIAUDIO_VOICE_PROBE_INPUT;

typedef struct _EPIAUDIO_VOICE_PROBE_RESULT
{
    UINT32 Magic;
    UINT32 Version;
    UINT32 Size;
    INT32  Overall;
    UINT32 SessionId;
    UINT32 UsedCvpV3;
    UINT32 CvdIntVersion;
    UINT32 Pinned;
    UINT32 ElapsedUs;
    UINT16 MvmHandle;
    UINT16 CvsHandle;
    UINT16 CvpHandle;
    UINT16 Reserved;
    char   CvdVersion[32];
    EPIAUDIO_VOICE_STEP GlinkStart;
    EPIAUDIO_VOICE_STEP GlinkConnect;
    EPIAUDIO_VOICE_STEP CvdQuery;
    EPIAUDIO_VOICE_STEP MvmCreate;
    EPIAUDIO_VOICE_STEP CvsCreate;
    EPIAUDIO_VOICE_STEP CvpCreateV3;
    EPIAUDIO_VOICE_STEP CvpCreateV2;
    EPIAUDIO_VOICE_STEP CvpDestroy;
    EPIAUDIO_VOICE_STEP CvsDestroy;
    EPIAUDIO_VOICE_STEP MvmDestroy;
    EPIAUDIO_VOICE_STEP GlinkStop;
} EPIAUDIO_VOICE_PROBE_RESULT;

typedef struct _EPIAUDIO_VOICE_START_INPUT
{
    UINT32 SessionId;
    UINT32 Route;
    UINT32 TxMute;
    UINT32 RxVolumeStep;
    UINT32 Flags;
    UINT32 TxTopologyId;
    UINT32 RxTopologyId;
    UINT32 ProfileId;
    UINT32 VocprocMode;
    UINT32 EcRefPortId;
    UINT32 TxPortId;
    UINT32 RxPortId;
} EPIAUDIO_VOICE_START_INPUT;

#define EPIAV_START_INPUT_BASE_SIZE 16u

typedef struct _EPIAUDIO_VOICE_CVP_PROBE_RESULT
{
    UINT32 Magic;
    UINT32 Version;
    UINT32 Size;
    INT32  Overall;
    UINT32 SessionId;
    UINT32 Flags;
    UINT32 UsedCvpV3;
    UINT32 CvdIntVersion;
    UINT32 CvpApiVersion;
    UINT32 ElapsedUs;
    UINT32 EffectiveTxTopo;
    UINT32 EffectiveRxTopo;
    UINT32 EffectiveProfile;
    UINT32 EffectiveMode;
    UINT16 EffectiveEcRef;
    UINT16 EffectiveTxPort;
    UINT16 EffectiveRxPort;
    UINT16 MvmHandle;
    UINT16 CvpHandle;
    UINT16 Reserved;
    char   CvdVersion[32];
    EPIAUDIO_VOICE_STEP GlinkAcquire;
    EPIAUDIO_VOICE_STEP CvdQuery;
    EPIAUDIO_VOICE_STEP MvmCreate;
    EPIAUDIO_VOICE_STEP DualControl;
    EPIAUDIO_VOICE_STEP CvpCreate;
    EPIAUDIO_VOICE_STEP DevCh;
    EPIAUDIO_VOICE_STEP MediaFmtTx;
    EPIAUDIO_VOICE_STEP MediaFmtRx;
    EPIAUDIO_VOICE_STEP TopoCommit;
    EPIAUDIO_VOICE_STEP MfcMixer;
    EPIAUDIO_VOICE_STEP MfcCfg;
    EPIAUDIO_VOICE_STEP MvmCalNet;
    EPIAUDIO_VOICE_STEP CvpEnable;
    EPIAUDIO_VOICE_STEP MvmAttachCvp;
    EPIAUDIO_VOICE_STEP MvmDetachCvp;
    EPIAUDIO_VOICE_STEP CvpDisable;
    EPIAUDIO_VOICE_STEP CvpDestroy;
    EPIAUDIO_VOICE_STEP MvmDestroy;
    EPIAUDIO_VOICE_STEP GlinkRelease;
} EPIAUDIO_VOICE_CVP_PROBE_RESULT;

typedef struct _EPIAUDIO_VOICE_UPDATE_INPUT
{
    UINT32 Mask;
    UINT32 Route;
    UINT32 TxMute;
    UINT32 RxVolumeStep;
} EPIAUDIO_VOICE_UPDATE_INPUT;

typedef struct _EPIAUDIO_VOICE_STATUS
{
    UINT32 Magic;
    UINT32 Version;
    UINT32 Size;
    INT32  Overall;
    UINT32 Active;
    UINT32 SessionId;
    UINT32 Route;
    UINT32 TxMute;
    UINT32 RxVolumeStep;
    UINT32 UsedCvpV3;
    UINT32 VoiceGlinkOpen;
    UINT32 Pinned;
    LONG   VoiceRefCount;
    UINT32 AfeHubJoined;
    UINT32 HwReady;
    UINT16 MvmHandle;
    UINT16 CvsHandle;
    UINT16 CvpHandle;
    UINT16 Reserved;
    UINT32 LastStep;
    UINT32 LastOpcode;
    INT32  LastAprStatus;
    UINT32 LastDspStatus;
    UINT32 CvdIntVersion;
    char   CvdVersion[32];
    UINT32 Starts;
    UINT32 Updates;
    UINT32 Stops;
    UINT32 Errors;
    UINT32 StartMs;
    UINT32 StopMs;
    UINT32 AmpStatus0[2];
    UINT32 AmpStatus1[2];
    UINT32 SafetyResets;
    UINT32 VotesLeft;
    UINT32 CodecId;
    UINT32 Variant;
    /* Stage 3C v1.3.0.6 diagnostics (DSP statuses: 0xFFFFFFFF = not run, 0 = OK). */
    UINT32 CvpApiVersion;
    UINT32 DualControlDsp;
    UINT32 DevChDsp;
    UINT32 MediaFmtRxDsp;
    UINT32 MediaFmtTxDsp;
    UINT32 TopoCommitDsp;
    UINT32 MfcMixerDsp;
    UINT32 MfcCfgDsp;
    UINT32 CvpMuteRxDsp;
    UINT32 CvpMuteTxDsp;
    UINT32 CvsMuteDsp;
    UINT32 VolStepDsp;
    UINT32 AmpPwr[2];
    UINT32 AmpManState[2];
} EPIAUDIO_VOICE_STATUS;

static_assert(sizeof(EPIAUDIO_VOICE_STEP) == 16, "EPIAUDIO_VOICE_STEP");
static_assert(sizeof(EPIAUDIO_VOICE_PROBE_INPUT) == 4, "EPIAUDIO_VOICE_PROBE_INPUT");
static_assert(sizeof(EPIAUDIO_VOICE_START_INPUT) == 48, "EPIAUDIO_VOICE_START_INPUT");
static_assert(sizeof(EPIAUDIO_VOICE_UPDATE_INPUT) == 16, "EPIAUDIO_VOICE_UPDATE_INPUT");
static_assert(sizeof(EPIAUDIO_VOICE_PROBE_RESULT) == 252, "EPIAUDIO_VOICE_PROBE_RESULT");
static_assert(sizeof(EPIAUDIO_VOICE_STATUS) == 240, "EPIAUDIO_VOICE_STATUS");
static_assert(sizeof(EPIAUDIO_VOICE_CVP_PROBE_RESULT) == 404, "EPIAUDIO_VOICE_CVP_PROBE_RESULT");
