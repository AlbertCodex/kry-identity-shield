// KRY Identity Shield 1.0 — C# / Unity (.NET) P/Invoke Binding for KRY_AntiSpoof.dll
// See sdk/csharp/KryIdentityShield.cs for the full high-level Unity Anti-Cheat Companion wrapper.

using System;
using System.Runtime.InteropServices;
using System.Text;

namespace KryAntiSpoofing
{
    public enum KryAsPreset : int
    {
        Relaxed = 0,
        Balanced = 1,
        Competitive = 2,
        Hardcore = 3
    }

    public enum KryAsDecision : int
    {
        Allow = 0,
        ShadowWatch = 1,
        GateRemediate = 2,
        GateDisableSpoofer = 3,
        BlockReIdOrBan = 4,
        Error = 5,
        GateExitVm = 6,
        GateExitCloudPc = 7
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    public struct KryAsConfig
    {
        public KryAsPreset Preset;
        public int RequireUserConsent;
        [MarshalAs(UnmanagedType.LPStr)] public string TracerSandboxDir;
        public uint ModuleMask;
        [MarshalAs(UnmanagedType.LPStr)] public string TenantSalt;
        public int ShadowObserveOnly;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    public struct KryAsAuditSummary
    {
        public int TrustScore;
        public int SpooferDetected;
        public int HypervisorOrVmRisk;
        public int TpmHardwarePresent;
        public int TpmEkCaPinned;
        public int PcieSlotCount;
        public int AcpiTableCount;
        public int HidFleetCount;
        public int AudioEndpointCount;
        public int DeviceLedgerTokenCount;
        public int ModuleStompTampered;
        public int SleepObfSuspects;
        public int IsGuestVm;
        public int OsBirthAnchorsCollected;
        public int DmaRiskScore;
        public int IsCloudOrRemotePc;
        public int LoaderPaleoScore;
        public int MemTripwireTripped;
        public int VpnSplitRouteDetected;
        public int HidDualInjectionSuspected;
        public double DramRowMissNs;
        public double Nvme4kP50Us;
        public double BioMotorStability;
        public double DmaBusJitterRatio;
        public double HumanMotorMaturity;
        public double Tremor8To12HzRatio;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 65)] public string CompositeHardwareId;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string DramSiliconHash;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string NvmeCurveHash;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string SiliconPuf4Hash;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string GuestVmType;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string HumanBehavDigest;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string HidCrystalSyncHash;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 48)] public string LowestCategory;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 160)] public string PrimaryReason;
        public int ApiHooksDetected;
        public int AtlasContradictions;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)] public string BoardOem;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    public struct KryAsServerVerdict
    {
        public KryAsDecision Decision;
        public int ExitCode;
        public int TrustScore;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)] public string Summary;
    }

    public static class KryAntiSpoofSdk
    {
        private const string DllName = "KRY_AntiSpoof.dll";

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int KryAsInit(ref KryAsConfig cfg);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int KryAsCollectAudit(out KryAsAuditSummary outSummary);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        public static extern int KryAsVerifyWithServer(
            string host, int port, string accountId, int userConsent, int heartbeatSeconds,
            out KryAsServerVerdict outVerdict);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int KryAsScanPostBanTracers(out int foundCount, out int totalChannels);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int KryAsPurgePostBanTracers();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        public static extern int KryAsFormatAuditJson(ref KryAsAuditSummary sum, StringBuilder outBuf, int bufCap);
    }
}
