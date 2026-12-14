// KRY Identity Shield 1.0 — Official C# / .NET / Unity P/Invoke SDK
// Drop-in companion for Unity games (alongside Free EAC / BattlEye) and .NET B2B desktop apps.
// Place KRY_AntiSpoof.dll in Assets/Plugins/x86_64/ (Unity) or next to your .exe (.NET).

using System;
using System.Runtime.InteropServices;
using System.Text;

namespace Kry.IdentityShield
{
    public enum ShieldPreset : int
    {
        Relaxed     = 0,
        Balanced    = 1,
        Competitive = 2,
        Hardcore    = 3
    }

    public enum ShieldDecision : int
    {
        Allow              = 0,
        ShadowWatch        = 1,
        GateRemediate      = 2,
        GateDisableSpoofer = 3,
        BlockReIdOrBan     = 4,
        Error              = 5,
        GateExitVm         = 6,
        GateExitCloudPc    = 7
    }

    [Flags]
    public enum ShieldModuleFlags : uint
    {
        All              = 0x00000000u,
        CoreHw           = 0x00000001u,
        DeepEarth        = 0x00000002u,
        GuestVm          = 0x00000004u,
        ScorchedOs       = 0x00000008u,
        AntiDma          = 0x00000010u,
        AntiCloudPc      = 0x00000020u,
        QuantumBusNet    = 0x00000040u,
        HumanPassport    = 0x00000080u,
        RawKinematics    = 0x00000100u,
        EntangledPhysics = 0x00000200u,
        SiliconAbyss     = 0x00000400u,
        HardwareAtlas    = 0x00000800u
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    public struct NativeShieldConfig
    {
        public ShieldPreset Preset;
        public int RequireUserConsent;
        [MarshalAs(UnmanagedType.LPStr)]
        public string TracerSandboxDir;
        public uint ModuleMask;
        [MarshalAs(UnmanagedType.LPStr)]
        public string TenantSalt;
        public int ShadowObserveOnly;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    public struct AuditSummary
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

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 65)]
        public string CompositeHardwareId;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string DramSiliconHash;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string NvmeCurveHash;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string SiliconPuf4Hash;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string GuestVmType;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string HumanBehavDigest;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string HidCrystalSyncHash;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 48)]
        public string LowestCategory;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 160)]
        public string PrimaryReason;

        public int ApiHooksDetected;
        public int AtlasContradictions;

        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 32)]
        public string BoardOem;
    }

    [StructLayout(LayoutKind.Sequential, CharSet = CharSet.Ansi)]
    public struct ServerVerdict
    {
        public ShieldDecision Decision;
        public int ExitCode;
        public int TrustScore;
        [MarshalAs(UnmanagedType.ByValTStr, SizeConst = 256)]
        public string Summary;

        public bool IsAllowed =>
            Decision == ShieldDecision.Allow || Decision == ShieldDecision.ShadowWatch;

        public bool IsSoftGateNoBan =>
            Decision == ShieldDecision.GateRemediate ||
            Decision == ShieldDecision.GateDisableSpoofer ||
            Decision == ShieldDecision.GateExitVm ||
            Decision == ShieldDecision.GateExitCloudPc;

        public bool IsConfirmedBlock => Decision == ShieldDecision.BlockReIdOrBan;
    }

    internal static class NativeMethods
    {
        private const string DllName = "KRY_AntiSpoof";

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr KryAsGetVersionString();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int KryAsGetVersionPacked();

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern IntPtr KryAsDecisionName(ShieldDecision decision);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int KryAsInit(ref NativeShieldConfig cfg);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int KryAsCollectAudit(out AuditSummary summary);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl, CharSet = CharSet.Ansi)]
        internal static extern int KryAsVerifyWithServer(
            string host,
            int port,
            string accountId,
            int userConsent,
            int heartbeatSeconds,
            out ServerVerdict verdict);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int KryAsFormatAuditJson(ref AuditSummary sum, StringBuilder outBuf, int bufCap);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int KryAsScanPostBanTracers(out int foundCount, out int totalChannels);

        [DllImport(DllName, CallingConvention = CallingConvention.Cdecl)]
        internal static extern int KryAsPurgePostBanTracers();
    }

    public sealed class ShieldClient
    {
        public string Version { get; }

        public ShieldClient(
            ShieldPreset preset = ShieldPreset.Competitive,
            bool shadowObserveOnly = false,
            string tenantSalt = null,
            ShieldModuleFlags modules = ShieldModuleFlags.All,
            string tracerSandboxDir = null)
        {
            var cfg = new NativeShieldConfig
            {
                Preset = preset,
                RequireUserConsent = 1,
                TracerSandboxDir = tracerSandboxDir,
                ModuleMask = (uint)modules,
                TenantSalt = tenantSalt,
                ShadowObserveOnly = shadowObserveOnly ? 1 : 0
            };

            if (NativeMethods.KryAsInit(ref cfg) == 0)
            {
                throw new InvalidOperationException("KRY Identity Shield: KryAsInit failed.");
            }

            IntPtr vPtr = NativeMethods.KryAsGetVersionString();
            Version = vPtr != IntPtr.Zero ? Marshal.PtrToStringAnsi(vPtr) : "1.0.0";
        }

        public AuditSummary CollectLocalAudit(out string auditJson)
        {
            if (NativeMethods.KryAsCollectAudit(out AuditSummary sum) == 0)
            {
                throw new InvalidOperationException("KRY Identity Shield: KryAsCollectAudit failed.");
            }

            var sb = new StringBuilder(4096);
            int n = NativeMethods.KryAsFormatAuditJson(ref sum, sb, sb.Capacity);
            auditJson = n > 0 ? sb.ToString() : "{}";
            return sum;
        }

        public ServerVerdict VerifySession(
            string serverHost,
            int serverPort,
            string accountId,
            bool userConsent = true,
            int heartbeatSeconds = 3)
        {
            NativeMethods.KryAsVerifyWithServer(
                serverHost, serverPort, accountId,
                userConsent ? 1 : 0, heartbeatSeconds,
                out ServerVerdict verdict);
            return verdict;
        }

        public static string GetDecisionName(ShieldDecision decision)
        {
            IntPtr ptr = NativeMethods.KryAsDecisionName(decision);
            return ptr != IntPtr.Zero ? Marshal.PtrToStringAnsi(ptr) : decision.ToString();
        }
    }

    /// <summary>
    /// Ready-to-use Anti-Cheat Companion gate for Unity / EAC / BattlEye matchmaking entry.
    /// Start in Shadow-Observe mode (shadowObserveOnly = true) during pilot rollout to audit
    /// telemetry with 0% player friction before enabling enforcement.
    /// </summary>
    public static class AntiCheatCompanionGate
    {
        public static bool RunPreMatchGate(
            string serverHost,
            int serverPort,
            string accountId,
            string tenantSalt,
            bool shadowObserveOnly,
            out string userFacingMessage,
            out ServerVerdict verdict)
        {
            var client = new ShieldClient(
                preset: ShieldPreset.Competitive,
                shadowObserveOnly: shadowObserveOnly,
                tenantSalt: tenantSalt);

            verdict = client.VerifySession(serverHost, serverPort, accountId, userConsent: true, heartbeatSeconds: 3);

            switch (verdict.Decision)
            {
                case ShieldDecision.Allow:
                case ShieldDecision.ShadowWatch:
                    userFacingMessage = "Identity verified.";
                    return true;
                case ShieldDecision.GateExitVm:
                    userFacingMessage = "Virtual machines are not supported for ranked play. Please launch on bare-metal Windows.";
                    return false;
                case ShieldDecision.GateExitCloudPc:
                    userFacingMessage = "Cloud PC and remote desktop sessions are not permitted in competitive matchmaking.";
                    return false;
                case ShieldDecision.GateDisableSpoofer:
                    userFacingMessage = "Hardware spoofing or conflicting system hooks were detected. Disable the tool and relaunch (no ban issued).";
                    return false;
                case ShieldDecision.GateRemediate:
                    userFacingMessage = "A vulnerable driver or compliance issue must be resolved before entering matchmaking.";
                    return false;
                case ShieldDecision.BlockReIdOrBan:
                    userFacingMessage = "Access denied: hardware identity is linked to an active enforcement action.";
                    return false;
                default:
                    userFacingMessage = "Identity verification server unavailable.";
                    return false;
            }
        }
    }
}
