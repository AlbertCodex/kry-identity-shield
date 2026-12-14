#pragma once
#include "../include/kry_protocol.hpp"
#include <vector>

namespace kry {

// Anti-Spoofing 6.5 — Dedicated Guest VM Classifier + "Scorched-OS" Tier-0 Persistence Layer
// 1) Classifies real Guest VMs (VMware, VirtualBox, QEMU/KVM, Hyper-V Guest, Parallels, Xen,
//    Cloud VPS, Stealth GPU-Passthrough KVM) separately from spoofers -> VERDICT GATE_EXIT_VM,
//    with explicit Zero-FP protection for bare-metal Windows 11 VBS/HVCI/WSL2 Root Partition hosts.
// 2) Collects 5 independent read-only immutable OS-Birth DNA anchors (Machine SID prefix,
//    100ns core directory FILETIMEs, deep scattered OS GUIDs, CBS/WinSxS/WMI birth, MachineKeys/ProfileList)
//    so even a Tier-0 UEFI/Bootkit spoofer is forced to perform a full clean Windows reinstall.
void CollectVmAndOsPersistenceV65(AntiSpooferReport& rep,
                                  const AttestationStatus& att,
                                  const std::vector<DeviceNode>& devices);

} // namespace kry
