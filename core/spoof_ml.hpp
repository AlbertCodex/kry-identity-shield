#pragma once
#include <algorithm>
#include <array>
#include <cmath>
#include <iomanip>
#include <sstream>
#include <string>
#include <utility>
#include <vector>

namespace kry {

struct SpoofMlFeatures {
    // Static / Boot / Environment domain (0..1)
    double tpmResetOrUnpinned   = 0.0; // 1.0 = fresh TPM reset, 0.35 = EKCert CA not pinned
    double bootOrAcpiLeak       = 0.0; // ACPI/SysInfo/Mount/LAA/LowEntropy split
    double cleanerOrTimeline    = 0.0; // Cleaner wipe or OS timeline mismatch
    double byovdOrKernelTrace   = 0.0; // Loaded vulnerable/spoofer driver
    double fuzzySiliconEcho     = 0.0; // 0.0..1.0 normalized fuzzy hardware graph score

    // Real-time In-Match Runtime Differential domain (0..1)
    double midMatchDriverLoaded = 0.0; // New kernel driver appeared after session start
    double midMatchHwOrWmiDrift = 0.0; // BIOS/WMI/Disk identity mutated mid-match
    double midMatchMacOrArpShift= 0.0; // MAC or LAN/ARP gateway mutated mid-match
    double midMatchUsbHotplug   = 0.0; // Physical USB/HID device count jumped mid-match
    double midMatchClockOrExec  = 0.0; // QPC vs Precise clock drift or private RX/RWX jump
};

struct SpoofMlResult {
    double      instantProb = 0.0;
    double      rollingEmaProb = 0.0;
    double      rawLogit = 0.0;
    std::string band = "ML_CLEAN_ALLOW"; // ML_CLEAN_ALLOW | ML_SHADOW_WATCH | ML_KICK_SPOOFER
    std::string topFactors;
};

class SpoofMlScorer {
public:
    void Reset() { emaProb_ = 0.05; hasInit_ = false; }

    SpoofMlResult Evaluate(const SpoofMlFeatures& f) {
        // Calibrated logistic regression + pairwise cross-feature interactions ("correlate X with Y").
        // Single benign events (e.g., plugging USB mouse = 0.55 on bias -3.45 -> p=0.05) NEVER spike!
        // Multi-signal correlated leaks (e.g., Driver load + MAC/HW drift) push logit > +1.5 (p >= 0.82).
        constexpr double kBias = -3.45;

        struct Term {
            const char* name;
            double      contrib;
        };

        // Pairwise non-linear correlation terms
        double iMidDrv_x_Hw     = f.midMatchDriverLoaded * (std::max)(f.midMatchHwOrWmiDrift, f.midMatchMacOrArpShift);
        double iReset_x_Clean   = f.tpmResetOrUnpinned * (std::max)(f.cleanerOrTimeline, f.bootOrAcpiLeak);
        double iMidClock_x_Drv  = f.midMatchClockOrExec * (std::max)(f.midMatchDriverLoaded, f.midMatchHwOrWmiDrift);
        double iFuzzy_x_Mid     = f.fuzzySiliconEcho * (std::max)({f.midMatchDriverLoaded, f.midMatchHwOrWmiDrift, f.midMatchMacOrArpShift, f.tpmResetOrUnpinned});

        std::array<Term, 14> terms{{
            { "TPM_Reset_NoPin",      1.05 * f.tpmResetOrUnpinned },
            { "Boot_ACPI_Leak",       1.65 * f.bootOrAcpiLeak },
            { "Cleaner_Timeline",     1.30 * f.cleanerOrTimeline },
            { "BYOVD_KrnTrace",       1.95 * f.byovdOrKernelTrace },
            { "Fuzzy_Silicon_Echo",   1.40 * f.fuzzySiliconEcho },
            { "Mid_Driver_Load",      1.45 * f.midMatchDriverLoaded },
            { "Mid_HW_WMI_Drift",     2.05 * f.midMatchHwOrWmiDrift },
            { "Mid_MAC_ARP_Shift",    1.85 * f.midMatchMacOrArpShift },
            { "Mid_USB_Hotplug",      0.55 * f.midMatchUsbHotplug },
            { "Mid_Clock_Exec",       1.25 * f.midMatchClockOrExec },
            { "Pair_MidDrv_x_HwShift",2.60 * iMidDrv_x_Hw },
            { "Pair_Reset_x_Cleaner", 1.75 * iReset_x_Clean },
            { "Pair_Clock_x_Driver",  1.55 * iMidClock_x_Drv },
            { "Pair_Fuzzy_x_Drift",   1.90 * iFuzzy_x_Mid }
        }};

        double z = kBias;
        std::vector<std::pair<double, std::string>> active;
        for (const auto& t : terms) {
            z += t.contrib;
            if (t.contrib >= 0.35) active.push_back({ t.contrib, t.name });
        }

        double pInst = 1.0 / (1.0 + std::exp(-z));
        if (!hasInit_) {
            emaProb_ = pInst;
            hasInit_ = true;
        } else {
            // Fast upward adaptation for acute spikes, smoother decay
            double alpha = (pInst > emaProb_) ? 0.68 : 0.35;
            emaProb_ = alpha * pInst + (1.0 - alpha) * emaProb_;
        }

        std::sort(active.begin(), active.end(), [](const auto& a, const auto& b) { return a.first > b.first; });
        std::ostringstream top;
        if (active.empty()) {
            top << "BaselineClean";
        } else {
            for (size_t i = 0; i < (std::min<size_t>)(3, active.size()); ++i) {
                if (i) top << "+";
                top << active[i].second << "(+" << std::fixed << std::setprecision(2) << active[i].first << ")";
            }
        }

        SpoofMlResult res;
        res.instantProb    = pInst;
        res.rollingEmaProb = emaProb_;
        res.rawLogit       = z;
        res.topFactors     = top.str();

        double eff = (std::max)(pInst, emaProb_);
        if (eff >= 0.72)      res.band = "ML_KICK_SPOOFER";
        else if (eff >= 0.45) res.band = "ML_SHADOW_WATCH";
        else                  res.band = "ML_CLEAN_ALLOW";
        return res;
    }

private:
    double emaProb_ = 0.05;
    bool   hasInit_ = false;
};

} // namespace kry
