#pragma once
#include "../include/kry_protocol.hpp"

namespace kry::abyss_detail {

void CollectDisplayColorimetryAndRationalTiming(AntiSpooferReport& rep);
void CollectBluetoothAndPcieSubsysGenealogy(AntiSpooferReport& rep);
void CollectMultiDriveStorageGeometry(AntiSpooferReport& rep);
void CollectDhcpv6DuidAndNetGraveyard(AntiSpooferReport& rep);
void CollectOsArchaeologyAnd7WayChronology(AntiSpooferReport& rep, const AttestationStatus& att);

} // namespace kry::abyss_detail
