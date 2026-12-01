#pragma once
// koldnet SPEC-0005 amendment 1 (#power), phase N3a: TX power over port 334. The firmware glue around the pure
// kpower logic (mesh/koldnet/kpower/KPower.h): it registers setting 6 (tx power), setting 7 (ceiling), ACTION 6
// (drop the RAM overrides) and section 0x2E with kmgmtRegistry(), and applies a value through the config RAM
// overlay and the radio's configChanged path (no flash write for a RAM value). N3b (policy, light sleep) and N3c
// (deep sleep, beacon) come later; setting 8 and section 0x2F are not registered yet, so they answer "unknown".
#include "mesh/koldnet/kpower/KPower.h"

#if !MESHTASTIC_EXCLUDE_KMGMT

class KPowerModule
{
  public:
    KPowerModule();

    /** The chip, gain, region limit and ceiling as they are now. */
    kpower::TxLimits limits() const;
    kpower::TxState txState() const;

    int8_t ceiling = 7; // dBm at the antenna (NP8: the inventory's 7). RAM only for now: see TASK-20261130-07.

  private:
    static uint8_t txCheck(const uint8_t *v, uint8_t n, void *ctx);
    static uint8_t txApply(const uint8_t *v, uint8_t n, kmgmt::Writer &result, void *ctx);
    static uint8_t ceilingCheck(const uint8_t *v, uint8_t n, void *ctx);
    static uint8_t ceilingApply(const uint8_t *v, uint8_t n, kmgmt::Writer &result, void *ctx);
    static uint8_t dropRam(uint16_t arg, bool hasArg, kmgmt::Writer &result, void *ctx);
    static bool txSection(kmgmt::Writer &w, void *ctx);
};

extern KPowerModule *kpowerModule;

#endif
