#pragma once
// koldnet: the low-battery deep sleep wakes on a timer and resumes when the pack has recovered (TASK-20261202-01).
// Pure logic, no Arduino or ESP-IDF include: tested on the host (test/test_klowbatt). The glue is in sleep.cpp
// (koldnetLowBatt*) and PowerFSM.cpp (lowBattSDSEnter).
//
// Stock Meshtastic enters the low-battery deep sleep with config.power.sds_secs, "forever" by default, so a node
// whose pack dipped under the OCV minimum once stays down until a power cycle or a button (T-Beam 1W B,
// TASK-20261201-01). Here the sleep has a finite period; on each timer wake the glue reads the pack before the radio,
// GPS or screen start, and either goes straight back to sleep or boots normally.

#include <stdint.h>

namespace kpower
{

// The period of the low-battery sleep, seconds. 15 min: a wake costs about 1 s at ~100 mA (~0.03 mAh), small next to
// the sleep floor over the period, and a recovered node is back within 15 min.
constexpr uint32_t LOWBATT_WAKE_S_DEFAULT = 15 * 60;
constexpr uint32_t LOWBATT_WAKE_S_MIN = 60;
constexpr uint32_t LOWBATT_WAKE_S_MAX = 24 * 3600;

/** The low-battery sleep in ms, never "forever": wakeS clamped to [MIN, MAX]; 0 means the default. */
uint32_t lowBattSleepMs(uint32_t wakeS);

/** The resume level for a low level (the variant's OCV minimum, whole pack): 10 % above it. The wake reading is taken
 * at the sleep load (~22 mA on B) and the pack sags under the running load (~110 mA); a resume level just above the
 * trip point would boot, sag, and sleep again after the stock 10 polls. 6000 -> 6600 mV (2S), 3100 -> 3410 mV (1S). */
uint16_t lowBattResumeMv(uint16_t lowMv);

/** Below this the board cannot run from its pack (B browned out between 3.7 and 3.4 V at the battery input), so a
 * board that is running and reads less is powered from elsewhere: USB, which does not reach VBAT on the T-Beam 1W. */
constexpr uint16_t LOWBATT_ELSEWHERE_MV = 3000;

struct LowBattBands {
    uint16_t resumeMv = 0;
    uint16_t elsewhereMv = LOWBATT_ELSEWHERE_MV;
};

enum WakeVerdict : uint8_t {
    WAKE_RUN = 0,         // boot normally (and forget the low-battery sleep)
    WAKE_SLEEP_AGAIN = 1, // still low: back to the low-battery sleep before anything else starts
};

enum WakeWhy : uint8_t {
    WHY_NOT_OURS = 0,  // not a timer wake from the low-battery sleep: a reset, a button, a power cycle, another timer
    WHY_EXT_POWER = 1, // external power seen
    WHY_UNKNOWN = 2,   // no reading
    WHY_ELSEWHERE = 3, // the reading is below what the board can run on: powered from elsewhere
    WHY_STILL_LOW = 4, // between that and the resume level, stock "no battery" (under 5.5 V on B) included
    WHY_RECOVERED = 5, // at or above the resume level
};

struct WakeDecision {
    WakeVerdict verdict = WAKE_RUN;
    WakeWhy why = WHY_NOT_OURS;
};

/** On boot, before the radio starts. timerWake: the wake cause is the RTC timer. sleptLowBatt: the RTC flag the
 * low-battery sleep set. batMv: the raw pack reading (negative = none), not the stock "has battery" verdict. */
WakeDecision lowBattWake(bool timerWake, bool sleptLowBatt, bool extPower, int32_t batMv, const LowBattBands &b);

/** The RTC word that marks a low-battery sleep (any other value: not ours, e.g. after a power-on reset). */
constexpr uint32_t LOWBATT_MAGIC = 0x4B4C4257; // "KLBW"

} // namespace kpower
