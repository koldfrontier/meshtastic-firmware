// koldnet: low-battery sleep with a timer wake, pure logic (TASK-20261202-01). See KLowBatt.h.
#include "KLowBatt.h"

namespace kpower
{

uint32_t lowBattSleepMs(uint32_t wakeS)
{
    if (wakeS == 0)
        wakeS = LOWBATT_WAKE_S_DEFAULT;
    if (wakeS < LOWBATT_WAKE_S_MIN)
        wakeS = LOWBATT_WAKE_S_MIN;
    if (wakeS > LOWBATT_WAKE_S_MAX)
        wakeS = LOWBATT_WAKE_S_MAX;
    return wakeS * 1000UL;
}

uint16_t lowBattResumeMv(uint16_t lowMv)
{
    uint32_t r = (uint32_t)lowMv + lowMv / 10;
    return r > 0xFFFF ? 0xFFFF : (uint16_t)r;
}

WakeDecision lowBattWake(bool timerWake, bool sleptLowBatt, bool extPower, int32_t batMv, const LowBattBands &b)
{
    WakeDecision d;
    if (!timerWake || !sleptLowBatt) {
        d.why = WHY_NOT_OURS;
    } else if (extPower) {
        d.why = WHY_EXT_POWER;
    } else if (batMv < 0) {
        d.why = WHY_UNKNOWN;
    } else if (batMv < b.elsewhereMv) {
        d.why = WHY_ELSEWHERE;
    } else if (batMv < b.resumeMv) {
        d.verdict = WAKE_SLEEP_AGAIN;
        d.why = WHY_STILL_LOW;
    } else {
        d.why = WHY_RECOVERED;
    }
    return d;
}

} // namespace kpower
