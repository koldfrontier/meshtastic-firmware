#include "KPower.h"

#include <string.h>

namespace kpower
{

ChipCaps capsFor(Chip chip)
{
    ChipCaps c;
    c.chip = chip;
    if (chip == CHIP_SX1276) {
        c.nRanges = 2;
        c.ranges[0] = {2, 17};
        c.ranges[1] = {20, 20};
    } else if (chip == CHIP_SX1262) {
        c.nRanges = 1;
        c.ranges[0] = {-9, 22};
    }
    return c;
}

static bool inRanges(int8_t dbm, const ChipCaps &c)
{
    for (uint8_t i = 0; i < c.nRanges; i++)
        if (dbm >= c.ranges[i].min && dbm <= c.ranges[i].max)
            return true;
    return false;
}

TxVerdict checkTx(int8_t antennaDbm, const TxLimits &lim)
{
    TxVerdict v;
    int chip = (int)antennaDbm - (int)lim.paGain;
    v.chipDbm = (int8_t)chip;
    if (antennaDbm > lim.ceiling)
        v.result = kmgmt::RES_REFUSED; // policy: raising the ceiling is a separate, confirm-first step
    else if (antennaDbm > lim.regionLimit)
        v.result = kmgmt::RES_BAD_VALUE;
    else if (lim.caps.nRanges == 0 || chip < -128 || chip > 127 || !inRanges((int8_t)chip, lim.caps))
        v.result = kmgmt::RES_BAD_VALUE;
    return v;
}

uint8_t decodeTx(const uint8_t *v, uint8_t n, TxRequest *out)
{
    if (n != 2 || v[1] > 1)
        return kmgmt::RES_BAD_VALUE;
    out->dbm = (int8_t)v[0];
    out->persist = v[1] == 1;
    return kmgmt::RES_OK;
}

uint8_t decodeCeiling(const uint8_t *v, uint8_t n, const TxLimits &lim, int8_t *out)
{
    if (n != 1)
        return kmgmt::RES_BAD_VALUE;
    int8_t d = (int8_t)v[0];
    if (d > lim.regionLimit)
        return kmgmt::RES_BAD_VALUE;
    *out = d;
    return kmgmt::RES_OK;
}

bool encodeTxSection(Writer &w, const TxState &s, const TxLimits &lim)
{
    bool ok = w.put8((uint8_t)s.inEffect) && w.put8((uint8_t)s.saved) && w.put8((uint8_t)lim.ceiling) &&
              w.put8((uint8_t)lim.regionLimit) && w.put8(lim.paGain) && w.put8((uint8_t)lim.caps.chip) &&
              w.put8(s.ramValue ? 1 : 0) && w.put16((uint16_t)s.radioErr) && w.put8(lim.caps.nRanges);
    for (uint8_t i = 0; ok && i < lim.caps.nRanges; i++)
        ok = w.put8((uint8_t)lim.caps.ranges[i].min) && w.put8((uint8_t)lim.caps.ranges[i].max);
    return ok;
}

bool appendApplied(Writer &w, int8_t antennaDbm, int8_t chipDbm, int16_t radioErr, uint8_t when)
{
    return w.open(kmgmt::TAG_APPLIED) && w.put8((uint8_t)antennaDbm) && w.put8((uint8_t)chipDbm) &&
           w.put16((uint16_t)radioErr) && w.put8(when) && w.close();
}

Ext extFromVoltage(uint16_t batMv, uint16_t thresholdMv)
{
    if (batMv == 0)
        return EXT_UNKNOWN;
    return batMv > thresholdMv ? EXT_YES : EXT_NO;
}

static uint32_t rd32(const uint8_t *p)
{
    return (uint32_t)p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 | (uint32_t)p[3] << 24; // little-endian, as Writer
}
static uint16_t rd16(const uint8_t *p)
{
    return (uint16_t)(p[0] | p[1] << 8);
}

uint8_t decodePolicy(const uint8_t *v, uint8_t n, const PolicyContext &ctx, Policy *out)
{
    if (n != POLICY_LEN)
        return kmgmt::RES_BAD_VALUE;
    Policy p;
    if (v[0] > OFF_UNTIL_RESET || v[1] > TRIGGER_ON_BATTERY || v[2] > 1 || v[11] > 1)
        return kmgmt::RES_BAD_VALUE;
    p.mode = (Mode)v[0];
    p.trigger = (Trigger)v[1];
    p.persist = v[2] == 1;
    p.sleepS = rd32(v + 3);
    p.wakeS = rd16(v + 7);
    p.graceS = rd16(v + 9);
    p.ext0 = v[11] == 1;
    if (p.wakeS < MIN_WAKE_S || p.wakeS > MAX_WAKE_S || p.graceS > MAX_GRACE_S)
        return kmgmt::RES_BAD_VALUE;
    if (p.mode == DEEP_SLEEP_PERIODIC && p.sleepS < MIN_DEEP_SLEEP_S)
        return kmgmt::RES_BAD_VALUE;
    if (p.mode == LIGHT_SLEEP && p.sleepS == 0)
        return kmgmt::RES_BAD_VALUE; // ls_secs 0 means "the default" in stock: name it explicitly
    if (p.mode != ALWAYS_ON && ctx.wifiOn)
        return kmgmt::RES_REFUSED;
    if (p.mode == OFF_UNTIL_RESET && ctx.fromMesh)
        return kmgmt::RES_REFUSED; // NP2
    if (p.ext0 && !ctx.ext0Supported)
        return kmgmt::RES_UNSUPPORTED;
    *out = p;
    return kmgmt::RES_OK;
}

// ---- the policy state machine ----

bool Fsm::wantsSleep(Ext ext) const
{
    if (pol.mode == ALWAYS_ON)
        return false;
    return pol.trigger == TRIGGER_NOW || ext == EXT_NO;
}

Step Fsm::setPolicy(const Policy &p, uint32_t nowMs)
{
    (void)nowMs;
    Step s;
    pol = p;
    graceRunning = false;
    windowRunning = false;
    if (lightOn) {
        lightOn = false;
        s.act = DO_LIGHT_OFF;
    }
    st = AWAKE;
    return s;
}

void Fsm::woke(uint32_t nowMs, uint32_t wakeCount)
{
    wakes = wakeCount;
    windowRunning = true;
    windowStart = nowMs;
    st = DEEP_CYCLE;
}

uint32_t Fsm::nextS(uint32_t nowMs) const
{
    uint32_t endMs = 0;
    if (st == GRACE && graceRunning)
        endMs = graceStart + (uint32_t)pol.graceS * 1000;
    else if (windowRunning)
        endMs = windowStart + (uint32_t)pol.wakeS * 1000;
    else
        return 0;
    return endMs > nowMs ? (endMs - nowMs + 999) / 1000 : 0;
}

Step Fsm::tick(uint32_t nowMs, Ext ext, uint8_t holds)
{
    Step s;
    // External power changes are reported first, one event per step; acting waits for the next tick.
    if (ext != lastExt && lastExt != EXT_UNKNOWN && ext != EXT_UNKNOWN) {
        s.event = ext == EXT_NO ? EV_EXT_LOST : EV_EXT_RETURNED;
        lastExt = ext;
        lastHolds = holds & ~HOLD_GRACE;
        return s;
    }
    lastExt = ext;
    uint8_t h = holds & ~HOLD_GRACE;

    if (!wantsSleep(ext)) {
        graceRunning = false;
        windowRunning = false;
        if (lightOn) {
            lightOn = false;
            s.act = DO_LIGHT_OFF;
        }
        st = AWAKE;
        lastHolds = h;
        return s;
    }

    if (pol.trigger == TRIGGER_ON_BATTERY && st != DEEP_CYCLE && st != IN_LIGHT_SLEEP) {
        if (!graceRunning) {
            graceRunning = true;
            graceStart = nowMs;
        }
        if (nowMs - graceStart < (uint32_t)pol.graceS * 1000) {
            st = GRACE;
            lastHolds = h | HOLD_GRACE;
            return s;
        }
    }

    if (h) { // held: no sleep, and leave light sleep while held
        if (lightOn) {
            lightOn = false;
            s.act = DO_LIGHT_OFF;
        }
        if (st != DEEP_CYCLE)
            st = AWAKE;
        lastHolds = h;
        return s;
    }
    lastHolds = 0;

    switch (pol.mode) {
    case LIGHT_SLEEP:
        if (!lightOn) {
            lightOn = true;
            st = IN_LIGHT_SLEEP;
            s.act = DO_LIGHT_ON;
            s.event = EV_POLICY_ENTERED;
            s.eventDetail = LIGHT_SLEEP;
        }
        break;
    case DEEP_SLEEP_PERIODIC:
    case OFF_UNTIL_RESET:
        if (!windowRunning) {
            // entering: keep an awake window first, so the SET's RESULT and the event go out before sleep
            windowRunning = true;
            windowStart = nowMs;
            st = DEEP_CYCLE;
            s.event = EV_POLICY_ENTERED;
            s.eventDetail = (uint8_t)pol.mode;
        } else if (nowMs - windowStart >= (uint32_t)pol.wakeS * 1000) {
            windowRunning = false;
            if (pol.mode == OFF_UNTIL_RESET) {
                s.act = DO_SHUTDOWN;
            } else {
                s.act = DO_DEEP_SLEEP;
                s.sleepMs = pol.sleepS * 1000;
            }
        }
        break;
    default:
        break;
    }
    return s;
}

bool encodePowerSection(Writer &w, const PowerStatus &s)
{
    return w.put8(s.fsm) && w.put8(s.policy.mode) && w.put8(s.policy.trigger) && w.put8(s.policy.persist ? 1 : 0) &&
           w.put32(s.policy.sleepS) && w.put16(s.policy.wakeS) && w.put16(s.policy.graceS) && w.put8(s.ext) &&
           w.put8(s.source) && w.put8(s.wakeCause) && w.put8(s.holds) && w.put32(s.nextS) && w.put8(s.ext0) &&
           w.put32(s.wakes);
}

uint8_t decodeFan(const uint8_t *v, uint8_t n, FanRequest *out)
{
    if (n != 5 || v[0] > FAN_AUTO || v[1] > 1)
        return kmgmt::RES_BAD_VALUE;
    uint16_t hold = (uint16_t)(v[3] | v[4] << 8);
    if (hold > 3600)
        return kmgmt::RES_BAD_VALUE;
    if (v[1] == 1 && v[0] == FAN_ON)
        return kmgmt::RES_UNSUPPORTED; // the stock flag holds off or auto only
    out->cfg.mode = (FanMode)v[0];
    out->persist = v[1] == 1;
    out->cfg.thresholdDbm = (int8_t)v[2];
    out->cfg.holdS = hold;
    return kmgmt::RES_OK;
}

bool FanPolicy::tick(uint32_t nowMs, bool sending, int8_t txDbm, bool sleeping)
{
    switch (cfg.mode) {
    case FAN_OFF:
        on = false;
        break;
    case FAN_ON:
        on = true;
        break;
    default:
        if (sending && txDbm >= cfg.thresholdDbm) {
            hadTx = true;
            lastTxMs = nowMs;
        }
        on = !sleeping && hadTx && ((sending && txDbm >= cfg.thresholdDbm) || nowMs - lastTxMs < (uint32_t)cfg.holdS * 1000u);
        break;
    }
    return on;
}

bool encodeFanSection(Writer &w, const FanConfig &c, bool on, FanMode saved)
{
    return w.put8(c.mode) && w.put8(on ? 1 : 0) && w.put8((uint8_t)c.thresholdDbm) && w.put16(c.holdS) && w.put8(saved);
}

} // namespace kpower
