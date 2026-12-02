#pragma once
// koldnet SPEC-0005 amendment 1 (#power), phase N3: TX power and power policy, pure logic.
// No Arduino, radio, NodeDB or sleep include: tested on the host (test/test_kpower). The firmware glue
// (KPowerModule) feeds it the board's facts and the node's state, and does what it decides.
//
// dBm are at the antenna (SPEC-0005 #power-fit). The chain for a TX request: the policy ceiling, the region
// limit, then the PA gain (chip = antenna - gain), then the chip's own ranges. A value is refused here,
// before reconfigure() could assert or record a critical error (RF95 18/19, SX126x out of range).

#include "../KMgmt.h"
#include <stddef.h>
#include <stdint.h>

namespace kpower
{

using kmgmt::Writer;

// ---- TX power (settings 6, 7; section 0x2E) ----

enum Chip : uint8_t { CHIP_UNKNOWN = 0, CHIP_SX1276 = 1, CHIP_SX1262 = 2 };

struct Range {
    int8_t min;
    int8_t max;
};

/** The chip's accepted output powers at its pins. SX1276 on PA_BOOST: 2..17 and exactly 20; RadioLib rejects
 * 18 and 19 (SX1278.cpp setOutputPower). SX1262: -9..22. */
struct ChipCaps {
    Chip chip = CHIP_UNKNOWN;
    uint8_t nRanges = 0;
    Range ranges[2] = {{0, 0}, {0, 0}};
};
ChipCaps capsFor(Chip chip);

struct TxLimits {
    ChipCaps caps;
    uint8_t paGain = 0;     // dB between the chip and the antenna (TX_GAIN_LORA)
    int8_t regionLimit = 0; // dBm at the antenna (myRegion->powerLimit)
    int8_t ceiling = 7;     // dBm at the antenna (setting 7; the inventory's 7 by default, NP8)
};

struct TxVerdict {
    uint8_t result = kmgmt::RES_OK; // RES_OK, RES_REFUSED (ceiling), RES_BAD_VALUE (region, chip range)
    int8_t chipDbm = 0;
};

/** Is antennaDbm allowed, and what the chip must be set to. */
TxVerdict checkTx(int8_t antennaDbm, const TxLimits &lim);

/** Setting 6 value: dbm i8, persist u8 (0 RAM, 1 saved). */
struct TxRequest {
    int8_t dbm = 0;
    bool persist = false;
};
uint8_t decodeTx(const uint8_t *v, uint8_t n, TxRequest *out);

/** Setting 7 value: dbm i8. A ceiling above the region limit is a bad value. */
uint8_t decodeCeiling(const uint8_t *v, uint8_t n, const TxLimits &lim, int8_t *out);

struct TxState {
    int8_t inEffect = 0; // antenna dBm
    int8_t saved = 0;
    bool ramValue = false;
    int16_t radioErr = 0; // the last RadioLib status
};
/** Section 0x2E value. */
bool encodeTxSection(Writer &w, const TxState &s, const TxLimits &lim);
/** Tag 0x0F applied. when: 0 now, 1 next wake, 2 next reboot. */
bool appendApplied(Writer &w, int8_t antennaDbm, int8_t chipDbm, int16_t radioErr, uint8_t when);

// ---- external power (R6) ----

enum Ext : uint8_t { EXT_NO = 0, EXT_YES = 1, EXT_UNKNOWN = 2 };
enum ExtSource : uint8_t { SRC_NONE = 0, SRC_VBUS_GPIO = 1, SRC_PMU = 2, SRC_VOLTAGE_GUESS = 3, SRC_KOLDPOWER = 4 };

/** The voltage guess (LoRa32 V2.1, no VBUS pin): above 4200 mV reads as external power. Unreliable: a full cell
 * reads as external, and with no cell the charger holds BAT near 4.2 V (bench, 2026-12-01). 0 mV: unknown. */
Ext extFromVoltage(uint16_t batMv, uint16_t thresholdMv = 4200);

// ---- power policy (setting 8; section 0x2F) ----

enum Mode : uint8_t { ALWAYS_ON = 0, LIGHT_SLEEP = 1, DEEP_SLEEP_PERIODIC = 2, OFF_UNTIL_RESET = 3 };
enum Trigger : uint8_t { TRIGGER_NOW = 0, TRIGGER_ON_BATTERY = 1 };

struct Policy {
    Mode mode = ALWAYS_ON;
    Trigger trigger = TRIGGER_NOW;
    bool persist = false;
    uint32_t sleepS = 300;
    uint16_t wakeS = 30;
    uint16_t graceS = 60;
    bool ext0 = false;
};

constexpr uint8_t POLICY_LEN = 12;
constexpr uint32_t MIN_DEEP_SLEEP_S = 300;
constexpr uint16_t MIN_WAKE_S = 10, MAX_WAKE_S = 300, MAX_GRACE_S = 3600;

/** What the node can do, for refusals that depend on the board or the path. */
struct PolicyContext {
    bool fromMesh = true;     // off_until_reset is not offered over the mesh in v1 (NP2): RESULT 11
    bool wifiOn = false;      // a sleep policy is refused with Wi-Fi on (D, E): RESULT 11
    bool ext0Supported = false; // DIO0 on an RTC GPIO and built in: else ext0=1 is RESULT 12
};

/** Decode and check setting 8. RES_BAD_VALUE for shape and limits, RES_REFUSED for policy, RES_UNSUPPORTED. */
uint8_t decodePolicy(const uint8_t *v, uint8_t n, const PolicyContext &ctx, Policy *out);

// Holds (section 0x2F bit order)
enum Hold : uint8_t {
    HOLD_OTA = 1 << 0,
    HOLD_PENDING_VERIFY = 1 << 1,
    HOLD_SERIAL = 1 << 2,
    HOLD_WIFI = 1 << 3,
    HOLD_KMODE = 1 << 4,
    HOLD_GRACE = 1 << 5,
};

enum FsmState : uint8_t { AWAKE = 0, GRACE = 1, IN_LIGHT_SLEEP = 2, DEEP_CYCLE = 3 };

/** What the glue must do after a step. */
enum Do : uint8_t {
    DO_NOTHING = 0,
    DO_LIGHT_ON,   // turn the stock light sleep on (RAM overlay: is_power_saving, ls_secs, min_wake_secs)
    DO_LIGHT_OFF,  // turn it off again
    DO_DEEP_SLEEP, // doDeepSleep(sleepMs), arming ext0 when the policy says so
    DO_SHUTDOWN,   // Power::shutdown(): deep sleep with no timer
};

// Event codes (EVENT, amendment 1)
constexpr uint8_t EV_POLICY_ENTERED = 16, EV_EXT_LOST = 17, EV_EXT_RETURNED = 18, EV_TX_CHANGED = 19;

struct Step {
    Do act = DO_NOTHING;
    uint32_t sleepMs = 0;
    uint8_t event = 0; // 0 none, else one of EV_*
    uint8_t eventDetail = 0;
};

/** The policy state machine. tick() is called by the glue about once a second, and on any change of policy,
 * external power or holds. Holds other than grace come from the glue; this machine adds HOLD_GRACE itself.
 * While any hold is set it asks for no sleep (it never relies on the stock preflightSleep veto). */
class Fsm
{
  public:
    /** A new policy (setting 8 or ACTION 6). Leaves any light sleep it had asked for. */
    Step setPolicy(const Policy &p, uint32_t nowMs);
    /** After a periodic deep-sleep wake: the awake window starts now (the beacon is the glue's job). */
    void woke(uint32_t nowMs, uint32_t wakes);
    Step tick(uint32_t nowMs, Ext ext, uint8_t holds);

    FsmState state() const { return st; }
    const Policy &policy() const { return pol; }
    uint8_t holds() const { return lastHolds; }
    /** Seconds to the next planned change (end of grace or of the awake window); 0 when none. */
    uint32_t nextS(uint32_t nowMs) const;
    uint32_t wakes = 0;

  private:
    bool wantsSleep(Ext ext) const;
    Policy pol;
    FsmState st = AWAKE;
    bool lightOn = false;
    bool graceRunning = false;
    uint32_t graceStart = 0;
    bool windowRunning = false;
    uint32_t windowStart = 0;
    Ext lastExt = EXT_UNKNOWN;
    uint8_t lastHolds = 0;
};

struct PowerStatus {
    FsmState fsm = AWAKE;
    Policy policy;
    Ext ext = EXT_UNKNOWN;
    ExtSource source = SRC_NONE;
    uint8_t wakeCause = 0; // esp_sleep_wakeup_cause_t
    uint8_t holds = 0;
    uint32_t nextS = 0;
    uint8_t ext0 = 0; // 0 unsupported, 1 off, 2 armed
    uint32_t wakes = 0;
};
/** Section 0x2F value (27 bytes). */
bool encodePowerSection(Writer &w, const PowerStatus &s);

// ---- fan (SPEC-0005 amendment 2, DRAFT) ----

enum FanMode : uint8_t { FAN_OFF = 0, FAN_ON = 1, FAN_AUTO = 2 };

struct FanConfig {
    FanMode mode = FAN_AUTO;
    int8_t thresholdDbm = 20; // auto: a transmission at or above this (antenna dBm) runs the fan
    uint16_t holdS = 30;      // auto: the fan keeps running this long after such a transmission
};

/** Setting 9 value: mode u8, persist u8, threshold i8, hold_s u16 (5 bytes). Only the mode persists, as the stock
 * lora.pa_fan_disabled (off = true, auto = false); "on" cannot be saved (RESULT 12). hold_s at most 3600. */
struct FanRequest {
    FanConfig cfg;
    bool persist = false;
};
uint8_t decodeFan(const uint8_t *v, uint8_t n, FanRequest *out);

/** The fan's state from the mode, the radio and the clock. Auto: off in light sleep, on while a transmission at or
 * above the threshold is on the air, then for holdS after the last one. */
class FanPolicy
{
  public:
    void configure(const FanConfig &c) { cfg = c; }
    const FanConfig &config() const { return cfg; }
    bool tick(uint32_t nowMs, bool sending, int8_t txDbm, bool sleeping);
    bool isOn() const { return on; }

  private:
    FanConfig cfg;
    bool on = false;
    bool hadTx = false;
    uint32_t lastTxMs = 0;
};

/** Section 0x30 value (6 bytes): mode u8, on u8, threshold i8, hold_s u16, saved_mode u8 (0 off, 2 auto). */
bool encodeFanSection(Writer &w, const FanConfig &c, bool on, FanMode saved);

} // namespace kpower
