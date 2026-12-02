// koldnet SPEC-0005 amendment 1, phase N3 (kpower): the TX validator, setting decoders, the policy state machine
// and the two sections, on the host. Acceptance 11 (validator) and 15 (FSM transitions).
#include "TestUtil.h"
#include "configuration.h" // Arduino.h: setup() and loop() with C linkage
#include "mesh/koldnet/kpower/KPower.h"
#include <string.h>
#include <unity.h>

using namespace kpower;
using kmgmt::RES_BAD_VALUE;
using kmgmt::RES_OK;
using kmgmt::RES_REFUSED;
using kmgmt::RES_UNSUPPORTED;

void setUp(void) {}
void tearDown(void) {}

static TxLimits lora32(int8_t ceiling = 7)
{
    TxLimits l;
    l.caps = capsFor(CHIP_SX1276);
    l.paGain = 0;
    l.regionLimit = 30; // US
    l.ceiling = ceiling;
    return l;
}

static TxLimits tbeam1w(int8_t ceiling = 7)
{
    TxLimits l;
    l.caps = capsFor(CHIP_SX1262);
    l.paGain = 10; // TX_GAIN_LORA on t-beam-1w
    l.regionLimit = 30;
    l.ceiling = ceiling;
    return l;
}

// ---- acceptance 11: the validator ----

static void test_sx1276_refuses_18_and_19_and_takes_the_rest()
{
    TxLimits l = lora32(30);
    for (int d = -10; d <= 25; d++) {
        TxVerdict v = checkTx((int8_t)d, l);
        bool ok = (d >= 2 && d <= 17) || d == 20;
        TEST_ASSERT_EQUAL_MESSAGE(ok ? RES_OK : RES_BAD_VALUE, v.result, "SX1276 range");
        if (ok)
            TEST_ASSERT_EQUAL_INT8(d, v.chipDbm);
    }
}

static void test_the_ceiling_refuses_by_policy()
{
    TxLimits l = lora32(7);
    TEST_ASSERT_EQUAL(RES_OK, checkTx(7, l).result);
    TEST_ASSERT_EQUAL(RES_REFUSED, checkTx(8, l).result);
    TEST_ASSERT_EQUAL(RES_REFUSED, checkTx(20, l).result);
}

static void test_the_region_limit_is_a_bad_value()
{
    TxLimits l = lora32(30);
    l.regionLimit = 14; // e.g. a 14 dBm region
    TEST_ASSERT_EQUAL(RES_OK, checkTx(14, l).result);
    TEST_ASSERT_EQUAL(RES_BAD_VALUE, checkTx(17, l).result);
}

static void test_pa_gain_moves_the_chip_value_and_its_range()
{
    TxLimits l = tbeam1w(30);
    TxVerdict v = checkTx(7, l);
    TEST_ASSERT_EQUAL(RES_OK, v.result);
    TEST_ASSERT_EQUAL_INT8(-3, v.chipDbm); // antenna 7 = chip -3 + 10
    TEST_ASSERT_EQUAL(RES_OK, checkTx(30, l).result); // chip 20 <= 22
    TEST_ASSERT_EQUAL(RES_BAD_VALUE, checkTx(0, l).result); // chip -10 < -9
}

static void test_an_unknown_chip_refuses_everything()
{
    TxLimits l = lora32(30);
    l.caps = capsFor(CHIP_UNKNOWN);
    TEST_ASSERT_EQUAL(RES_BAD_VALUE, checkTx(5, l).result);
}

// ---- settings 6 and 7 ----

static void test_decode_tx_and_ceiling()
{
    TxRequest r;
    uint8_t ram[] = {(uint8_t)(int8_t)2, 0}, saved[] = {7, 1}, bad[] = {7, 2};
    TEST_ASSERT_EQUAL(RES_OK, decodeTx(ram, 2, &r));
    TEST_ASSERT_EQUAL_INT8(2, r.dbm);
    TEST_ASSERT_FALSE(r.persist);
    TEST_ASSERT_EQUAL(RES_OK, decodeTx(saved, 2, &r));
    TEST_ASSERT_TRUE(r.persist);
    TEST_ASSERT_EQUAL(RES_BAD_VALUE, decodeTx(bad, 2, &r));
    TEST_ASSERT_EQUAL(RES_BAD_VALUE, decodeTx(saved, 1, &r));
    uint8_t neg[] = {(uint8_t)(int8_t)-4, 0};
    TEST_ASSERT_EQUAL(RES_OK, decodeTx(neg, 2, &r));
    TEST_ASSERT_EQUAL_INT8(-4, r.dbm);

    int8_t c = 0;
    uint8_t c10[] = {10}, c31[] = {31};
    TEST_ASSERT_EQUAL(RES_OK, decodeCeiling(c10, 1, lora32(), &c));
    TEST_ASSERT_EQUAL_INT8(10, c);
    TEST_ASSERT_EQUAL(RES_BAD_VALUE, decodeCeiling(c31, 1, lora32(), &c));
}

// ---- setting 8 ----

static void put16le(uint8_t *p, uint16_t v)
{
    p[0] = (uint8_t)v;
    p[1] = (uint8_t)(v >> 8);
}
static void put32le(uint8_t *p, uint32_t v)
{
    put16le(p, (uint16_t)v);
    put16le(p + 2, (uint16_t)(v >> 16));
}
static void policyBytes(uint8_t *v, uint8_t mode, uint8_t trigger, uint32_t sleepS, uint16_t wakeS, uint16_t graceS,
                        uint8_t ext0 = 0, uint8_t persist = 0)
{
    v[0] = mode;
    v[1] = trigger;
    v[2] = persist;
    put32le(v + 3, sleepS);
    put16le(v + 7, wakeS);
    put16le(v + 9, graceS);
    v[11] = ext0;
}

static void test_decode_policy_limits_and_refusals()
{
    PolicyContext ctx; // from the mesh, no Wi-Fi, no ext0
    Policy p;
    uint8_t v[POLICY_LEN];

    policyBytes(v, DEEP_SLEEP_PERIODIC, TRIGGER_ON_BATTERY, 300, 30, 60);
    TEST_ASSERT_EQUAL(RES_OK, decodePolicy(v, POLICY_LEN, ctx, &p));
    TEST_ASSERT_EQUAL(DEEP_SLEEP_PERIODIC, p.mode);
    TEST_ASSERT_EQUAL(TRIGGER_ON_BATTERY, p.trigger);
    TEST_ASSERT_EQUAL_UINT32(300, p.sleepS);
    TEST_ASSERT_EQUAL_UINT16(30, p.wakeS);
    TEST_ASSERT_EQUAL_UINT16(60, p.graceS);

    policyBytes(v, DEEP_SLEEP_PERIODIC, 0, 299, 30, 60); // NP4: at least 300 s
    TEST_ASSERT_EQUAL(RES_BAD_VALUE, decodePolicy(v, POLICY_LEN, ctx, &p));
    policyBytes(v, LIGHT_SLEEP, 0, 300, 9, 60);
    TEST_ASSERT_EQUAL(RES_BAD_VALUE, decodePolicy(v, POLICY_LEN, ctx, &p));
    policyBytes(v, LIGHT_SLEEP, 0, 300, 301, 60);
    TEST_ASSERT_EQUAL(RES_BAD_VALUE, decodePolicy(v, POLICY_LEN, ctx, &p));
    policyBytes(v, LIGHT_SLEEP, 0, 300, 30, 3601);
    TEST_ASSERT_EQUAL(RES_BAD_VALUE, decodePolicy(v, POLICY_LEN, ctx, &p));
    policyBytes(v, 4, 0, 300, 30, 60);
    TEST_ASSERT_EQUAL(RES_BAD_VALUE, decodePolicy(v, POLICY_LEN, ctx, &p));
    TEST_ASSERT_EQUAL(RES_BAD_VALUE, decodePolicy(v, POLICY_LEN - 1, ctx, &p));

    policyBytes(v, OFF_UNTIL_RESET, 0, 300, 30, 60); // NP2: not over the mesh
    TEST_ASSERT_EQUAL(RES_REFUSED, decodePolicy(v, POLICY_LEN, ctx, &p));
    PolicyContext usb = ctx;
    usb.fromMesh = false;
    TEST_ASSERT_EQUAL(RES_OK, decodePolicy(v, POLICY_LEN, usb, &p));

    PolicyContext wifi = ctx; // acceptance 18: D and E
    wifi.wifiOn = true;
    policyBytes(v, LIGHT_SLEEP, 0, 300, 30, 60);
    TEST_ASSERT_EQUAL(RES_REFUSED, decodePolicy(v, POLICY_LEN, wifi, &p));
    policyBytes(v, ALWAYS_ON, 0, 300, 30, 60);
    TEST_ASSERT_EQUAL(RES_OK, decodePolicy(v, POLICY_LEN, wifi, &p));

    policyBytes(v, DEEP_SLEEP_PERIODIC, 0, 600, 30, 60, 1); // ext0 where unsupported
    TEST_ASSERT_EQUAL(RES_UNSUPPORTED, decodePolicy(v, POLICY_LEN, ctx, &p));
    PolicyContext ext0 = ctx;
    ext0.ext0Supported = true;
    TEST_ASSERT_EQUAL(RES_OK, decodePolicy(v, POLICY_LEN, ext0, &p));
    TEST_ASSERT_TRUE(p.ext0);
}

// ---- acceptance 15: the state machine ----

static Policy pol(Mode m, Trigger t, uint32_t sleepS = 300, uint16_t wakeS = 30, uint16_t graceS = 60)
{
    Policy p;
    p.mode = m;
    p.trigger = t;
    p.sleepS = sleepS;
    p.wakeS = wakeS;
    p.graceS = graceS;
    return p;
}

static void test_always_on_never_sleeps()
{
    Fsm f;
    f.setPolicy(pol(ALWAYS_ON, TRIGGER_NOW), 0);
    for (uint32_t t = 0; t < 600000; t += 1000)
        TEST_ASSERT_EQUAL(DO_NOTHING, f.tick(t, EXT_NO, 0).act);
    TEST_ASSERT_EQUAL(AWAKE, f.state());
}

static void test_light_sleep_now_turns_on_once_and_off_on_always_on()
{
    Fsm f;
    f.setPolicy(pol(LIGHT_SLEEP, TRIGGER_NOW), 0);
    Step s = f.tick(1000, EXT_YES, 0);
    TEST_ASSERT_EQUAL(DO_LIGHT_ON, s.act);
    TEST_ASSERT_EQUAL(EV_POLICY_ENTERED, s.event);
    TEST_ASSERT_EQUAL(LIGHT_SLEEP, s.eventDetail);
    TEST_ASSERT_EQUAL(IN_LIGHT_SLEEP, f.state());
    TEST_ASSERT_EQUAL(DO_NOTHING, f.tick(2000, EXT_YES, 0).act);
    TEST_ASSERT_EQUAL(DO_LIGHT_OFF, f.setPolicy(pol(ALWAYS_ON, TRIGGER_NOW), 3000).act);
    TEST_ASSERT_EQUAL(AWAKE, f.state());
}

static void test_on_battery_waits_the_whole_grace_then_sleeps()
{
    Fsm f;
    f.setPolicy(pol(LIGHT_SLEEP, TRIGGER_ON_BATTERY, 300, 30, 60), 0);
    TEST_ASSERT_EQUAL(DO_NOTHING, f.tick(0, EXT_YES, 0).act);
    TEST_ASSERT_EQUAL(AWAKE, f.state());
    Step s = f.tick(1000, EXT_NO, 0); // power lost: event first
    TEST_ASSERT_EQUAL(EV_EXT_LOST, s.event);
    TEST_ASSERT_EQUAL(DO_NOTHING, s.act);
    f.tick(2000, EXT_NO, 0); // grace starts at 2 s
    TEST_ASSERT_EQUAL(GRACE, f.state());
    TEST_ASSERT_TRUE(f.holds() & HOLD_GRACE);
    TEST_ASSERT_EQUAL_UINT32(59, f.nextS(3000));
    TEST_ASSERT_EQUAL(DO_NOTHING, f.tick(61000, EXT_NO, 0).act); // 59 s in
    TEST_ASSERT_EQUAL(DO_LIGHT_ON, f.tick(62000, EXT_NO, 0).act); // 60 s: the whole grace
    TEST_ASSERT_FALSE(f.holds() & HOLD_GRACE);
}

static void test_power_back_during_grace_cancels_and_restarts_it()
{
    Fsm f;
    f.setPolicy(pol(LIGHT_SLEEP, TRIGGER_ON_BATTERY, 300, 30, 60), 0);
    f.tick(0, EXT_YES, 0);
    f.tick(1000, EXT_NO, 0);
    f.tick(2000, EXT_NO, 0);
    TEST_ASSERT_EQUAL(EV_EXT_RETURNED, f.tick(30000, EXT_YES, 0).event);
    TEST_ASSERT_EQUAL(DO_NOTHING, f.tick(31000, EXT_YES, 0).act);
    TEST_ASSERT_EQUAL(AWAKE, f.state());
    f.tick(40000, EXT_NO, 0);                                     // lost again: event
    f.tick(41000, EXT_NO, 0);                                     // a new grace from 41 s
    TEST_ASSERT_EQUAL(DO_NOTHING, f.tick(100000, EXT_NO, 0).act); // 59 s
    TEST_ASSERT_EQUAL(DO_LIGHT_ON, f.tick(101000, EXT_NO, 0).act);
}

static void test_power_back_leaves_light_sleep()
{
    Fsm f;
    f.setPolicy(pol(LIGHT_SLEEP, TRIGGER_ON_BATTERY, 300, 30, 0), 0);
    f.tick(0, EXT_YES, 0);
    f.tick(1000, EXT_NO, 0);
    TEST_ASSERT_EQUAL(DO_LIGHT_ON, f.tick(2000, EXT_NO, 0).act); // grace 0
    TEST_ASSERT_EQUAL(EV_EXT_RETURNED, f.tick(3000, EXT_YES, 0).event);
    TEST_ASSERT_EQUAL(DO_LIGHT_OFF, f.tick(4000, EXT_YES, 0).act);
    TEST_ASSERT_EQUAL(AWAKE, f.state());
}

static void test_unknown_external_power_is_not_battery()
{
    Fsm f;
    f.setPolicy(pol(LIGHT_SLEEP, TRIGGER_ON_BATTERY, 300, 30, 0), 0);
    for (uint32_t t = 0; t < 10000; t += 1000)
        TEST_ASSERT_EQUAL(DO_NOTHING, f.tick(t, EXT_UNKNOWN, 0).act);
}

static void test_holds_stop_and_delay_sleep()
{
    Fsm f;
    f.setPolicy(pol(LIGHT_SLEEP, TRIGGER_NOW), 0);
    TEST_ASSERT_EQUAL(DO_NOTHING, f.tick(1000, EXT_NO, HOLD_OTA).act);
    TEST_ASSERT_EQUAL(AWAKE, f.state());
    TEST_ASSERT_EQUAL(HOLD_OTA, f.holds());
    TEST_ASSERT_EQUAL(DO_LIGHT_ON, f.tick(2000, EXT_NO, 0).act);
    TEST_ASSERT_EQUAL(DO_LIGHT_OFF, f.tick(3000, EXT_NO, HOLD_SERIAL).act); // a hold leaves light sleep
    TEST_ASSERT_EQUAL(DO_LIGHT_ON, f.tick(4000, EXT_NO, 0).act);
}

static void test_deep_sleep_keeps_an_awake_window_then_sleeps()
{
    Fsm f;
    f.setPolicy(pol(DEEP_SLEEP_PERIODIC, TRIGGER_NOW, 600, 30, 60), 0);
    Step s = f.tick(1000, EXT_NO, 0);
    TEST_ASSERT_EQUAL(EV_POLICY_ENTERED, s.event);
    TEST_ASSERT_EQUAL(DEEP_SLEEP_PERIODIC, s.eventDetail);
    TEST_ASSERT_EQUAL(DO_NOTHING, s.act); // the RESULT goes out first
    TEST_ASSERT_EQUAL(DEEP_CYCLE, f.state());
    TEST_ASSERT_EQUAL(DO_NOTHING, f.tick(30000, EXT_NO, 0).act);
    s = f.tick(31000, EXT_NO, 0);
    TEST_ASSERT_EQUAL(DO_DEEP_SLEEP, s.act);
    TEST_ASSERT_EQUAL_UINT32(600000, s.sleepMs);
}

static void test_after_a_wake_the_window_runs_then_sleeps_again()
{
    Fsm f;
    f.setPolicy(pol(DEEP_SLEEP_PERIODIC, TRIGGER_NOW, 600, 20, 60), 0);
    f.woke(0, 7);
    TEST_ASSERT_EQUAL_UINT32(7, f.wakes);
    TEST_ASSERT_EQUAL(DEEP_CYCLE, f.state());
    TEST_ASSERT_EQUAL_UINT32(20, f.nextS(0));
    TEST_ASSERT_EQUAL(DO_NOTHING, f.tick(19000, EXT_NO, 0).act);
    TEST_ASSERT_EQUAL(DO_DEEP_SLEEP, f.tick(20000, EXT_NO, 0).act);
}

static void test_a_hold_during_the_window_postpones_deep_sleep()
{
    Fsm f;
    f.setPolicy(pol(DEEP_SLEEP_PERIODIC, TRIGGER_NOW, 600, 10, 60), 0);
    f.woke(0, 1);
    TEST_ASSERT_EQUAL(DO_NOTHING, f.tick(15000, EXT_NO, HOLD_OTA).act); // acceptance 17
    TEST_ASSERT_EQUAL(HOLD_OTA, f.holds());
    TEST_ASSERT_EQUAL(DO_DEEP_SLEEP, f.tick(16000, EXT_NO, 0).act);
}

static void test_off_until_reset_shuts_down_after_the_window()
{
    Fsm f;
    f.setPolicy(pol(OFF_UNTIL_RESET, TRIGGER_NOW, 300, 10, 0), 0);
    f.tick(0, EXT_NO, 0);
    TEST_ASSERT_EQUAL(DO_SHUTDOWN, f.tick(10000, EXT_NO, 0).act);
}

// ---- external power and sections ----

static void test_voltage_guess()
{
    TEST_ASSERT_EQUAL(EXT_UNKNOWN, extFromVoltage(0));
    TEST_ASSERT_EQUAL(EXT_NO, extFromVoltage(4176));
    TEST_ASSERT_EQUAL(EXT_NO, extFromVoltage(4200));
    TEST_ASSERT_EQUAL(EXT_YES, extFromVoltage(4211));
}

static void test_sections_have_the_spec_sizes()
{
    uint8_t buf[kmgmt::MAX_MSG];
    kmgmt::Writer w(buf, sizeof buf);
    TxState ts;
    ts.inEffect = 7;
    ts.saved = 7;
    TEST_ASSERT_TRUE(w.open(0x2E));
    TEST_ASSERT_TRUE(encodeTxSection(w, ts, lora32()));
    TEST_ASSERT_TRUE(w.close());
    TEST_ASSERT_EQUAL(16, w.size()); // SPEC-0005 #power-frames: 0x2E with two ranges is 16 bytes
    TEST_ASSERT_EQUAL_HEX8(0x2E, buf[0]);
    TEST_ASSERT_EQUAL(14, buf[1]);
    TEST_ASSERT_EQUAL(7, buf[2]);   // in effect
    TEST_ASSERT_EQUAL(1, buf[7]);   // chip SX1276
    TEST_ASSERT_EQUAL(2, buf[11]);  // two ranges
    TEST_ASSERT_EQUAL(2, buf[12]);  // (2, 17)
    TEST_ASSERT_EQUAL(17, buf[13]);
    TEST_ASSERT_EQUAL(20, buf[14]); // (20, 20)

    kmgmt::Writer w2(buf, sizeof buf);
    PowerStatus ps;
    ps.policy = pol(DEEP_SLEEP_PERIODIC, TRIGGER_ON_BATTERY, 600, 30, 60);
    ps.source = SRC_VOLTAGE_GUESS;
    ps.wakes = 3;
    TEST_ASSERT_TRUE(w2.open(0x2F));
    TEST_ASSERT_TRUE(encodePowerSection(w2, ps));
    TEST_ASSERT_TRUE(w2.close());
    TEST_ASSERT_EQUAL(27, w2.size()); // SPEC-0005 #power-frames: 27 bytes
    TEST_ASSERT_EQUAL(2, buf[3]);     // mode
    TEST_ASSERT_EQUAL(0x58, buf[6]);  // sleep_s 600 little-endian
    TEST_ASSERT_EQUAL(0x02, buf[7]);
    TEST_ASSERT_EQUAL(SRC_VOLTAGE_GUESS, buf[15]);
    TEST_ASSERT_EQUAL(3, buf[23]); // wakes
}

static void test_applied_tag()
{
    uint8_t buf[32];
    kmgmt::Writer w(buf, sizeof buf);
    TEST_ASSERT_TRUE(appendApplied(w, 7, -3, -2, 0));
    TEST_ASSERT_EQUAL(7, w.size());
    TEST_ASSERT_EQUAL_HEX8(kmgmt::TAG_APPLIED, buf[0]);
    TEST_ASSERT_EQUAL(5, buf[1]);
    TEST_ASSERT_EQUAL_INT8(-3, (int8_t)buf[3]);
    TEST_ASSERT_EQUAL_HEX8(0xFE, buf[4]); // -2 little-endian
    TEST_ASSERT_EQUAL_HEX8(0xFF, buf[5]);
}

// ---- fan (amendment 2, DRAFT) ----

static void test_fan_decode_limits()
{
    FanRequest r;
    const uint8_t ok[] = {FAN_AUTO, 1, 7, 30, 0};
    TEST_ASSERT_EQUAL_UINT8(RES_OK, decodeFan(ok, 5, &r));
    TEST_ASSERT_EQUAL_UINT8(FAN_AUTO, r.cfg.mode);
    TEST_ASSERT_TRUE(r.persist);
    TEST_ASSERT_EQUAL_INT8(7, r.cfg.thresholdDbm);
    TEST_ASSERT_EQUAL_UINT16(30, r.cfg.holdS);
    const uint8_t badMode[] = {3, 0, 7, 30, 0};
    TEST_ASSERT_EQUAL_UINT8(RES_BAD_VALUE, decodeFan(badMode, 5, &r));
    const uint8_t badLen[] = {FAN_OFF, 0, 7, 30};
    TEST_ASSERT_EQUAL_UINT8(RES_BAD_VALUE, decodeFan(badLen, 4, &r));
    const uint8_t longHold[] = {FAN_AUTO, 0, 7, 0x11, 0x0E}; // 3601 s
    TEST_ASSERT_EQUAL_UINT8(RES_BAD_VALUE, decodeFan(longHold, 5, &r));
    const uint8_t onSaved[] = {FAN_ON, 1, 7, 30, 0}; // "on" has no stock flag to live in
    TEST_ASSERT_EQUAL_UINT8(RES_UNSUPPORTED, decodeFan(onSaved, 5, &r));
}

static void test_fan_off_and_on_ignore_the_radio()
{
    FanPolicy f;
    FanConfig c;
    c.mode = FAN_OFF;
    f.configure(c);
    TEST_ASSERT_FALSE(f.tick(0, true, 30, false));
    c.mode = FAN_ON;
    f.configure(c);
    TEST_ASSERT_TRUE(f.tick(1000, false, 0, false));
}

static void test_fan_auto_runs_for_a_hot_tx_then_holds()
{
    FanPolicy f;
    FanConfig c; // auto, 20 dBm, 30 s
    f.configure(c);
    TEST_ASSERT_FALSE(f.tick(0, false, 20, false));  // idle
    TEST_ASSERT_FALSE(f.tick(100, true, 7, false));  // a TX below the threshold
    TEST_ASSERT_TRUE(f.tick(200, true, 20, false));  // at the threshold
    TEST_ASSERT_TRUE(f.tick(1200, false, 20, false)); // after it, inside the hold
    TEST_ASSERT_TRUE(f.tick(30100, false, 20, false));
    TEST_ASSERT_FALSE(f.tick(30300, false, 20, false)); // hold over: 30 s after it was last seen on the air (200 ms)
}

static void test_fan_auto_is_off_in_light_sleep()
{
    FanPolicy f;
    FanConfig c;
    c.thresholdDbm = 5;
    f.configure(c);
    TEST_ASSERT_TRUE(f.tick(0, true, 7, false));
    TEST_ASSERT_FALSE(f.tick(1000, false, 7, true)); // sleeping inside the hold
    TEST_ASSERT_TRUE(f.tick(2000, false, 7, false)); // awake again, hold not over
}

static void test_fan_section_bytes()
{
    uint8_t buf[16];
    kmgmt::Writer w(buf, sizeof(buf));
    FanConfig c;
    c.thresholdDbm = -1;
    c.holdS = 0x0102;
    TEST_ASSERT_TRUE(w.open(0x30));
    TEST_ASSERT_TRUE(encodeFanSection(w, c, true, FAN_OFF));
    TEST_ASSERT_TRUE(w.close());
    const uint8_t want[] = {0x30, 6, FAN_AUTO, 1, 0xFF, 0x02, 0x01, FAN_OFF};
    TEST_ASSERT_EQUAL_UINT32(8, w.size());
    TEST_ASSERT_EQUAL_UINT8_ARRAY(want, buf, 8);
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_sx1276_refuses_18_and_19_and_takes_the_rest);
    RUN_TEST(test_the_ceiling_refuses_by_policy);
    RUN_TEST(test_the_region_limit_is_a_bad_value);
    RUN_TEST(test_pa_gain_moves_the_chip_value_and_its_range);
    RUN_TEST(test_fan_decode_limits);
    RUN_TEST(test_fan_off_and_on_ignore_the_radio);
    RUN_TEST(test_fan_auto_runs_for_a_hot_tx_then_holds);
    RUN_TEST(test_fan_auto_is_off_in_light_sleep);
    RUN_TEST(test_fan_section_bytes);
    RUN_TEST(test_an_unknown_chip_refuses_everything);
    RUN_TEST(test_decode_tx_and_ceiling);
    RUN_TEST(test_decode_policy_limits_and_refusals);
    RUN_TEST(test_always_on_never_sleeps);
    RUN_TEST(test_light_sleep_now_turns_on_once_and_off_on_always_on);
    RUN_TEST(test_on_battery_waits_the_whole_grace_then_sleeps);
    RUN_TEST(test_power_back_during_grace_cancels_and_restarts_it);
    RUN_TEST(test_power_back_leaves_light_sleep);
    RUN_TEST(test_unknown_external_power_is_not_battery);
    RUN_TEST(test_holds_stop_and_delay_sleep);
    RUN_TEST(test_deep_sleep_keeps_an_awake_window_then_sleeps);
    RUN_TEST(test_after_a_wake_the_window_runs_then_sleeps_again);
    RUN_TEST(test_a_hold_during_the_window_postpones_deep_sleep);
    RUN_TEST(test_off_until_reset_shuts_down_after_the_window);
    RUN_TEST(test_voltage_guess);
    RUN_TEST(test_sections_have_the_spec_sizes);
    RUN_TEST(test_applied_tag);
    exit(UNITY_END());
}

void loop() {}
