// koldnet TASK-20261202-01: the low-battery sleep's period and its wake verdict, on the host.
#include "TestUtil.h"
#include "configuration.h" // Arduino.h: setup() and loop() with C linkage
#include "mesh/koldnet/kpower/KLowBatt.h"
#include <unity.h>

using namespace kpower;

void setUp(void) {}
void tearDown(void) {}

// T-Beam 1W: OCV minimum 6000 mV for the 2S pack (variant.h OCV_ARRAY)
static LowBattBands tbeam1w()
{
    LowBattBands b;
    b.resumeMv = lowBattResumeMv(6000);
    return b;
}

static void test_period_is_never_forever()
{
    TEST_ASSERT_EQUAL_UINT32(15UL * 60 * 1000, lowBattSleepMs(0));
    TEST_ASSERT_EQUAL_UINT32(180UL * 1000, lowBattSleepMs(180));
    TEST_ASSERT_EQUAL_UINT32(60UL * 1000, lowBattSleepMs(5));             // clamped up
    TEST_ASSERT_EQUAL_UINT32(24UL * 3600 * 1000, lowBattSleepMs(0xFFFFFFFF)); // stock "forever" is clamped down
    TEST_ASSERT_TRUE(lowBattSleepMs(0xFFFFFFFF) < 0xFFFFFFFFUL);           // portMAX_DELAY is never returned
}

static void test_resume_level_is_ten_percent_above_the_trip()
{
    TEST_ASSERT_EQUAL_UINT16(6600, lowBattResumeMv(6000)); // 2S
    TEST_ASSERT_EQUAL_UINT16(3410, lowBattResumeMv(3100)); // 1S, the stock table
    TEST_ASSERT_EQUAL_UINT16(0xFFFF, lowBattResumeMv(0xFFFF));
}

static void test_not_our_wake_runs()
{
    LowBattBands b = tbeam1w();
    // a reset, a button or a power cycle at a low reading boots normally (stock decides from there)
    WakeDecision d = lowBattWake(false, true, false, 5900, b);
    TEST_ASSERT_EQUAL_UINT8(WAKE_RUN, d.verdict);
    TEST_ASSERT_EQUAL_UINT8(WHY_NOT_OURS, d.why);
    // a timer wake without the flag (another deep sleep, e.g. the power policy)
    d = lowBattWake(true, false, false, 5900, b);
    TEST_ASSERT_EQUAL_UINT8(WAKE_RUN, d.verdict);
    TEST_ASSERT_EQUAL_UINT8(WHY_NOT_OURS, d.why);
}

static void test_still_low_sleeps_again()
{
    LowBattBands b = tbeam1w();
    // B at a 6.2 V supply reads 5.985-5.999 V (TASK-20261201-01)
    WakeDecision d = lowBattWake(true, true, false, 5990, b);
    TEST_ASSERT_EQUAL_UINT8(WAKE_SLEEP_AGAIN, d.verdict);
    TEST_ASSERT_EQUAL_UINT8(WHY_STILL_LOW, d.why);
}

static void test_hysteresis_no_wake_sag_loop()
{
    LowBattBands b = tbeam1w();
    // just above the trip point at the sleep load: under the ~110 mA running load it would sag back under 6.0 V
    // and sleep after 10 polls; stay asleep until 6.6 V
    TEST_ASSERT_EQUAL_UINT8(WAKE_SLEEP_AGAIN, lowBattWake(true, true, false, 6050, b).verdict);
    TEST_ASSERT_EQUAL_UINT8(WAKE_SLEEP_AGAIN, lowBattWake(true, true, false, 6599, b).verdict);
    WakeDecision d = lowBattWake(true, true, false, 6600, b);
    TEST_ASSERT_EQUAL_UINT8(WAKE_RUN, d.verdict);
    TEST_ASSERT_EQUAL_UINT8(WHY_RECOVERED, d.why);
}

static void test_recovered_runs()
{
    LowBattBands b = tbeam1w();
    // B at a 7.4 V supply reads 7.15 V
    WakeDecision d = lowBattWake(true, true, false, 7150, b);
    TEST_ASSERT_EQUAL_UINT8(WAKE_RUN, d.verdict);
    TEST_ASSERT_EQUAL_UINT8(WHY_RECOVERED, d.why);
}

static void test_stock_no_battery_band_is_still_low()
{
    LowBattBands b = tbeam1w();
    // stock calls a reading under 5.5 V "no battery" and never sleeps for it; after a low-battery sleep it is a
    // pack that sagged further (B's radio is silent under ~5 V while the board draws 112-137 mA)
    TEST_ASSERT_EQUAL_UINT8(WAKE_SLEEP_AGAIN, lowBattWake(true, true, false, 5400, b).verdict);
    TEST_ASSERT_EQUAL_UINT8(WAKE_SLEEP_AGAIN, lowBattWake(true, true, false, 4000, b).verdict);
    TEST_ASSERT_EQUAL_UINT8(WAKE_SLEEP_AGAIN, lowBattWake(true, true, false, 3000, b).verdict);
}

static void test_powered_from_elsewhere_runs()
{
    LowBattBands b = tbeam1w();
    // the board is running and the pack reads under what it can run on: USB only (B reads -0.001 V on USB)
    WakeDecision d = lowBattWake(true, true, false, 0, b);
    TEST_ASSERT_EQUAL_UINT8(WAKE_RUN, d.verdict);
    TEST_ASSERT_EQUAL_UINT8(WHY_ELSEWHERE, d.why);
    TEST_ASSERT_EQUAL_UINT8(WAKE_RUN, lowBattWake(true, true, false, 2999, b).verdict);
}

static void test_ext_power_and_unknown_run()
{
    LowBattBands b = tbeam1w();
    WakeDecision d = lowBattWake(true, true, true, 5990, b);
    TEST_ASSERT_EQUAL_UINT8(WAKE_RUN, d.verdict);
    TEST_ASSERT_EQUAL_UINT8(WHY_EXT_POWER, d.why);
    d = lowBattWake(true, true, false, -1, b);
    TEST_ASSERT_EQUAL_UINT8(WAKE_RUN, d.verdict);
    TEST_ASSERT_EQUAL_UINT8(WHY_UNKNOWN, d.why);
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_period_is_never_forever);
    RUN_TEST(test_resume_level_is_ten_percent_above_the_trip);
    RUN_TEST(test_not_our_wake_runs);
    RUN_TEST(test_still_low_sleeps_again);
    RUN_TEST(test_hysteresis_no_wake_sag_loop);
    RUN_TEST(test_recovered_runs);
    RUN_TEST(test_stock_no_battery_band_is_still_low);
    RUN_TEST(test_powered_from_elsewhere_runs);
    RUN_TEST(test_ext_power_and_unknown_run);
    exit(UNITY_END());
}

void loop() {}
