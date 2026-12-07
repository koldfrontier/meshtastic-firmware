// koldnet SPEC-0005 phase N0: the port-334 codec, admin-key test, rate limiter, RAM overlay and dispatcher,
// on the host. Golden vectors are shared with koldnet tests/fixtures/kmgmt_vectors.json (tests/test_koldmgmt.py).
#include "TestUtil.h"
#include "configuration.h" // Arduino.h: setup() and loop() with C linkage
#include "mesh/koldnet/KMgmt.h"
#include "mesh/koldnet/KRoute.h"
#include "meshtastic/portnums.pb.h"
#include <string.h>
#include <unity.h>

using namespace kmgmt;

void setUp(void) {}
void tearDown(void) {}

static Key ADMIN[ADMIN_KEYS];
static uint8_t ADMIN_PUB[32], OTHER_PUB[32];

static void keys()
{
    for (int i = 0; i < 32; i++) {
        ADMIN_PUB[i] = (uint8_t)(0xA0 + i);
        OTHER_PUB[i] = (uint8_t)(0x10 + i);
    }
    ADMIN[0] = Key();
    ADMIN[1].size = 32;
    memcpy(ADMIN[1].bytes, ADMIN_PUB, 32);
    ADMIN[2] = Key();
}

static Inbound inbound(const uint8_t *msg, size_t len, uint32_t now = 1000, bool pki = false, const uint8_t *pub = nullptr)
{
    Inbound in;
    in.payload = msg;
    in.len = len;
    in.pkiEncrypted = pki;
    in.senderKey = pub;
    in.senderKeyLen = pub ? 32 : 0;
    in.admin = ADMIN;
    in.nowMs = now;
    return in;
}

#define ASSERT_BYTES(exp, out)                                                                                                   \
    do {                                                                                                                         \
        TEST_ASSERT_TRUE((out).send);                                                                                            \
        TEST_ASSERT_EQUAL(sizeof(exp), (out).len);                                                                               \
        TEST_ASSERT_EQUAL_HEX8_ARRAY(exp, (out).buf, sizeof(exp));                                                               \
    } while (0)

// Golden vectors (tests/fixtures/kmgmt_vectors.json)
static const uint8_t V_GET[] = {0x4b, 0x01, 0x01, 0x02, 0x01, 0x03, 0x02, 0x20, 0x21};
static const uint8_t V_REPLY_EMPTY[] = {0x4b, 0x01, 0x02, 0x02, 0x01, 0x04, 0x01, 0x00, 0x05, 0x01,
                                        0x01, 0x06, 0x02, 0x00, 0x00, 0x20, 0x00, 0x21, 0x00};
static const uint8_t V_SET_TX[] = {0x4b, 0x01, 0x03, 0x10, 0x00, 0x0c, 0x03, 0x06, 0x05, 0x00};
static const uint8_t V_RESULT_NOT_AUTH[] = {0x4b, 0x01, 0x05, 0x10, 0x00, 0x07, 0x01, 0x06};
static const uint8_t V_GET_V2[] = {0x4b, 0x02, 0x01, 0x09, 0x00, 0x03, 0x01, 0x20};
static const uint8_t V_RESULT_UNSUPPORTED[] = {0x4b, 0x01, 0x05, 0x09, 0x00, 0x07, 0x01, 0x01};
static const uint8_t V_GET_3[] = {0x4b, 0x01, 0x01, 0x03, 0x00, 0x03, 0x01, 0x24};
static const uint8_t V_RESULT_LIMITED[] = {0x4b, 0x01, 0x05, 0x03, 0x00, 0x07, 0x01, 0x07, 0x08, 0x02, 0x0a, 0x00};
static const uint8_t V_ACTION_IDENTIFY[] = {0x4b, 0x01, 0x04, 0x11, 0x00, 0x0a, 0x01, 0x01, 0x0b, 0x02, 0x1e, 0x00};
static const uint8_t V_RESULT_UNKNOWN_ACTION[] = {0x4b, 0x01, 0x05, 0x11, 0x00, 0x07, 0x01, 0x03};

static void test_port_is_private_and_free()
{
    TEST_ASSERT_EQUAL_UINT16(334, PORT);
    TEST_ASSERT_TRUE(PORT > meshtastic_PortNum_PRIVATE_APP && PORT < meshtastic_PortNum_MAX);
    TEST_ASSERT_TRUE(PORT != kroute::PORT && PORT != 332 && PORT != 333); // KROUTE, KMODE, KOTA
}

// N0 has no section providers: every section is answered with length 0, "not in this build" (SPEC-0005 F4).
static void test_get_is_answered_with_empty_sections()
{
    Dispatcher d;
    Outbound out;
    d.handle(inbound(V_GET, sizeof(V_GET)), out);
    ASSERT_BYTES(V_REPLY_EMPTY, out);
}

static bool power25(Writer &w, void *)
{
    return w.put16(3712) && w.put8(81) && w.put8(2) && w.put8(2);
}
static bool failing(Writer &w, void *)
{
    w.put8(1);
    return false;
}

static void test_get_fills_registered_sections_in_order()
{
    Dispatcher d;
    TEST_ASSERT_TRUE(d.registry.addSection(0x25, power25));
    TEST_ASSERT_TRUE(d.registry.addSection(0x26, failing));
    TEST_ASSERT_FALSE(d.registry.addSection(0x25, power25)); // one provider per section
    TEST_ASSERT_FALSE(d.registry.addSection(0x10, power25)); // not a section tag
    const uint8_t get[] = {0x4b, 0x01, 0x01, 0x05, 0x00, 0x03, 0x03, 0x26, 0x25, 0x30};
    Outbound out;
    d.handle(inbound(get, sizeof(get)), out);
    const uint8_t exp[] = {0x4b, 0x01, 0x02, 0x05, 0x00, 0x04, 0x01, 0x00, 0x05, 0x01, 0x01, 0x06, 0x02, 0x00, 0x00,
                           0x26, 0x00, 0x25, 0x05, 0x80, 0x0e, 0x51, 0x02, 0x02, 0x30, 0x00};
    ASSERT_BYTES(exp, out);
}

static bool big(Writer &w, void *)
{
    static const uint8_t x[120] = {0};
    return w.putBytes(x, sizeof(x));
}

static void test_reply_never_exceeds_200_bytes()
{
    Dispatcher d;
    d.registry.addSection(0x2A, big);
    d.registry.addSection(0x2B, big);
    const uint8_t get[] = {0x4b, 0x01, 0x01, 0x06, 0x00, 0x03, 0x03, 0x2A, 0x20, 0x21};
    Outbound out;
    d.handle(inbound(get, sizeof(get)), out);
    TEST_ASSERT_TRUE(out.send);
    TEST_ASSERT_EQUAL(15 + 122 + 2 + 2, out.len);
    const uint8_t get2[] = {0x4b, 0x01, 0x01, 0x07, 0x00, 0x03, 0x02, 0x2A, 0x2B}; // two paged: refused
    d.handle(inbound(get2, sizeof(get2), 20000), out);
    TEST_ASSERT_EQUAL_HEX8(RES_BAD_PAGE, out.buf[7]);
    static uint8_t room[1000], fill[193];
    Writer w(room, sizeof(room)); // a bigger buffer is still capped at MAX_MSG
    w.header(T_REPLY, 1);
    TEST_ASSERT_TRUE(w.tlv(0x20, fill, sizeof(fill))); // 5 + 2 + 193 = 200
    TEST_ASSERT_FALSE(w.tlvU8(0x21, 0));
    TEST_ASSERT_FALSE(w.ok());
}

static void test_page_other_than_zero_is_refused_in_n0()
{
    Dispatcher d;
    const uint8_t get[] = {0x4b, 0x01, 0x01, 0x08, 0x00, 0x03, 0x01, 0x29, 0x04, 0x01, 0x01};
    Outbound out;
    d.handle(inbound(get, sizeof(get)), out);
    TEST_ASSERT_EQUAL_HEX8(T_RESULT, out.buf[2]);
    TEST_ASSERT_EQUAL_HEX8(RES_BAD_PAGE, out.buf[7]);
}

// Acceptance 3: a write without PKI from an admin key gets RESULT 6 and changes nothing.
static int applied = 0;
static uint8_t checkTx(const uint8_t *v, uint8_t n, void *)
{
    if (n != 2)
        return RES_BAD_VALUE;
    return ((int8_t)v[0] == 18 || (int8_t)v[0] == 19) ? RES_BAD_VALUE : RES_OK;
}
static uint8_t applyTx(const uint8_t *v, uint8_t, Writer &w, void *)
{
    applied++;
    const uint8_t a[5] = {v[0], v[0], 0, 0, 0};
    w.tlv(TAG_APPLIED, a, sizeof(a));
    return RES_OK;
}

static void test_writes_need_pki_from_an_admin_key()
{
    keys();
    Dispatcher d;
    d.registry.addSetting(6, checkTx, applyTx);
    applied = 0;
    Outbound out;
    d.handle(inbound(V_SET_TX, sizeof(V_SET_TX), 1000, false, ADMIN_PUB), out); // admin key, but not PKI
    ASSERT_BYTES(V_RESULT_NOT_AUTH, out);
    d.handle(inbound(V_SET_TX, sizeof(V_SET_TX), 20000, true, OTHER_PUB), out); // PKI, not an admin key
    ASSERT_BYTES(V_RESULT_NOT_AUTH, out);
    TEST_ASSERT_EQUAL(0, applied);
    TEST_ASSERT_EQUAL(2, d.counters.notAuthorised);
    d.handle(inbound(V_SET_TX, sizeof(V_SET_TX), 40000, true, ADMIN_PUB), out);
    const uint8_t ok[] = {0x4b, 0x01, 0x05, 0x10, 0x00, 0x07, 0x01, 0x00, 0x0f, 0x05, 0x05, 0x05, 0x00, 0x00, 0x00};
    ASSERT_BYTES(ok, out);
    TEST_ASSERT_EQUAL(1, applied);
}

static void test_authorised_matches_the_stock_admin_test()
{
    keys();
    TEST_ASSERT_TRUE(authorised(true, ADMIN_PUB, 32, ADMIN));
    TEST_ASSERT_FALSE(authorised(false, ADMIN_PUB, 32, ADMIN));
    TEST_ASSERT_FALSE(authorised(true, OTHER_PUB, 32, ADMIN));
    TEST_ASSERT_FALSE(authorised(true, ADMIN_PUB, 31, ADMIN));
    TEST_ASSERT_FALSE(authorised(true, nullptr, 0, ADMIN));
    Key none[ADMIN_KEYS];
    uint8_t zero[32] = {0};
    TEST_ASSERT_FALSE(authorised(true, zero, 32, none)); // an empty admin slot matches nothing
}

static void test_set_checks_everything_before_applying_anything()
{
    keys();
    Dispatcher d;
    d.registry.addSetting(6, checkTx, applyTx);
    applied = 0;
    Outbound out;
    const uint8_t twoOneBad[] = {0x4b, 0x01, 0x03, 0x12, 0x00, 0x0c, 0x03, 0x06, 0x05, 0x00, 0x0c, 0x03, 0x06, 0x12, 0x00};
    d.handle(inbound(twoOneBad, sizeof(twoOneBad), 1000, true, ADMIN_PUB), out);
    TEST_ASSERT_EQUAL_HEX8(RES_BAD_VALUE, out.buf[7]);
    TEST_ASSERT_EQUAL(0, applied);
    const uint8_t unknown[] = {0x4b, 0x01, 0x03, 0x13, 0x00, 0x0c, 0x02, 0x63, 0x01};
    d.handle(inbound(unknown, sizeof(unknown), 20000, true, ADMIN_PUB), out);
    TEST_ASSERT_EQUAL_HEX8(RES_UNKNOWN_SETTING, out.buf[7]);
    const uint8_t cfg[] = {0x4b, 0x01, 0x03, 0x14, 0x00, 0x0d, 0x01, 0x00}; // cfg with no N2 handler
    d.handle(inbound(cfg, sizeof(cfg), 40000, true, ADMIN_PUB), out);
    TEST_ASSERT_EQUAL_HEX8(RES_UNKNOWN_SETTING, out.buf[7]);
    const uint8_t empty[] = {0x4b, 0x01, 0x03, 0x15, 0x00};
    d.handle(inbound(empty, sizeof(empty), 60000, true, ADMIN_PUB), out);
    TEST_ASSERT_EQUAL_HEX8(RES_BAD_VALUE, out.buf[7]);
}

static uint16_t lastArg = 0;
static uint8_t identify(uint16_t arg, bool hasArg, Writer &, void *)
{
    lastArg = hasArg ? arg : 30;
    return RES_OK;
}

static void test_actions_are_authorised_and_dispatched()
{
    keys();
    Dispatcher d;
    Outbound out;
    d.handle(inbound(V_ACTION_IDENTIFY, sizeof(V_ACTION_IDENTIFY), 1000, true, ADMIN_PUB), out);
    ASSERT_BYTES(V_RESULT_UNKNOWN_ACTION, out); // N0 registers no action
    d.registry.addAction(1, identify);
    d.handle(inbound(V_ACTION_IDENTIFY, sizeof(V_ACTION_IDENTIFY), 20000, false, nullptr), out);
    TEST_ASSERT_EQUAL_HEX8(RES_NOT_AUTHORISED, out.buf[7]);
    d.handle(inbound(V_ACTION_IDENTIFY, sizeof(V_ACTION_IDENTIFY), 40000, true, ADMIN_PUB), out);
    TEST_ASSERT_EQUAL_HEX8(RES_OK, out.buf[7]);
    TEST_ASSERT_EQUAL(30, lastArg);
}

static void test_unknown_version_gets_result_1()
{
    Dispatcher d;
    Outbound out;
    d.handle(inbound(V_GET_V2, sizeof(V_GET_V2)), out);
    ASSERT_BYTES(V_RESULT_UNSUPPORTED, out);
}

static void test_malformed_replies_and_broadcasts_get_nothing()
{
    Dispatcher d;
    Outbound out;
    const uint8_t badMagic[] = {0x4c, 0x01, 0x01, 0x01, 0x00, 0x03, 0x01, 0x20};
    d.handle(inbound(badMagic, sizeof(badMagic)), out);
    TEST_ASSERT_FALSE(out.send);
    d.handle(inbound(badMagic, 4), out);
    TEST_ASSERT_FALSE(out.send);
    const uint8_t truncatedTlv[] = {0x4b, 0x01, 0x01, 0x01, 0x00, 0x03, 0x05, 0x20};
    d.handle(inbound(truncatedTlv, sizeof(truncatedTlv), 20000), out);
    TEST_ASSERT_FALSE(out.send);
    const uint8_t unknownType[] = {0x4b, 0x01, 0x42, 0x01, 0x00};
    d.handle(inbound(unknownType, sizeof(unknownType)), out);
    TEST_ASSERT_FALSE(out.send);
    TEST_ASSERT_EQUAL(4, d.counters.malformed);
    d.handle(inbound(V_REPLY_EMPTY, sizeof(V_REPLY_EMPTY)), out); // another node's reply
    TEST_ASSERT_FALSE(out.send);
    Inbound b = inbound(V_GET, sizeof(V_GET), 40000);
    b.toUs = false; // no broadcast GET in version 1
    d.handle(b, out);
    TEST_ASSERT_FALSE(out.send);
    TEST_ASSERT_EQUAL(2, d.counters.ignored);
}

// Acceptance 5: seven GETs inside a minute get six REPLYs and one RESULT 7.
static void test_seven_gets_in_a_minute_get_six_replies_and_one_result_7()
{
    Dispatcher d;
    Outbound out;
    int replies = 0, limited = 0;
    for (int i = 0; i < 7; i++) {
        d.handle(inbound(V_GET, sizeof(V_GET), 1000 + i * 9000), out);
        if (out.send && out.buf[2] == T_REPLY)
            replies++;
        else if (out.send && out.buf[2] == T_RESULT && out.buf[7] == RES_RATE_LIMITED)
            limited++;
    }
    TEST_ASSERT_EQUAL(6, replies);
    TEST_ASSERT_EQUAL(1, limited);
}

static void test_burst_of_three_then_one_answer_then_silence()
{
    Dispatcher d;
    Outbound out;
    for (int i = 0; i < 3; i++) {
        d.handle(inbound(V_GET_3, sizeof(V_GET_3), 1000), out);
        TEST_ASSERT_EQUAL_HEX8(T_REPLY, out.buf[2]);
    }
    d.handle(inbound(V_GET_3, sizeof(V_GET_3), 1000), out);
    ASSERT_BYTES(V_RESULT_LIMITED, out); // retry 10 s
    d.handle(inbound(V_GET_3, sizeof(V_GET_3), 2000), out);
    TEST_ASSERT_FALSE(out.send); // silent until allowed again
    d.handle(inbound(V_GET_3, sizeof(V_GET_3), 11000), out);
    TEST_ASSERT_EQUAL_HEX8(T_REPLY, out.buf[2]);
    TEST_ASSERT_EQUAL(2, d.limiter.limited);
}

static void test_rate_limiter_configuration_bounds()
{
    RateLimiter r;
    TEST_ASSERT_FALSE(r.configure(0, 1));
    TEST_ASSERT_FALSE(r.configure(6, 7));
    TEST_ASSERT_FALSE(r.configure(33, 3));
    TEST_ASSERT_TRUE(r.configure(12, 4));
    TEST_ASSERT_EQUAL(12, r.perMinute());
    uint16_t retry;
    for (int i = 0; i < 4; i++)
        TEST_ASSERT_EQUAL(RateLimiter::ALLOW, r.check(5000, &retry));
    TEST_ASSERT_EQUAL(RateLimiter::LIMITED_ANSWER, r.check(5000, &retry));
    // millis() wraps after 49 days: the window still ages out
    RateLimiter w;
    TEST_ASSERT_EQUAL(RateLimiter::ALLOW, w.check(0xFFFFF000u, &retry));
    TEST_ASSERT_EQUAL(RateLimiter::ALLOW, w.check(0x00010000u, &retry));
}

// Acceptance 12 (amendment 1): a save from any path after a RAM change writes the saved value.
struct FakeConfig {
    int8_t txPower;
    uint32_t preset;
    bool usePreset;
};

static void test_overlay_saves_the_saved_value_and_keeps_the_live_one()
{
    Overlay o;
    FakeConfig live{7, 0, true};
    int8_t two = 2;
    TEST_ASSERT_TRUE(o.setRam(&live.txPower, &two, 1));
    TEST_ASSERT_EQUAL(2, live.txPower);
    TEST_ASSERT_TRUE(o.isRam(&live.txPower));
    int8_t s = 0;
    o.saved(&live.txPower, &s, 1);
    TEST_ASSERT_EQUAL(7, s);
    live.txPower = 1; // the radio clamped the live value (applyModemConfig writes it back)
    FakeConfig written;
    {
        SavedScope scope(o);
        written = live; // what saveProto serialises
    }
    TEST_ASSERT_EQUAL(7, written.txPower);
    TEST_ASSERT_EQUAL(1, live.txPower);
    TEST_ASSERT_TRUE(o.drop(&live.txPower));
    TEST_ASSERT_EQUAL(7, live.txPower);
    TEST_ASSERT_FALSE(o.drop(&live.txPower));
}

static void test_overlay_several_fields_nesting_and_limits()
{
    Overlay o;
    FakeConfig c{7, 0, true};
    uint32_t shortFast = 2;
    int8_t five = 5;
    TEST_ASSERT_TRUE(o.setRam(&c.preset, &shortFast, 4));
    TEST_ASSERT_TRUE(o.setRam(&c.txPower, &five, 1));
    TEST_ASSERT_FALSE(o.setRam(&c.txPower, &shortFast, 4)); // same field, other size
    TEST_ASSERT_EQUAL(2, o.active());
    o.toSaved();
    o.toSaved(); // nested saves (saveToDisk retries)
    TEST_ASSERT_EQUAL(0u, c.preset);
    TEST_ASSERT_EQUAL(7, c.txPower);
    TEST_ASSERT_FALSE(o.setRam(&c.txPower, &five, 1)); // not while a save is running
    o.toRam();
    TEST_ASSERT_EQUAL(0u, c.preset);
    o.toRam();
    TEST_ASSERT_EQUAL(2u, c.preset);
    TEST_ASSERT_EQUAL(5, c.txPower);
    int8_t ten = 10;
    o.setSaved(&c.txPower, &ten, 1); // "saved" mode: the field and the saved value both change
    TEST_ASSERT_FALSE(o.isRam(&c.txPower));
    TEST_ASSERT_EQUAL(10, c.txPower);
    o.dropAll();
    TEST_ASSERT_EQUAL(0u, c.preset);
    TEST_ASSERT_EQUAL(0, o.active());
    uint8_t many[Overlay::SLOTS + 1];
    uint8_t one = 1;
    for (int i = 0; i < Overlay::SLOTS; i++)
        TEST_ASSERT_TRUE(o.setRam(&many[i], &one, 1));
    TEST_ASSERT_FALSE(o.setRam(&many[Overlay::SLOTS], &one, 1));
}

static void test_tlv_reader_and_writer_strings()
{
    uint8_t buf[MAX_MSG];
    Writer w(buf, sizeof(buf));
    w.header(T_REPLY, 0x0201);
    w.open(0x21);
    w.putStr("heltec-v3-koldnet-ap", 32);
    w.putStr("2.7.26.ec6be50", 32);
    TEST_ASSERT_TRUE(w.close());
    w.text("a text longer than forty-eight bytes is cut to that many bytes");
    TlvReader r(buf, w.size());
    Tlv t;
    TEST_ASSERT_TRUE(r.next(&t));
    TEST_ASSERT_EQUAL_HEX8(0x21, t.tag);
    TEST_ASSERT_EQUAL(1 + 20 + 1 + 14, t.len);
    TEST_ASSERT_EQUAL(20, t.v[0]);
    TEST_ASSERT_TRUE(r.next(&t));
    TEST_ASSERT_EQUAL(MAX_TEXT, t.len);
    TEST_ASSERT_FALSE(r.next(&t));
    TEST_ASSERT_FALSE(r.bad());
}

// ---- amendment 3: survey probe and echo ----
// Golden vectors (tests/fixtures/kmgmt_vectors.json): run 0x0102, seq 5, sent_ms 0x11223344.
static const uint8_t V_PROBE[] = {0x4b, 0x01, 0x08, 0x05, 0x00, 0x11, 0x07, 0x02, 0x01, 0x44, 0x33, 0x22, 0x11, 0x00};
static const uint8_t V_ECHO[] = {0x4b, 0x01, 0x09, 0x05, 0x00, 0x11, 0x07, 0x02, 0x01, 0x44, 0x33, 0x22, 0x11, 0x00,
                                 0x13, 0x08, 0xc5, 0xff, 0x30, 0x00, 0x03, 0x03, 0x00, 0x00, 0x14, 0x14, 0xc8, 0x00,
                                 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x04, 0x10,
                                 0x7b, 0x00, 0x09, 0x00};

static void fixedStats(NodeStats *s, void *)
{
    s->uptimeS = 200;
    s->batteryMv = 4100;
    s->chUtilPm = 123;
    s->airTxPm = 9;
}

static Inbound probeIn(const uint8_t *msg, size_t len, uint32_t now = 1000)
{
    Inbound in = inbound(msg, len, now);
    in.rssi = -59;
    in.snrX4 = 48; // 12 dB
    in.hopStart = 3;
    in.hopLimit = 3;
    return in;
}

static void test_probe_is_echoed_with_rx_and_node_figures()
{
    Dispatcher d;
    d.stats = fixedStats;
    Outbound out;
    d.handle(probeIn(V_PROBE, sizeof(V_PROBE)), out);
    ASSERT_BYTES(V_ECHO, out);
    TEST_ASSERT_EQUAL(46, out.len);
    TEST_ASSERT_EQUAL(1, d.survey.echoes);
    TEST_ASSERT_EQUAL(1, d.survey.probes);
}

static void test_probes_do_not_use_the_get_budget_and_have_their_own_limit()
{
    Dispatcher d;
    Outbound out;
    int echoes = 0;
    for (int i = 0; i < 5; i++) { // 5 at once: 3 echoed, then silent and counted
        d.handle(probeIn(V_PROBE, sizeof(V_PROBE), 1000), out);
        echoes += out.send ? 1 : 0;
    }
    TEST_ASSERT_EQUAL(3, echoes);
    TEST_ASSERT_EQUAL(2, d.survey.limited);
    TEST_ASSERT_EQUAL(5, d.survey.probes);
    d.handle(inbound(V_GET, sizeof(V_GET), 1000), out); // the GET budget is untouched
    TEST_ASSERT_EQUAL_HEX8(T_REPLY, out.buf[2]);
    echoes = 0; // 20 a minute when spaced past the burst window: probes every 4 s for 120 s
    Dispatcher e;
    for (int i = 0; i < 30; i++) {
        e.handle(probeIn(V_PROBE, sizeof(V_PROBE), 100000 + i * 4000), out);
        echoes += out.send ? 1 : 0;
    }
    TEST_ASSERT_TRUE(echoes >= 28 && echoes <= 30); // 4 s spacing is under 20/min: nothing is limited
    TEST_ASSERT_EQUAL(0, e.survey.limited);
}

static void test_pad_is_echoed_when_asked_and_cut_to_150()
{
    Dispatcher d;
    static uint8_t msg[MAX_MSG];
    Writer w(msg, sizeof(msg));
    w.header(T_PROBE, 7);
    const uint8_t p[7] = {0x02, 0x01, 0, 0, 0, 0, PROBE_ECHO_PAD};
    w.tlv(TAG_PROBE, p, sizeof(p));
    static uint8_t pad[PAD_MAX_PROBE];
    memset(pad, 0xA5, sizeof(pad));
    TEST_ASSERT_TRUE(w.tlv(TAG_PAD, pad, sizeof(pad)));
    TEST_ASSERT_EQUAL(200, w.size());
    Outbound out;
    d.handle(probeIn(msg, w.size()), out);
    TEST_ASSERT_TRUE(out.send);
    TEST_ASSERT_EQUAL(46 + 2 + PAD_MAX_ECHO, out.len);
    TEST_ASSERT_EQUAL_HEX8(TAG_PAD, out.buf[46]);
    TEST_ASSERT_EQUAL(PAD_MAX_ECHO, out.buf[47]);
    TEST_ASSERT_EQUAL_HEX8(0xA5, out.buf[47 + PAD_MAX_ECHO]);
    // the same probe without the flag: no pad back
    msg[5 + 2 + 6] = 0;
    d.handle(probeIn(msg, w.size(), 20000), out);
    TEST_ASSERT_EQUAL(46, out.len);
}

static void test_rx_flags_and_relay_are_reported()
{
    Dispatcher d;
    Inbound in = probeIn(V_PROBE, sizeof(V_PROBE));
    in.viaKroute = true;
    in.viaMqtt = true;
    in.pkiEncrypted = true;
    in.relay = 0xfc;
    in.hopLimit = 2;
    Outbound out;
    d.handle(in, out);
    TEST_ASSERT_TRUE(out.send);
    TEST_ASSERT_EQUAL_HEX8(TAG_RX, out.buf[14]);
    TEST_ASSERT_EQUAL(2, out.buf[16 + 5]);                              // hop_limit
    TEST_ASSERT_EQUAL_HEX8(0xfc, out.buf[16 + 6]);                      // relay
    TEST_ASSERT_EQUAL_HEX8(RX_PKI | RX_KROUTE | RX_MQTT, out.buf[16 + 7]); // flags
}

static void test_bad_probes_and_broadcasts_get_nothing()
{
    Dispatcher d;
    Outbound out;
    const uint8_t noTag[] = {0x4b, 0x01, 0x08, 0x01, 0x00};
    d.handle(probeIn(noTag, sizeof(noTag)), out);
    TEST_ASSERT_FALSE(out.send);
    const uint8_t shortTag[] = {0x4b, 0x01, 0x08, 0x02, 0x00, 0x11, 0x03, 0x01, 0x02, 0x03};
    d.handle(probeIn(shortTag, sizeof(shortTag), 20000), out);
    TEST_ASSERT_FALSE(out.send);
    TEST_ASSERT_EQUAL(2, d.counters.malformed);
    Inbound b = probeIn(V_PROBE, sizeof(V_PROBE), 40000);
    b.toUs = false;
    d.handle(b, out);
    TEST_ASSERT_FALSE(out.send);
    d.handle(probeIn(V_ECHO, sizeof(V_ECHO), 60000), out); // another node's echo
    TEST_ASSERT_FALSE(out.send);
    TEST_ASSERT_EQUAL(2, d.counters.ignored);
    TEST_ASSERT_EQUAL(0, d.survey.echoes);
}

void setup()
{
    initializeTestEnvironment();
    UNITY_BEGIN();
    RUN_TEST(test_port_is_private_and_free);
    RUN_TEST(test_get_is_answered_with_empty_sections);
    RUN_TEST(test_get_fills_registered_sections_in_order);
    RUN_TEST(test_reply_never_exceeds_200_bytes);
    RUN_TEST(test_page_other_than_zero_is_refused_in_n0);
    RUN_TEST(test_writes_need_pki_from_an_admin_key);
    RUN_TEST(test_authorised_matches_the_stock_admin_test);
    RUN_TEST(test_set_checks_everything_before_applying_anything);
    RUN_TEST(test_actions_are_authorised_and_dispatched);
    RUN_TEST(test_unknown_version_gets_result_1);
    RUN_TEST(test_malformed_replies_and_broadcasts_get_nothing);
    RUN_TEST(test_seven_gets_in_a_minute_get_six_replies_and_one_result_7);
    RUN_TEST(test_burst_of_three_then_one_answer_then_silence);
    RUN_TEST(test_rate_limiter_configuration_bounds);
    RUN_TEST(test_overlay_saves_the_saved_value_and_keeps_the_live_one);
    RUN_TEST(test_overlay_several_fields_nesting_and_limits);
    RUN_TEST(test_tlv_reader_and_writer_strings);
    RUN_TEST(test_probe_is_echoed_with_rx_and_node_figures);
    RUN_TEST(test_probes_do_not_use_the_get_budget_and_have_their_own_limit);
    RUN_TEST(test_pad_is_echoed_when_asked_and_cut_to_150);
    RUN_TEST(test_rx_flags_and_relay_are_reported);
    RUN_TEST(test_bad_probes_and_broadcasts_get_nothing);
    exit(UNITY_END());
}

void loop() {}
