#pragma once
// koldnet node management messages (koldnet SPEC-0005) on port 334: the frame and TLV codec, the admin-key
// test, the rate limiter, the RAM overlay for live config changes, and the dispatcher that turns one
// request into at most one reply. Pure logic: no Router, NodeDB, radio or Arduino include, so it is
// tested on the host (test/test_kmgmt). The firmware glue is KMgmtModule; the save hook is in NodeDB.
//
// Handlers for settings, actions and sections register with the Registry (N1, N2, and N3's kpower),
// so there is one receive path and one authorisation test for the whole port.

#include <stddef.h>
#include <stdint.h>

namespace kmgmt
{

constexpr uint16_t PORT = 334;
constexpr uint8_t MAGIC = 0x4B; // as SPEC-0001 #format
constexpr uint8_t VERSION = 1;
constexpr size_t HEADER_LEN = 5;
constexpr size_t MAX_MSG = 200; // SPEC-0005 #size

// Message types (SPEC-0005 #interfaces)
constexpr uint8_t T_GET = 0x01, T_REPLY = 0x02, T_SET = 0x03, T_ACTION = 0x04, T_RESULT = 0x05, T_ANNOUNCE = 0x06,
                  T_EVENT = 0x07;
// Amendment 3 (survey): a probe the target echoes with what it measured; own limit, not the GET budget.
constexpr uint8_t T_PROBE = 0x08, T_ECHO = 0x09;

// Control tags
constexpr uint8_t TAG_TIME = 0x01, TAG_MONO = 0x02, TAG_SECTIONS = 0x03, TAG_PAGE = 0x04, TAG_PAGES = 0x05,
                  TAG_SNAPSHOT = 0x06, TAG_RESULT = 0x07, TAG_RETRY_S = 0x08, TAG_TEXT = 0x09, TAG_ACTION = 0x0A,
                  TAG_ARG = 0x0B, TAG_SETTING = 0x0C, TAG_CFG = 0x0D, TAG_EVENT = 0x0E, TAG_APPLIED = 0x0F,
                  TAG_WAKE = 0x10;
constexpr uint8_t TAG_PROBE = 0x11, TAG_PAD = 0x12, TAG_RX = 0x13, TAG_NODE = 0x14;
constexpr size_t PROBE_LEN = 7;       // run u16, sent_ms u32, flags u8 (appended fields are copied back too)
constexpr size_t PAD_MAX_PROBE = 184;  // 5 + 9 + 2 + 184 = 200
constexpr size_t PAD_MAX_ECHO = 150;   // 5 + 9 + 10 + 22 + 2 + 150 = 198
constexpr uint8_t PROBE_ECHO_PAD = 0x01;
constexpr uint8_t RX_PKI = 0x01, RX_KROUTE = 0x02, RX_MQTT = 0x04;
constexpr uint8_t SECTION_FIRST = 0x20, SECTION_LAST = 0x3F;
constexpr size_t MAX_TEXT = 48;

// Result codes (tag 0x07)
enum Result : uint8_t {
    RES_OK = 0,
    RES_UNSUPPORTED_VERSION = 1,
    RES_UNKNOWN_ACTION = 3,
    RES_FAILED = 4,
    RES_BUSY = 5,
    RES_NOT_AUTHORISED = 6,
    RES_RATE_LIMITED = 7,
    RES_BAD_PAGE = 8,
    RES_UNKNOWN_SETTING = 9,
    RES_BAD_VALUE = 10,
    RES_REFUSED = 11,     // amendment 1: refused by policy (a hold, the ceiling)
    RES_UNSUPPORTED = 12, // amendment 1: not supported on this board or build
};

bool isPagedSection(uint8_t tag); // 0x23, 0x29, 0x2A, 0x2B, 0x2C

// ---- codec ----

enum class Error : uint8_t { OK = 0, TOO_SHORT, BAD_MAGIC, BAD_TLV, NO_SPACE };
const char *errorName(Error e);

struct Header {
    uint8_t version = 0;
    uint8_t type = 0;
    uint16_t requestId = 0;
};

/** Magic and length only; the caller decides what an unknown version or type means. */
Error parseHeader(const uint8_t *buf, size_t len, Header *h);

struct Tlv {
    uint8_t tag = 0;
    uint8_t len = 0;
    const uint8_t *v = nullptr;
};

/** Walks the TLVs after the header. next() is false at the end or on a malformed field (then bad() is true). */
class TlvReader
{
  public:
    TlvReader(const uint8_t *msg, size_t len) : p(msg + HEADER_LEN), end(msg + len), err(len < HEADER_LEN) {}
    bool next(Tlv *t);
    bool bad() const { return err; }
    /** True when every TLV is well formed (walks a copy). */
    static bool wellFormed(const uint8_t *msg, size_t len);

  private:
    const uint8_t *p;
    const uint8_t *end;
    bool err;
};

/** Builds one message into a caller buffer of at most MAX_MSG bytes. Any overflow sets !ok() and stops writing. */
class Writer
{
  public:
    Writer(uint8_t *buf, size_t cap) : b(buf), c(cap > MAX_MSG ? MAX_MSG : cap) {}
    bool header(uint8_t type, uint16_t requestId);
    bool tlv(uint8_t tag, const void *v, size_t n);
    bool tlvU8(uint8_t tag, uint8_t v) { return tlv(tag, &v, 1); }
    bool tlvU16(uint8_t tag, uint16_t v);
    bool tlvU32(uint8_t tag, uint32_t v);
    bool text(const char *s); // tag 0x09, cut to MAX_TEXT bytes

    // A TLV whose value is built in place (a section): open, put*, close. close() fills the length.
    bool open(uint8_t tag);
    bool put8(uint8_t v);
    bool put16(uint16_t v);
    bool put32(uint32_t v);
    bool putBytes(const void *v, size_t n);
    bool putStr(const char *s, size_t max); // len u8, then the bytes (SPEC-0005 #interfaces)
    bool close();

    size_t size() const { return ok_ ? n : 0; }
    size_t room() const { return c - n; }
    bool ok() const { return ok_; }
    /** Undo everything written after `mark` (a size() taken earlier). */
    void rewind(size_t mark)
    {
        if (mark <= n) {
            n = mark;
            ok_ = true;
            openAt = -1;
        }
    }

  private:
    bool need(size_t k);
    uint8_t *b;
    size_t c;
    size_t n = 0;
    bool ok_ = true;
    int openAt = -1;
};

// ---- authorisation (SPEC-0005 #security) ----

struct Key {
    uint8_t size = 0;
    uint8_t bytes[32] = {0};
};
constexpr int ADMIN_KEYS = 3;

/** Writes are acted on only when the packet arrived PKI-encrypted from a sender whose public key is one of the
 * node's admin keys: the same test as the stock AdminModule (AdminModule.cpp:97-103). */
bool authorised(bool pkiEncrypted, const uint8_t *senderKey, size_t senderKeyLen, const Key admin[ADMIN_KEYS]);

// ---- rate limiter (SPEC-0005 #rate-limits) ----

/** At most perMinute requests in any 60 s, and at most burst in any BURST_WINDOW_MS. The first request over the
 * limit is answered RESULT 7 with the seconds to wait; the next ones get nothing until a request is allowed again.
 * GET, SET and ACTION share the budget (amendment 1 #power-budget). */
class RateLimiter
{
  public:
    static constexpr uint32_t WINDOW_MS = 60000;
    static constexpr uint32_t BURST_WINDOW_MS = 10000;
    static constexpr uint8_t MAX_PER_MINUTE = 32;
    enum Verdict : uint8_t { ALLOW = 0, LIMITED_ANSWER, LIMITED_SILENT };

    RateLimiter(uint8_t perMinute = 6, uint8_t burst = 3) { configure(perMinute, burst); }
    bool configure(uint8_t perMinute, uint8_t burst); // false (and unchanged) when out of range
    Verdict check(uint32_t nowMs, uint16_t *retryS);
    uint8_t perMinute() const { return perMin; }
    uint8_t burst() const { return burstMax; }
    uint32_t limited = 0; // requests refused (answered or not); SPEC-0005 counter 9

  private:
    uint8_t perMin = 6, burstMax = 3;
    uint32_t t[MAX_PER_MINUTE] = {0}; // times of allowed requests, oldest first
    uint8_t count = 0;
    bool answered = false;
};

// ---- RAM overlay for live config changes (SPEC-0005 #power-fit) ----

/** Holds live values that must not reach flash. A field set in RAM keeps its saved value here; around every
 * save, toSaved() puts the saved values into the fields and toRam() puts the live ones back, so a save from any
 * path writes the saved value. Fields are plain memory of 1, 2 or 4 bytes (a config member). Used by setting 6
 * (TX power) and by SPEC-0003 P2 (the RAM-only preset switch). */
class Overlay
{
  public:
    static constexpr int SLOTS = 8;
    /** Write v into field now; the field's current value is kept as the saved one (the first time). */
    bool setRam(void *field, const void *v, uint8_t size);
    /** Write v into field and make it the saved value too (the caller saves); any RAM value is dropped. */
    void setSaved(void *field, const void *v, uint8_t size);
    /** Put the saved value back into field and forget it. False when field was not in RAM. */
    bool drop(void *field);
    void dropAll();
    bool isRam(const void *field) const;
    /** The saved value of field (or its current value when not in RAM). */
    void saved(const void *field, void *out, uint8_t size) const;
    int active() const;

    void toSaved(); // before a save
    void toRam();   // after it

  private:
    struct Slot {
        void *field = nullptr;
        uint8_t size = 0;
        uint8_t savedV[4] = {0};
        uint8_t ramV[4] = {0};
    };
    Slot *find(const void *field);
    const Slot *find(const void *field) const;
    Slot s[SLOTS];
    int depth = 0;
};

/** The one overlay for the node's config (NodeDB wraps its config save with it). */
Overlay &configOverlay();

/** Scope guard for a save: toSaved() now, toRam() when it goes out of scope. */
struct SavedScope {
    explicit SavedScope(Overlay &o) : ov(o) { ov.toSaved(); }
    ~SavedScope() { ov.toRam(); }
    Overlay &ov;
};

// ---- the registry and the dispatcher ----

/** Checks a setting value without changing anything: RES_OK or the result to answer. */
typedef uint8_t (*SettingCheck)(const uint8_t *v, uint8_t n, void *ctx);
/** Applies a checked value; may append TLVs (tag 0x0F applied) to the RESULT. Returns RES_OK or a failure. */
typedef uint8_t (*SettingApply)(const uint8_t *v, uint8_t n, Writer &result, void *ctx);
/** Runs an action; may append TLVs to the RESULT. */
typedef uint8_t (*ActionRun)(uint16_t arg, bool hasArg, Writer &result, void *ctx);
/** Writes a section's value (not its tag or length) with Writer::put*. False when it cannot (then length 0). */
typedef bool (*SectionEncode)(Writer &w, void *ctx);

class Registry
{
  public:
    static constexpr int MAX = 24;
    bool addSetting(uint8_t id, SettingCheck check, SettingApply apply, void *ctx = nullptr);
    bool addAction(uint8_t id, ActionRun run, void *ctx = nullptr);
    bool addSection(uint8_t tag, SectionEncode enc, void *ctx = nullptr);

    struct Setting {
        uint8_t id;
        SettingCheck check;
        SettingApply apply;
        void *ctx;
    };
    struct Action {
        uint8_t id;
        ActionRun run;
        void *ctx;
    };
    struct Section {
        uint8_t tag;
        SectionEncode enc;
        void *ctx;
    };
    const Setting *setting(uint8_t id) const;
    const Action *action(uint8_t id) const;
    const Section *section(uint8_t tag) const;

  private:
    Setting settings[MAX];
    Action actions[MAX];
    Section sections[MAX];
    int nSettings = 0, nActions = 0, nSections = 0;
};

struct Inbound {
    const uint8_t *payload = nullptr;
    size_t len = 0;
    bool toUs = true;          // unicast to this node; broadcasts are not answered in version 1
    bool pkiEncrypted = false; // decrypted with this node's private key
    const uint8_t *senderKey = nullptr;
    size_t senderKeyLen = 0;
    const Key *admin = nullptr; // ADMIN_KEYS entries
    uint32_t nowMs = 0;
    // What the radio saw (amendment 3 `rx`); the last hop into this node.
    int16_t rssi = 0;
    int16_t snrX4 = 0;
    uint8_t hopStart = 0, hopLimit = 0, relay = 0;
    bool viaKroute = false, viaMqtt = false;
};

/** This node's own figures for the ECHO `node` tag (amendment 3). */
struct NodeStats {
    uint32_t uptimeS = 0;
    uint16_t batteryMv = 0;
    uint16_t chUtilPm = 0, airTxPm = 0;
};
typedef void (*StatsFn)(NodeStats *s, void *ctx);

struct SurveyCounters {
    uint32_t echoes = 0;  // ECHOs sent since boot
    uint32_t probes = 0;  // PROBEs addressed to this node since boot, limited ones included
    uint16_t limited = 0; // PROBEs not echoed because of the probe limit (saturates)
};

struct Outbound {
    bool send = false;
    size_t len = 0;
    uint8_t buf[MAX_MSG];
};

struct Counters {
    uint32_t malformed = 0;    // SPEC-0005 counter 10
    uint32_t notAuthorised = 0;
    uint32_t ignored = 0;      // replies, broadcasts, other nodes' messages
};

class Dispatcher
{
  public:
    Registry registry;
    RateLimiter limiter;
    Counters counters;
    RateLimiter probeLimiter{20, 3}; // amendment 3 #survey-budget: 20 a minute, 3 in any 10 s, then silent
    SurveyCounters survey;
    StatsFn stats = nullptr;
    void *statsCtx = nullptr;
    /** One request in, at most one reply out (REPLY or RESULT, to the requester). */
    void handle(const Inbound &in, Outbound &out);

  private:
    void get(const Header &h, const Inbound &in, Outbound &out);
    void set(const Header &h, const Inbound &in, Outbound &out);
    void action(const Header &h, const Inbound &in, Outbound &out);
    void probe(const Header &h, const Inbound &in, Outbound &out);
};

/** A RESULT with just a code (and retry_s when nonzero). */
size_t encodeResult(uint8_t *buf, size_t cap, uint16_t requestId, uint8_t result, uint16_t retryS = 0);

} // namespace kmgmt
