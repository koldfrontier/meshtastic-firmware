// koldnet node management (SPEC-0005), pure logic. See KMgmt.h.
#include "KMgmt.h"

#include <string.h>

namespace kmgmt
{

bool isPagedSection(uint8_t tag)
{
    return tag == 0x23 || (tag >= 0x29 && tag <= 0x2C);
}

const char *errorName(Error e)
{
    switch (e) {
    case Error::OK:
        return "OK";
    case Error::TOO_SHORT:
        return "TOO_SHORT";
    case Error::BAD_MAGIC:
        return "BAD_MAGIC";
    case Error::BAD_TLV:
        return "BAD_TLV";
    case Error::NO_SPACE:
        return "NO_SPACE";
    }
    return "?";
}

// ---- codec ----

Error parseHeader(const uint8_t *buf, size_t len, Header *h)
{
    if (!buf || len < HEADER_LEN)
        return Error::TOO_SHORT;
    if (buf[0] != MAGIC)
        return Error::BAD_MAGIC;
    h->version = buf[1];
    h->type = buf[2];
    h->requestId = (uint16_t)(buf[3] | (buf[4] << 8));
    return Error::OK;
}

bool TlvReader::next(Tlv *t)
{
    if (err || p >= end)
        return false;
    if (end - p < 2 || (size_t)(end - p - 2) < p[1]) {
        err = true;
        return false;
    }
    t->tag = p[0];
    t->len = p[1];
    t->v = p + 2;
    p += 2 + t->len;
    return true;
}

bool TlvReader::wellFormed(const uint8_t *msg, size_t len)
{
    TlvReader r(msg, len);
    Tlv t;
    while (r.next(&t)) {
    }
    return !r.bad();
}

bool Writer::need(size_t k)
{
    if (!ok_ || n + k > c) {
        ok_ = false;
        return false;
    }
    return true;
}

bool Writer::header(uint8_t type, uint16_t requestId)
{
    n = 0;
    ok_ = true;
    openAt = -1;
    if (!need(HEADER_LEN))
        return false;
    b[0] = MAGIC;
    b[1] = VERSION;
    b[2] = type;
    b[3] = (uint8_t)requestId;
    b[4] = (uint8_t)(requestId >> 8);
    n = HEADER_LEN;
    return true;
}

bool Writer::tlv(uint8_t tag, const void *v, size_t len)
{
    if (openAt >= 0 || len > 255 || !need(2 + len)) {
        ok_ = false;
        return false;
    }
    b[n++] = tag;
    b[n++] = (uint8_t)len;
    if (len)
        memcpy(b + n, v, len);
    n += len;
    return true;
}

bool Writer::tlvU16(uint8_t tag, uint16_t v)
{
    uint8_t x[2] = {(uint8_t)v, (uint8_t)(v >> 8)};
    return tlv(tag, x, 2);
}

bool Writer::tlvU32(uint8_t tag, uint32_t v)
{
    uint8_t x[4] = {(uint8_t)v, (uint8_t)(v >> 8), (uint8_t)(v >> 16), (uint8_t)(v >> 24)};
    return tlv(tag, x, 4);
}

bool Writer::text(const char *s)
{
    size_t len = s ? strlen(s) : 0;
    if (len > MAX_TEXT)
        len = MAX_TEXT;
    return tlv(TAG_TEXT, s, len);
}

bool Writer::open(uint8_t tag)
{
    if (openAt >= 0 || !need(2))
        return false;
    b[n] = tag;
    b[n + 1] = 0;
    openAt = (int)n;
    n += 2;
    return true;
}

bool Writer::put8(uint8_t v)
{
    if (openAt < 0 || !need(1))
        return false;
    b[n++] = v;
    return true;
}

bool Writer::put16(uint16_t v)
{
    return put8((uint8_t)v) && put8((uint8_t)(v >> 8));
}

bool Writer::put32(uint32_t v)
{
    return put16((uint16_t)v) && put16((uint16_t)(v >> 16));
}

bool Writer::putBytes(const void *v, size_t len)
{
    if (openAt < 0 || !need(len))
        return false;
    if (len)
        memcpy(b + n, v, len);
    n += len;
    return true;
}

bool Writer::putStr(const char *s, size_t max)
{
    size_t len = s ? strlen(s) : 0;
    if (len > max)
        len = max;
    if (len > 255)
        len = 255;
    return put8((uint8_t)len) && putBytes(s, len);
}

bool Writer::close()
{
    if (openAt < 0 || !ok_)
        return false;
    size_t len = n - (size_t)openAt - 2;
    if (len > 255) {
        ok_ = false;
        return false;
    }
    b[openAt + 1] = (uint8_t)len;
    openAt = -1;
    return true;
}

// ---- authorisation ----

bool authorised(bool pkiEncrypted, const uint8_t *senderKey, size_t senderKeyLen, const Key admin[ADMIN_KEYS])
{
    if (!pkiEncrypted || !senderKey || senderKeyLen != 32 || !admin)
        return false;
    for (int i = 0; i < ADMIN_KEYS; i++)
        if (admin[i].size == 32 && memcmp(senderKey, admin[i].bytes, 32) == 0)
            return true;
    return false;
}

// ---- rate limiter ----

bool RateLimiter::configure(uint8_t perMinute, uint8_t burst)
{
    if (perMinute < 1 || perMinute > MAX_PER_MINUTE || burst < 1 || burst > perMinute)
        return false;
    perMin = perMinute;
    burstMax = burst;
    return true;
}

RateLimiter::Verdict RateLimiter::check(uint32_t nowMs, uint16_t *retryS)
{
    while (count && (uint32_t)(nowMs - t[0]) >= WINDOW_MS) {
        memmove(t, t + 1, (count - 1) * sizeof(t[0]));
        count--;
    }
    uint8_t inBurst = 0;
    for (uint8_t i = 0; i < count; i++)
        if ((uint32_t)(nowMs - t[i]) < BURST_WINDOW_MS)
            inBurst++;
    if (count < perMin && inBurst < burstMax) {
        if (count == MAX_PER_MINUTE) { // perMin was lowered below what is held
            memmove(t, t + 1, (count - 1) * sizeof(t[0]));
            count--;
        }
        t[count++] = nowMs;
        answered = false;
        if (retryS)
            *retryS = 0;
        return ALLOW;
    }
    limited++;
    uint32_t wait = 0;
    if (count >= perMin) {
        uint32_t w = WINDOW_MS - (uint32_t)(nowMs - t[count - perMin]);
        wait = w > wait ? w : wait;
    }
    if (inBurst >= burstMax) {
        uint32_t w = BURST_WINDOW_MS - (uint32_t)(nowMs - t[count - burstMax]);
        wait = w > wait ? w : wait;
    }
    if (retryS)
        *retryS = (uint16_t)((wait + 999) / 1000);
    if (answered)
        return LIMITED_SILENT;
    answered = true;
    return LIMITED_ANSWER;
}

// ---- overlay ----

Overlay::Slot *Overlay::find(const void *field)
{
    for (auto &x : s)
        if (x.field && x.field == field)
            return &x;
    return nullptr;
}

const Overlay::Slot *Overlay::find(const void *field) const
{
    for (auto &x : s)
        if (x.field && x.field == field)
            return &x;
    return nullptr;
}

bool Overlay::setRam(void *field, const void *v, uint8_t size)
{
    if (!field || !v || size < 1 || size > 4 || depth)
        return false;
    Slot *x = find(field);
    if (x && x->size != size)
        return false;
    if (!x) {
        for (auto &y : s)
            if (!y.field) {
                x = &y;
                break;
            }
        if (!x)
            return false;
        x->field = field;
        x->size = size;
        memcpy(x->savedV, field, size);
    }
    memcpy(field, v, size);
    return true;
}

void Overlay::setSaved(void *field, const void *v, uint8_t size)
{
    Slot *x = find(field);
    if (x)
        *x = Slot();
    if (field && v && size >= 1 && size <= 4)
        memcpy(field, v, size);
}

bool Overlay::drop(void *field)
{
    Slot *x = find(field);
    if (!x)
        return false;
    memcpy(field, x->savedV, x->size);
    *x = Slot();
    return true;
}

void Overlay::dropAll()
{
    for (auto &x : s)
        if (x.field)
            drop(x.field);
}

bool Overlay::isRam(const void *field) const
{
    return find(field) != nullptr;
}

void Overlay::saved(const void *field, void *out, uint8_t size) const
{
    const Slot *x = find(field);
    memcpy(out, x ? (const void *)x->savedV : field, size);
}

int Overlay::active() const
{
    int k = 0;
    for (auto &x : s)
        if (x.field)
            k++;
    return k;
}

void Overlay::toSaved()
{
    if (depth++)
        return;
    for (auto &x : s)
        if (x.field) {
            memcpy(x.ramV, x.field, x.size); // the live value, as the radio may have clamped it
            memcpy(x.field, x.savedV, x.size);
        }
}

void Overlay::toRam()
{
    if (!depth || --depth)
        return;
    for (auto &x : s)
        if (x.field)
            memcpy(x.field, x.ramV, x.size);
}

Overlay &configOverlay()
{
    static Overlay o;
    return o;
}

// ---- registry ----

bool Registry::addSetting(uint8_t id, SettingCheck check, SettingApply apply, void *ctx)
{
    if (nSettings >= MAX || !check || !apply || setting(id))
        return false;
    settings[nSettings++] = {id, check, apply, ctx};
    return true;
}

bool Registry::addAction(uint8_t id, ActionRun run, void *ctx)
{
    if (nActions >= MAX || !run || action(id))
        return false;
    actions[nActions++] = {id, run, ctx};
    return true;
}

bool Registry::addSection(uint8_t tag, SectionEncode enc, void *ctx)
{
    if (nSections >= MAX || !enc || tag < SECTION_FIRST || tag > SECTION_LAST || section(tag))
        return false;
    sections[nSections++] = {tag, enc, ctx};
    return true;
}

const Registry::Setting *Registry::setting(uint8_t id) const
{
    for (int i = 0; i < nSettings; i++)
        if (settings[i].id == id)
            return &settings[i];
    return nullptr;
}

const Registry::Action *Registry::action(uint8_t id) const
{
    for (int i = 0; i < nActions; i++)
        if (actions[i].id == id)
            return &actions[i];
    return nullptr;
}

const Registry::Section *Registry::section(uint8_t tag) const
{
    for (int i = 0; i < nSections; i++)
        if (sections[i].tag == tag)
            return &sections[i];
    return nullptr;
}

// ---- dispatcher ----

size_t encodeResult(uint8_t *buf, size_t cap, uint16_t requestId, uint8_t result, uint16_t retryS)
{
    Writer w(buf, cap);
    w.header(T_RESULT, requestId);
    w.tlvU8(TAG_RESULT, result);
    if (retryS)
        w.tlvU16(TAG_RETRY_S, retryS);
    return w.size();
}

static void reply(Outbound &out, uint16_t rid, uint8_t result, uint16_t retryS = 0)
{
    out.len = encodeResult(out.buf, sizeof(out.buf), rid, result, retryS);
    out.send = out.len > 0;
}

void Dispatcher::handle(const Inbound &in, Outbound &out)
{
    out.send = false;
    out.len = 0;
    Header h;
    if (parseHeader(in.payload, in.len, &h) != Error::OK) {
        counters.malformed++;
        return;
    }
    if (h.type == T_PROBE) {
        probe(h, in, out);
        return;
    }
    bool request = h.type == T_GET || h.type == T_SET || h.type == T_ACTION;
    if (!request) {
        if ((h.type >= T_REPLY && h.type <= T_EVENT) || h.type == T_ECHO)
            counters.ignored++; // another node's reply, announce or event
        else
            counters.malformed++; // unknown type: dropped (SPEC-0001 #format)
        return;
    }
    if (!in.toUs) {
        counters.ignored++; // no broadcast GET in version 1
        return;
    }
    uint16_t retryS = 0;
    RateLimiter::Verdict v = limiter.check(in.nowMs, &retryS);
    if (v == RateLimiter::LIMITED_SILENT)
        return;
    if (v == RateLimiter::LIMITED_ANSWER) {
        reply(out, h.requestId, RES_RATE_LIMITED, retryS ? retryS : 1);
        return;
    }
    if (h.version != VERSION) {
        reply(out, h.requestId, RES_UNSUPPORTED_VERSION);
        return;
    }
    if (!TlvReader::wellFormed(in.payload, in.len)) {
        counters.malformed++;
        return;
    }
    if (h.type == T_GET)
        get(h, in, out);
    else if (h.type == T_SET)
        set(h, in, out);
    else
        action(h, in, out);
}

void Dispatcher::get(const Header &h, const Inbound &in, Outbound &out)
{
    uint8_t want[32];
    size_t nWant = 0;
    uint8_t page = 0;
    TlvReader r(in.payload, in.len);
    Tlv t;
    while (r.next(&t)) {
        if (t.tag == TAG_SECTIONS) {
            for (uint8_t i = 0; i < t.len && nWant < sizeof(want); i++)
                want[nWant++] = t.v[i];
        } else if (t.tag == TAG_PAGE && t.len == 1) {
            page = t.v[0];
        }
    }
    if (!nWant) {
        reply(out, h.requestId, RES_BAD_VALUE);
        return;
    }
    int paged = 0;
    for (size_t i = 0; i < nWant; i++)
        if (isPagedSection(want[i]))
            paged++;
    // N0: one page. Paging (N1) replaces this check with the paged section's pages.
    if (paged > 1 || page != 0) {
        reply(out, h.requestId, RES_BAD_PAGE);
        return;
    }
    Writer w(out.buf, sizeof(out.buf));
    w.header(T_REPLY, h.requestId);
    w.tlvU8(TAG_PAGE, 0);
    w.tlvU8(TAG_PAGES, 1);
    w.tlvU16(TAG_SNAPSHOT, 0);
    for (size_t i = 0; i < nWant; i++) {
        uint8_t tag = want[i];
        if (tag < SECTION_FIRST || tag > SECTION_LAST)
            continue;
        size_t mark = w.size();
        const Registry::Section *s = registry.section(tag);
        w.open(tag);
        if (s && !s->enc(w, s->ctx)) {
            w.rewind(mark);
            w.open(tag); // the build cannot fill it now: length 0
        }
        if (!w.close()) {
            w.rewind(mark); // does not fit: left for the next page (N1)
            break;
        }
    }
    out.len = w.size();
    out.send = out.len > 0;
}

static const uint8_t CFG_SETTING = 0; // the `cfg` tag is handled by the setting registered under id 0 (N2)

void Dispatcher::set(const Header &h, const Inbound &in, Outbound &out)
{
    if (!authorised(in.pkiEncrypted, in.senderKey, in.senderKeyLen, in.admin)) {
        counters.notAuthorised++;
        reply(out, h.requestId, RES_NOT_AUTHORISED);
        return;
    }
    // First check every setting, so a SET changes nothing unless all of it is valid.
    int n = 0;
    TlvReader r(in.payload, in.len);
    Tlv t;
    while (r.next(&t)) {
        const Registry::Setting *s = nullptr;
        const uint8_t *v = t.v;
        uint8_t len = t.len;
        if (t.tag == TAG_SETTING) {
            if (len < 1) {
                reply(out, h.requestId, RES_BAD_VALUE);
                return;
            }
            s = registry.setting(v[0]);
            v++;
            len--;
        } else if (t.tag == TAG_CFG) {
            s = registry.setting(CFG_SETTING);
        } else {
            continue;
        }
        if (!s) {
            reply(out, h.requestId, RES_UNKNOWN_SETTING);
            return;
        }
        uint8_t c = s->check(v, len, s->ctx);
        if (c != RES_OK) {
            reply(out, h.requestId, c);
            return;
        }
        n++;
    }
    if (!n) {
        reply(out, h.requestId, RES_BAD_VALUE);
        return;
    }
    Writer w(out.buf, sizeof(out.buf));
    w.header(T_RESULT, h.requestId);
    w.tlvU8(TAG_RESULT, RES_OK);
    const size_t resultAt = HEADER_LEN + 2;
    TlvReader a(in.payload, in.len);
    while (a.next(&t)) {
        const Registry::Setting *s = nullptr;
        const uint8_t *v = t.v;
        uint8_t len = t.len;
        if (t.tag == TAG_SETTING) {
            s = registry.setting(v[0]);
            v++;
            len--;
        } else if (t.tag == TAG_CFG) {
            s = registry.setting(CFG_SETTING);
        } else {
            continue;
        }
        size_t mark = w.size();
        uint8_t res = s->apply(v, len, w, s->ctx);
        if (!w.ok())
            w.rewind(mark);
        if (res != RES_OK) {
            out.buf[resultAt] = res;
            break;
        }
    }
    out.len = w.size();
    out.send = out.len > 0;
}

void Dispatcher::action(const Header &h, const Inbound &in, Outbound &out)
{
    if (!authorised(in.pkiEncrypted, in.senderKey, in.senderKeyLen, in.admin)) {
        counters.notAuthorised++;
        reply(out, h.requestId, RES_NOT_AUTHORISED);
        return;
    }
    int id = -1;
    bool hasArg = false;
    uint16_t arg = 0;
    TlvReader r(in.payload, in.len);
    Tlv t;
    while (r.next(&t)) {
        if (t.tag == TAG_ACTION && t.len == 1)
            id = t.v[0];
        else if (t.tag == TAG_ARG && t.len == 2) {
            arg = (uint16_t)(t.v[0] | (t.v[1] << 8));
            hasArg = true;
        }
    }
    if (id < 0) {
        reply(out, h.requestId, RES_BAD_VALUE);
        return;
    }
    const Registry::Action *x = registry.action((uint8_t)id);
    if (!x) {
        reply(out, h.requestId, RES_UNKNOWN_ACTION);
        return;
    }
    Writer w(out.buf, sizeof(out.buf));
    w.header(T_RESULT, h.requestId);
    w.tlvU8(TAG_RESULT, RES_OK);
    size_t mark = w.size();
    uint8_t res = x->run(arg, hasArg, w, x->ctx);
    if (!w.ok())
        w.rewind(mark);
    out.buf[HEADER_LEN + 2] = res;
    out.len = w.size();
    out.send = out.len > 0;
}

// Amendment 3 (#survey): one ECHO for each PROBE addressed to this node, within the probe limit; silent otherwise.
void Dispatcher::probe(const Header &h, const Inbound &in, Outbound &out)
{
    if (!in.toUs) {
        counters.ignored++; // never echo a broadcast
        return;
    }
    survey.probes++;
    uint16_t retryS = 0;
    if (probeLimiter.check(in.nowMs, &retryS) != RateLimiter::ALLOW) {
        if (survey.limited < 0xFFFF)
            survey.limited++;
        return;
    }
    if (h.version != VERSION) {
        reply(out, h.requestId, RES_UNSUPPORTED_VERSION);
        return;
    }
    if (!TlvReader::wellFormed(in.payload, in.len)) {
        counters.malformed++;
        return;
    }
    Tlv probeTag, padTag;
    bool haveProbe = false, havePad = false;
    TlvReader r(in.payload, in.len);
    Tlv t;
    while (r.next(&t)) {
        if (t.tag == TAG_PROBE && !haveProbe) {
            probeTag = t;
            haveProbe = true;
        } else if (t.tag == TAG_PAD && !havePad) {
            padTag = t;
            havePad = true;
        }
    }
    if (!haveProbe || probeTag.len < PROBE_LEN || (havePad && padTag.len > PAD_MAX_PROBE)) {
        counters.malformed++;
        return;
    }
    // Never mind the GET-sized copy: the probe tag is at most 255 bytes, and the writer caps the whole at MAX_MSG.
    size_t probeLen = probeTag.len > 32 ? 32 : probeTag.len;
    uint8_t flags = probeTag.v[6];

    NodeStats st;
    if (stats)
        stats(&st, statsCtx);
    uint8_t rxFlags = (in.pkiEncrypted ? RX_PKI : 0) | (in.viaKroute ? RX_KROUTE : 0) | (in.viaMqtt ? RX_MQTT : 0);

    Writer w(out.buf, sizeof(out.buf));
    w.header(T_ECHO, h.requestId);
    w.tlv(TAG_PROBE, probeTag.v, probeLen);
    w.open(TAG_RX);
    w.put16((uint16_t)in.rssi);
    w.put16((uint16_t)in.snrX4);
    w.put8(in.hopStart);
    w.put8(in.hopLimit);
    w.put8(in.relay);
    w.put8(rxFlags);
    w.close();
    w.open(TAG_NODE);
    w.put32(st.uptimeS);
    w.put32(survey.echoes + 1); // this echo counted
    w.put32(survey.probes);
    w.put16(survey.limited);
    w.put16(st.batteryMv);
    w.put16(st.chUtilPm);
    w.put16(st.airTxPm);
    w.close();
    if ((flags & PROBE_ECHO_PAD) && havePad && padTag.len) {
        size_t n = padTag.len > PAD_MAX_ECHO ? PAD_MAX_ECHO : padTag.len;
        if (n + 2 > w.room())
            n = w.room() >= 2 ? w.room() - 2 : 0;
        if (n)
            w.tlv(TAG_PAD, padTag.v, n);
    }
    if (!w.ok())
        return;
    survey.echoes++;
    out.len = w.size();
    out.send = true;
}
} // namespace kmgmt
