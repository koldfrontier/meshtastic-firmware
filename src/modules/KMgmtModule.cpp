// koldnet node management (SPEC-0005): the firmware glue around kmgmt::Dispatcher.
#include "KMgmtModule.h"

#if !MESHTASTIC_EXCLUDE_KMGMT

#include "MeshService.h"
#include "NodeDB.h"
#include "configuration.h"
#include "main.h"
#include <Arduino.h>
#include <string.h>

KMgmtModule *kmgmtModule;

kmgmt::Registry &kmgmtRegistry()
{
    return kmgmtModule->dispatcher.registry;
}

KMgmtModule::KMgmtModule() : SinglePortModule("kmgmt", (meshtastic_PortNum)kmgmt::PORT) {}

ProcessMessage KMgmtModule::handleReceived(const meshtastic_MeshPacket &mp)
{
    if (isFromUs(&mp))
        return ProcessMessage::CONTINUE; // our own replies and announces, seen on the way out

    kmgmt::Key admin[kmgmt::ADMIN_KEYS];
    for (int i = 0; i < kmgmt::ADMIN_KEYS; i++) { // by size, as AdminModule.cpp:97-103 (not admin_key_count)
        admin[i].size = (uint8_t)config.security.admin_key[i].size;
        memcpy(admin[i].bytes, config.security.admin_key[i].bytes, sizeof(admin[i].bytes));
    }

    kmgmt::Inbound in;
    in.payload = mp.decoded.payload.bytes;
    in.len = mp.decoded.payload.size;
    in.toUs = isToUs(&mp) && !isBroadcast(mp.to);
    in.pkiEncrypted = mp.pki_encrypted;
    in.senderKey = mp.public_key.bytes;
    in.senderKeyLen = mp.public_key.size;
    in.admin = admin;
    in.nowMs = millis();

    static kmgmt::Outbound out; // 200 bytes; off the stack
    dispatcher.handle(in, out);

    kmgmt::Header h;
    kmgmt::parseHeader(in.payload, in.len, &h);
    if (!out.send) {
        LOG_DEBUG("koldnet KMGMT: type 0x%02x id %u from 0x%08x, no reply (malformed %u, ignored %u, limited %u)", h.type,
                  h.requestId, mp.from, dispatcher.counters.malformed, dispatcher.counters.ignored,
                  dispatcher.limiter.limited);
        // Not ours to answer: a REPLY, RESULT, ANNOUNCE or EVENT for the client behind this node (the SPEC-0005 service
        // asks through a node's API), or a request dropped here. CONTINUE lets RoutingModule hand it to the API;
        // STOP hid every answer from that client (TASK-20261201-01).
        return ProcessMessage::CONTINUE;
    }

    meshtastic_MeshPacket *p = allocDataPacket();
    if (!p)
        return ProcessMessage::STOP;
    p->to = getFrom(&mp);
    p->channel = mp.channel;
    p->want_ack = false;
    p->pki_encrypted = false;
    memcpy(p->decoded.payload.bytes, out.buf, out.len);
    p->decoded.payload.size = out.len;
    LOG_INFO("koldnet KMGMT: type 0x%02x id %u from 0x%08x pki %d -> type 0x%02x, %u bytes", h.type, h.requestId, mp.from,
             mp.pki_encrypted, out.buf[2], (unsigned)out.len);
    service->sendToMesh(p);
    return ProcessMessage::STOP;
}

#endif
