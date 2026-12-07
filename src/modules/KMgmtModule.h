#pragma once
// koldnet node management (SPEC-0005) on port 334: the one receive path. Requests go to the pure dispatcher
// (mesh/koldnet/KMgmt.h); its reply goes back to the requester on the channel key (port 334 is exempt from PKI,
// SPEC-0005 #security). Handlers register with kmgmtRegistry(): N1 sections, N2 settings and actions, N3 kpower.
#include "SinglePortModule.h"
#include "mesh/koldnet/KMgmt.h"

#if !MESHTASTIC_EXCLUDE_KMGMT

class KMgmtModule : public SinglePortModule
{
  public:
    KMgmtModule();
    kmgmt::Dispatcher dispatcher;
    /** A port-334 message that arrived inside KROUTE (SPEC-0005 amendment 3): handled as if received directly. */
    void handleInner(const meshtastic_MeshPacket &inner);

  protected:
    ProcessMessage handleReceived(const meshtastic_MeshPacket &mp) override;

  private:
    ProcessMessage handlePacket(const meshtastic_MeshPacket &mp, bool viaKroute);
};

extern KMgmtModule *kmgmtModule;

/** Where N1, N2 and N3 register their sections, settings and actions. Valid after setupModules(). */
kmgmt::Registry &kmgmtRegistry();

#endif
