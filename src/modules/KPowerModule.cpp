// koldnet SPEC-0005 amendment 1, phase N3a: TX power over port 334 (see KPowerModule.h).
#include "KPowerModule.h"

#if !MESHTASTIC_EXCLUDE_KMGMT

#include "KMgmtModule.h"
#include "MeshService.h"
#include "NodeDB.h"
#include "configuration.h"
#include "detect/LoRaRadioType.h"
#include "mesh/MeshRadio.h"

KPowerModule *kpowerModule;

namespace
{
constexpr uint8_t SETTING_TX_POWER = 6, SETTING_TX_CEILING = 7;
constexpr uint8_t ACTION_DROP_RAM = 6;
constexpr uint8_t SECTION_TXPOWER = 0x2E;

// The gain between the chip and the antenna. A board with a gain curve (NUM_PA_POINTS) or a front-end module is
// not handled in N3a: setting 6 answers RESULT 12 there. configuration.h always defines NUM_PA_POINTS (1 by
// default), TX_GAIN_LORA (0) and HAS_LORA_FEM (0); a curve is more than one point.
#if NUM_PA_POINTS > 1 || HAS_LORA_FEM
constexpr bool GAIN_IS_CURVE = true;
constexpr uint8_t PA_GAIN = 0;
#else
constexpr bool GAIN_IS_CURVE = false;
constexpr uint8_t PA_GAIN = TX_GAIN_LORA;
#endif

kpower::Chip chipNow()
{
    switch (radioType) {
    case RF95_RADIO:
        return kpower::CHIP_SX1276;
    case SX1262_RADIO:
        return kpower::CHIP_SX1262;
    default:
        return kpower::CHIP_UNKNOWN;
    }
}

void *txField()
{
    return &config.lora.tx_power;
}

int8_t savedTx()
{
    decltype(config.lora.tx_power) v = 0;
    kmgmt::configOverlay().saved(txField(), &v, sizeof(v));
    return (int8_t)v;
}

} // namespace

KPowerModule::KPowerModule()
{
    kmgmt::Registry &r = kmgmtRegistry();
    bool ok = r.addSetting(SETTING_TX_POWER, txCheck, txApply, this) &&
              r.addSetting(SETTING_TX_CEILING, ceilingCheck, ceilingApply, this) &&
              r.addAction(ACTION_DROP_RAM, dropRam, this) && r.addSection(SECTION_TXPOWER, txSection, this);
    kpower::TxLimits lim = limits();
    LOG_INFO("koldnet KPOWER: chip %u, pa gain %u%s, region limit %d, ceiling %d, tx %d dBm (%s)", lim.caps.chip, lim.paGain,
             GAIN_IS_CURVE ? " (curve: setting 6 unsupported)" : "", lim.regionLimit, lim.ceiling, config.lora.tx_power,
             ok ? "registered" : "REGISTRY FULL");
}

kpower::TxLimits KPowerModule::limits() const
{
    kpower::TxLimits lim;
    lim.caps = kpower::capsFor(chipNow());
    lim.paGain = PA_GAIN;
    lim.regionLimit = myRegion ? (int8_t)myRegion->powerLimit : 0;
    lim.ceiling = ceiling;
    return lim;
}

kpower::TxState KPowerModule::txState() const
{
    kpower::TxState s;
    int8_t now = (int8_t)config.lora.tx_power;
    s.inEffect = now ? now : limits().regionLimit; // 0 means the region limit (RadioInterface::applyModemConfig)
    s.saved = savedTx();
    s.ramValue = kmgmt::configOverlay().isRam(txField());
    s.radioErr = 0; // the RadioLib status is not exposed by the radio interface yet (TASK-20261130-07)
    return s;
}

uint8_t KPowerModule::txCheck(const uint8_t *v, uint8_t n, void *ctx)
{
    KPowerModule *self = (KPowerModule *)ctx;
    kpower::TxRequest req;
    uint8_t res = kpower::decodeTx(v, n, &req);
    if (res != kmgmt::RES_OK)
        return res;
    // A live change on a board with PA gain skips the gain correction in the stock path (TASK-20261130-08), and a
    // gain curve is not modelled here: refuse rather than put the antenna value on the chip.
    if (GAIN_IS_CURVE || PA_GAIN != 0)
        return kmgmt::RES_UNSUPPORTED;
    return kpower::checkTx(req.dbm, self->limits()).result;
}

uint8_t KPowerModule::txApply(const uint8_t *v, uint8_t n, kmgmt::Writer &result, void *ctx)
{
    KPowerModule *self = (KPowerModule *)ctx;
    kpower::TxRequest req;
    if (kpower::decodeTx(v, n, &req) != kmgmt::RES_OK)
        return kmgmt::RES_BAD_VALUE;
    decltype(config.lora.tx_power) val = req.dbm;
    kmgmt::Overlay &ov = kmgmt::configOverlay();
    if (req.persist) {
        ov.setSaved(txField(), &val, sizeof(val));
        service->reloadConfig(SEGMENT_CONFIG); // retunes the radio and saves
    } else {
        if (!ov.setRam(txField(), &val, sizeof(val)))
            return kmgmt::RES_FAILED; // overlay full
        service->configChanged.notifyObservers(NULL); // retunes the radio; nothing is saved
    }
    kpower::TxVerdict vd = kpower::checkTx(req.dbm, self->limits());
    kpower::TxState s = self->txState();
    LOG_INFO("koldnet KPOWER: tx power %d dBm at the antenna (chip %d), %s; saved %d", s.inEffect, vd.chipDbm,
             req.persist ? "saved" : "RAM", s.saved);
    kpower::appendApplied(result, s.inEffect, vd.chipDbm, s.radioErr, 0);
    return kmgmt::RES_OK;
}

uint8_t KPowerModule::ceilingCheck(const uint8_t *v, uint8_t n, void *ctx)
{
    int8_t d;
    return kpower::decodeCeiling(v, n, ((KPowerModule *)ctx)->limits(), &d);
}

uint8_t KPowerModule::ceilingApply(const uint8_t *v, uint8_t n, kmgmt::Writer &result, void *ctx)
{
    (void)result;
    KPowerModule *self = (KPowerModule *)ctx;
    int8_t d;
    uint8_t res = kpower::decodeCeiling(v, n, self->limits(), &d);
    if (res != kmgmt::RES_OK)
        return res;
    self->ceiling = d;
    LOG_INFO("koldnet KPOWER: tx ceiling %d dBm (RAM until reboot)", d);
    return kmgmt::RES_OK;
}

uint8_t KPowerModule::dropRam(uint16_t arg, bool hasArg, kmgmt::Writer &result, void *ctx)
{
    (void)arg;
    (void)hasArg;
    KPowerModule *self = (KPowerModule *)ctx;
    if (kmgmt::configOverlay().drop(txField()))
        service->configChanged.notifyObservers(NULL);
    kpower::TxState s = self->txState();
    kpower::TxLimits lim = self->limits();
    LOG_INFO("koldnet KPOWER: RAM overrides dropped, tx %d dBm", s.inEffect);
    kpower::appendApplied(result, s.inEffect, (int8_t)(s.inEffect - lim.paGain), s.radioErr, 0);
    return kmgmt::RES_OK;
}

bool KPowerModule::txSection(kmgmt::Writer &w, void *ctx)
{
    KPowerModule *self = (KPowerModule *)ctx;
    return kpower::encodeTxSection(w, self->txState(), self->limits());
}

#endif
