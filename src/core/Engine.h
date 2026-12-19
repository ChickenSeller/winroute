#pragma once

#include "Capture.h"
#include "TrafficEditor.h"
#include "CertAuthority.h"
#include "FakeDns.h"
#include "FlowTable.h"
#include "Interceptor.h"
#include "IpBlacklist.h"
#include "IpBlocker.h"
#include "Profile.h"
#include "ProxyGateway.h"
#include "Relay.h"

#include <QObject>
#include <QThread>
#include <memory>

// Owns the proxification pipeline: interceptor (driver) -> flow table -> relay.
class Engine : public QObject {
    Q_OBJECT
public:
    explicit Engine(QObject *parent = nullptr);
    ~Engine() override;

    bool start(QString *error);
    void stop();
    bool isRunning() const { return m_running; }
    QString backendName() const;

    // The active interceptor backend: "netfilter" (default) or "windivert".
    // Persisted in QSettings under "backend/active". Switching stops the engine
    // and replaces the interceptor; the caller restarts it if it was running.
    QString backendKey() const { return m_backendKey; }
    bool setBackend(const QString &key, QString *error);

    void setProfile(const Profile &profile);
    RuleEnginePtr rules() const { return m_rules; }

    // Inbound proxy service (lets other machines reach the network through this
    // one). It runs in its own thread, independent of the capture backend, and
    // follows the current rules. Applies the given configuration: stops the
    // service, then starts it again if it is enabled. Returns false (error set)
    // when an enabled service cannot bind its port.
    bool applyGatewayConfig(const ProxyGateway::Config &config, QString *error);
    ProxyGateway *gateway() const { return m_gateway; }

    // The IP blacklist (a global setting, like the gateway), enforced by the
    // Windows Filtering Platform independently of the capture backend and of
    // whether capture is running. Takes effect at once. Returns false with
    // *error set when the platform refuses it.
    bool applyBlacklist(const IpBlacklist &blacklist, QString *error);
    int blacklistRuleCount() const { return m_blacklistRules; }
    // Whether its blocks are logged (Windows' net event collection is on).
    bool blacklistLogged() const { return m_blocker.logsBlockedTraffic(); }

    Relay *relay() const { return m_relay; }

    // Optional packet capture (off by default). Lives here, fed by the relay.
    Capture *capture() { return &m_capture; }
    // The local CA used for optional HTTPS decryption (off by default).
    CertAuthority *certAuthority() { return &m_certAuthority; }
    // Intercept and modify (off by default).
    TrafficEditor *trafficEditor() { return &m_trafficEditor; }
    void closeConnection(quint64 id) { m_relay->closeConnection(id); }
    void resetProxyFailures() { m_relay->resetProxyFailures(); }
    void setLocalDnsAvailable(bool available) { m_interceptor->setLocalDnsAvailable(available); }
    // The network changed: the relay's resolver reads the DNS servers again.
    void networkChanged();

private:
    FlowTable m_flows;
    TrafficEditor m_trafficEditor;
    Capture m_capture;
    CertAuthority m_certAuthority;
    FakeDns m_fakeDns;
    DnsCache m_dnsCache;
    QThread m_relayThread;
    Relay *m_relay = nullptr;
    QThread m_gatewayThread;
    ProxyGateway *m_gateway = nullptr;
    std::unique_ptr<Interceptor> m_interceptor;
    QString m_backendKey;
    RuleEnginePtr m_rules;
    IpBlocker m_blocker;
    int m_blacklistRules = 0;
    bool m_running = false;
};
