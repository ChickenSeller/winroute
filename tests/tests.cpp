// Self-contained tests for the core library: profile IO, rule matching,
// DNS messages and the proxy protocol handshakes (against in-process proxies).

#include "core/Capture.h"
#include "core/ProcessInfo.h"
#include "core/CertAuthority.h"
#include "core/DnsClient.h"
#include "core/DnsMessage.h"
#include "core/IpBlacklist.h"
#include "core/IpBlocker.h"
#include "core/FakeDns.h"
#include "core/FlowTable.h"
#include "core/HttpParse.h"
#include "core/Logger.h"
#include "core/NetInterfaces.h"
#include "core/LoopGuard.h"
#include "core/TlsHello.h"
#include "core/ScriptBackend.h"
#include "core/TrafficEditor.h"
#include "core/TrafficStream.h"
#include "core/Profile.h"
#include "core/ProxyConnector.h"
#include "core/ProxyDns.h"
#include "core/ProxyGateway.h"
#include "core/Relay.h"
#include "core/RuleEngine.h"
#include "core/UdpRelaySession.h"
#include "core/Utils.h"
#include "core/WinDivertPacket.h"

#include <QCoreApplication>
#include <QNetworkProxyFactory>
#include <QElapsedTimer>
#include <QThread>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QTcpServer>
#include <QTcpSocket>
#include <QTemporaryDir>
#include <QSslSocket>
#include <QSslCertificate>
#include <QSslConfiguration>
#include <QSslKey>
#include <QUdpSocket>
#include <QtEndian>
#include <cstdio>
#include <cstring>

#include <openssl/bio.h>
#include <openssl/pem.h>
#include <openssl/x509.h>
#include <openssl/x509v3.h>

static int g_failures = 0;
static int g_checks = 0;

#define CHECK(cond)                                                                 \
    do {                                                                            \
        ++g_checks;                                                                 \
        if (!(cond)) {                                                              \
            ++g_failures;                                                           \
            std::fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);    \
        }                                                                           \
    } while (0)

// ---- profile ---------------------------------------------------------------

static const char *kProxifierProfile = R"(<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<ProxifierProfile version="102" platform="Windows" product_id="0" product_minver="400">
	<Options>
		<Resolve>
			<AutoModeDetection enabled="true" />
			<ViaProxy enabled="false" />
			<BlockNonATypes enabled="false" />
			<ExclusionList OnlyFromListMode="false">%ComputerName%; localhost; *.local</ExclusionList>
			<DnsUdpMode>0</DnsUdpMode>
		</Resolve>
		<Encryption mode="basic" />
		<ConnectionLoopDetection enabled="true" resolve="true" />
		<Udp mode="mode_bypass" />
		<LeakPreventionMode enabled="false" />
		<ProcessOtherUsers enabled="false" />
		<ProcessServices enabled="false" />
		<HandleDirectConnections enabled="false" />
		<HttpProxiesSupport enabled="false" />
	</Options>
	<ProxyList>
		<Proxy id="100" type="SOCKS5">
			<Options>48</Options>
			<Port>1551</Port>
			<Address>100.76.71.103</Address>
		</Proxy>
	</ProxyList>
	<ChainList />
	<RuleList>
		<Rule enabled="true">
			<Action type="Direct" />
			<Targets>localhost; 127.0.0.1; %ComputerName%</Targets>
			<Name>Localhost</Name>
		</Rule>
		<Rule enabled="true">
			<Action type="Proxy">100</Action>
			<Applications>parsecd.exe; pservice.exe</Applications>
			<Name>新建</Name>
		</Rule>
		<Rule enabled="true">
			<Action type="Direct" />
			<Name>Default</Name>
		</Rule>
	</RuleList>
</ProxifierProfile>
)";

static void testProfile()
{
    Profile p;
    QString err;
    CHECK(p.fromXml(QByteArray(kProxifierProfile), &err));
    CHECK(p.proxies.size() == 1);
    CHECK(p.proxies[0].id == 100);
    CHECK(p.proxies[0].type == ProxyType::Socks5);
    CHECK(p.proxies[0].address == "100.76.71.103");
    CHECK(p.proxies[0].port == 1551);
    CHECK(p.rules.size() == 3);
    CHECK(p.rules[1].name == QString::fromUtf8("新建"));
    CHECK(p.rules[1].action.type == ActionType::Proxy && p.rules[1].action.id == 100);
    CHECK(p.options.dnsExclusionList == "%ComputerName%; localhost; *.local");
    CHECK(p.options.encryption == PasswordEncryption::Basic);

    // add a chain and an authenticated proxy, then round-trip
    ProxyServer https;
    https.id = p.nextId();
    https.type = ProxyType::Https;
    https.address = "proxy.example.com";
    https.port = 3128;
    https.authEnabled = true;
    https.username = "user";
    https.password = "p@ss word";
    p.proxies << https;
    ProxyChain chain;
    chain.id = p.nextId();
    chain.name = "Office";
    chain.type = ChainType::Redundancy;
    chain.members << ChainMember{100, true} << ChainMember{https.id, false};
    p.chains << chain;
    p.rules[0].ports = "80; 8000-9000";
    p.rules[1].action = {ActionType::Chain, chain.id};

    for (PasswordEncryption mode : {PasswordEncryption::Disabled, PasswordEncryption::Basic, PasswordEncryption::User}) {
        p.options.encryption = mode;
        Profile q;
        CHECK(q.fromXml(p.toXml(), &err));
        CHECK(q.proxies.size() == 2);
        CHECK(q.proxies[1].password == "p@ss word");
        CHECK(q.proxies[1].username == "user");
        CHECK(q.proxies[1].type == ProxyType::Https);
        CHECK(q.chains.size() == 1);
        CHECK(q.chains[0].type == ChainType::Redundancy);
        CHECK(q.chains[0].members.size() == 2 && !q.chains[0].members[1].enabled);
        CHECK(q.rules[1].action.type == ActionType::Chain && q.rules[1].action.id == chain.id);
        CHECK(q.rules[0].ports == "80; 8000-9000");
        CHECK(q.rules[1].name == QString::fromUtf8("新建"));
    }

    // Application names with spaces must be quoted on export, or Proxifier
    // rejects the profile ("Unexpected blank space found"). The quotes must be
    // literal: Proxifier does not decode &quot;. They round-trip back unquoted,
    // and a plain name is left as-is.
    p.rules[1].applications = "chrome.exe; C:\\Program Files\\App\\a b.exe";
    const QByteArray xml = p.toXml();
    CHECK(xml.contains("\"C:\\Program Files\\App\\a b.exe\""));
    CHECK(!xml.contains("&quot;"));
    Profile q;
    CHECK(q.fromXml(xml, &err));
    CHECK(q.rules[1].applications == "chrome.exe; \"C:\\Program Files\\App\\a b.exe\"");
    CHECK(util::splitList(q.rules[1].applications)
          == (QStringList{"chrome.exe", "C:\\Program Files\\App\\a b.exe"}));
}

static void testYamlProfile()
{
    // Build a varied profile, then round-trip it through the native YAML format.
    Profile p = Profile::createDefault();
    CHECK(!p.options.dnsAutoDetect);   // new profiles default to manual mode, off
    CHECK(!p.options.dnsViaProxy);
    p.options.dnsViaProxy = true;      // but the format must carry any value
    p.options.dnsExclusionList = "%ComputerName%; localhost; *.local; *.corp";
    p.options.dnsDirectProxyId = 100;
    p.options.dnsProxyServer = "1.1.1.1:53";
    p.options.logDns = true;
    p.options.udpMode = "mode_proxy";
    p.options.handleDirectConnections = true;
    p.options.encryption = PasswordEncryption::Basic;

    ProxyServer s5;
    s5.id = 100;
    s5.type = ProxyType::Socks5;
    s5.address = "127.0.0.1";
    s5.port = 1080;
    ProxyServer https;
    https.id = 101;
    https.type = ProxyType::Https;
    https.address = "proxy.example.com";
    https.port = 3128;
    https.authEnabled = true;
    https.username = "user";
    https.password = "p@ss word";
    https.useHostname = false;
    p.proxies << s5 << https;

    ProxyChain chain;
    chain.id = 200;
    chain.name = "Office";
    chain.type = ChainType::Redundancy;
    chain.members << ChainMember{100, true} << ChainMember{101, false};
    chain.redundancyTimeout = 7;
    chain.redundancyRecheckSec = 45;
    p.chains << chain;

    Rule r1;
    r1.name = "web";
    r1.applications = "chrome.exe; \"C:\\a b\\c.exe\"";
    r1.targets = "*.example.com";
    r1.ports = "80; 443";
    r1.action = {ActionType::Proxy, 101};
    r1.action.interfaceId = "{1D741CCB-726B-4AEB-A0C7-B816F1F8DC3D}";
    r1.action.skipIfInterfaceDown = true;
    r1.resolve = DnsResolve::Proxy;
    r1.resolveProxyId = 200;
    r1.protocol = Protocol::Udp;
    Rule def;
    def.name = "Default";
    def.action.type = ActionType::Direct;
    p.rules.clear();
    p.rules << r1 << def;

    QString err;
    Profile q;
    CHECK(q.fromYaml(p.toYaml(), &err));
    if (!err.isEmpty())
        std::printf("yaml error: %s\n", err.toLocal8Bit().constData());
    // options
    CHECK(q.options.dnsViaProxy && !q.options.dnsAutoDetect);
    CHECK(q.options.dnsExclusionList == "%ComputerName%; localhost; *.local; *.corp");
    CHECK(q.options.dnsDirectProxyId == 100);
    CHECK(q.options.dnsProxyServer == "1.1.1.1:53");
    CHECK(q.options.logDns);
    CHECK(q.options.udpMode == "mode_proxy");
    CHECK(q.options.handleDirectConnections);
    CHECK(q.options.encryption == PasswordEncryption::Basic);
    // proxies, including an encoded then decoded password
    CHECK(q.proxies.size() == 2);
    CHECK(q.proxies[0].id == 100 && q.proxies[0].address == "127.0.0.1" && q.proxies[0].port == 1080);
    CHECK(q.proxies[1].type == ProxyType::Https && q.proxies[1].authEnabled);
    CHECK(q.proxies[1].username == "user" && q.proxies[1].password == "p@ss word");
    CHECK(!q.proxies[1].useHostname);
    // chain
    CHECK(q.chains.size() == 1 && q.chains[0].type == ChainType::Redundancy);
    CHECK(q.chains[0].members.size() == 2 && q.chains[0].members[0].proxyId == 100
          && !q.chains[0].members[1].enabled);
    CHECK(q.chains[0].redundancyTimeout == 7 && q.chains[0].redundancyRecheckSec == 45);
    // rules
    CHECK(q.rules.size() == 2);
    CHECK(q.rules[0].name == "web" && q.rules[0].action.type == ActionType::Proxy && q.rules[0].action.id == 101);
    CHECK(q.rules[0].targets == "*.example.com" && q.rules[0].ports == "80; 443");
    CHECK(q.rules[0].action.interfaceId == "{1D741CCB-726B-4AEB-A0C7-B816F1F8DC3D}" && q.rules[0].action.skipIfInterfaceDown);
    CHECK(q.rules[0].resolve == DnsResolve::Proxy && q.rules[0].resolveProxyId == 200);
    CHECK(q.rules[0].protocol == Protocol::Udp);
    CHECK(util::splitList(q.rules[0].applications) == (QStringList{"chrome.exe", "C:\\a b\\c.exe"}));
    CHECK(q.rules[1].name == "Default" && q.rules[1].action.type == ActionType::Direct);

    // An empty/garbage document is rejected, not crashed on.
    Profile bad;
    CHECK(!bad.fromYaml(QByteArray("\t- : : ["), &err));

    // A minimal document applies defaults (manual mode, a Default rule).
    Profile mini;
    CHECK(mini.fromYaml(QByteArray("version: 1\n"), &err));
    CHECK(!mini.options.dnsViaProxy && !mini.rules.isEmpty() && mini.rules.last().name == "Default");
}

// ---- rules -----------------------------------------------------------------

static void testRules()
{
    CHECK(util::wildcardMatch(u"*.example.com", u"www.Example.com"));
    CHECK(!util::wildcardMatch(u"*.example.com", u"example.com"));
    CHECK(util::wildcardMatch(u"fire*.exe", u"firefox.exe"));
    CHECK(util::wildcardMatch(u"192.168.1.*", u"192.168.1.20"));
    CHECK(util::wildcardMatch(u"a?c", u"abc"));
    CHECK(!util::wildcardMatch(u"a?c", u"abbc"));

    CHECK((util::splitList("a.exe; \"C:\\some app.exe\" ;b") == QStringList{"a.exe", "C:\\some app.exe", "b"}));

    // joinAppList quotes names with spaces, leaves plain ones, and is idempotent.
    CHECK(util::joinAppList("chrome.exe\nC:\\some app.exe") == "chrome.exe; \"C:\\some app.exe\"");
    CHECK(util::joinAppList("a.exe; b.exe") == "a.exe; b.exe");
    CHECK(util::joinAppList("\"C:\\some app.exe\"") == "\"C:\\some app.exe\"");
    CHECK(util::joinAppList("") == "");

    CHECK(RuleEngine::matchPortList("80; 8000-9000", 8080));
    CHECK(RuleEngine::matchPortList("80; 8000-9000", 80));
    CHECK(!RuleEngine::matchPortList("80; 8000-9000", 443));

    const QStringList hosts = util::splitList("127.0.0.1; *.example.com; 10.1.0.0-10.5.255.255; 172.16.0.0/12; ::1; localhost");
    CHECK(RuleEngine::matchHostList(hosts, "", QHostAddress("10.3.4.5")));
    CHECK(!RuleEngine::matchHostList(hosts, "", QHostAddress("10.6.0.1")));
    CHECK(RuleEngine::matchHostList(hosts, "", QHostAddress("172.20.1.1")));
    CHECK(RuleEngine::matchHostList(hosts, "mail.example.com", QHostAddress("8.8.8.8")));
    CHECK(RuleEngine::matchHostList(hosts, "mail.example.com", QHostAddress()));
    CHECK(!RuleEngine::matchHostList(hosts, "example.org", QHostAddress("8.8.8.8")));
    CHECK(RuleEngine::matchHostList(hosts, "", QHostAddress("::ffff:127.0.0.1")));
    CHECK(RuleEngine::matchHostList(hosts, "localhost", QHostAddress()));

    const QStringList apps = util::splitList("chrome.exe; \"C:\\Program Files\\App\\a b.exe\"; fire*.exe");
    CHECK(RuleEngine::matchAppList(apps, "C:\\x\\Chrome.exe", "Chrome.exe"));
    CHECK(RuleEngine::matchAppList(apps, "C:\\Program Files\\App\\a b.exe", "a b.exe"));
    CHECK(!RuleEngine::matchAppList(apps, "D:\\Program Files\\App\\a b.exe", "a b.exe"));
    CHECK(RuleEngine::matchAppList(apps, "C:\\ff\\firefox.exe", "firefox.exe"));

    // A folder pattern (trailing backslash) matches every program under it,
    // including in subfolders, but not a sibling folder with the same prefix.
    const QStringList folder = util::splitList("\"C:\\Games\\\"");
    CHECK(RuleEngine::matchAppList(folder, "C:\\Games\\game.exe", "game.exe"));
    CHECK(RuleEngine::matchAppList(folder, "C:\\Games\\Steam\\app\\x.exe", "x.exe"));
    CHECK(RuleEngine::matchAppList(folder, "c:/games/sub/y.exe", "y.exe"));   // slashes, case
    CHECK(!RuleEngine::matchAppList(folder, "C:\\GamesOld\\z.exe", "z.exe"));
    CHECK(!RuleEngine::matchAppList(folder, "D:\\Games\\z.exe", "z.exe"));

    Profile p;
    p.fromXml(QByteArray(kProxifierProfile));
    RuleEngine engine(p);
    ConnectionRequest req;
    req.appName = "parsecd.exe";
    req.appPath = "C:\\Program Files\\Parsec\\parsecd.exe";
    req.ip = QHostAddress("1.2.3.4");
    req.port = 443;
    RuleMatch m = engine.match(req);
    CHECK(m.ruleIndex == 1 && m.action.type == ActionType::Proxy && m.action.id == 100);
    req.ip = QHostAddress("127.0.0.1");
    CHECK(engine.match(req).ruleIndex == 0);
    req.appName = "chrome.exe";
    req.ip = QHostAddress("1.2.3.4");
    m = engine.match(req);
    CHECK(m.ruleIndex == 2 && m.ruleName == "Default" && m.action.type == ActionType::Direct);

    // UDP of an app with only direct rules is never diverted, so its sockets
    // can be released from filtering. A SOCKS5 proxy rule keeps them only while
    // the global UDP setting tunnels UDP through the proxy (bypass by default).
    CHECK(!engine.mayDivertUdp("C:\\Program Files\\Parsec\\parsecd.exe", "parsecd.exe"));
    {
        Profile q = p;
        q.options.udpMode = "mode_proxy";
        CHECK(RuleEngine(q).mayDivertUdp("C:\\Program Files\\Parsec\\parsecd.exe", "parsecd.exe"));
        CHECK(!RuleEngine(q).mayDivertUdp("C:\\ZeroTier\\zerotier-one_x64.exe", "zerotier-one_x64.exe"));
        // A TCP-only proxy rule never touches the app's UDP, even in proxy mode.
        q.rules[1].protocol = Protocol::Tcp;
        CHECK(!RuleEngine(q).mayDivertUdp("C:\\Program Files\\Parsec\\parsecd.exe", "parsecd.exe"));
    }
    {
        Profile b = p;
        b.rules[2].action.type = ActionType::Block;   // the Default rule
        CHECK(RuleEngine(b).mayDivertUdp("C:\\x\\chrome.exe", "chrome.exe"));
        b.rules[1].action.type = ActionType::Chain;   // chains carry no UDP
        b.rules[2].action.type = ActionType::Direct;
        CHECK(!RuleEngine(b).mayDivertUdp("C:\\Program Files\\Parsec\\parsecd.exe", "parsecd.exe"));
    }

    // Per-rule protocol: saved to both formats, and a rule matches only its own
    // transport, so a UDP-only rule is skipped for the app's TCP connections.
    {
        Profile r = p;
        r.rules[1].protocol = Protocol::Udp;
        Profile back;
        CHECK(back.fromXml(r.toXml()));
        CHECK(back.rules[1].protocol == Protocol::Udp && back.rules[2].protocol == Protocol::Both);
        CHECK(r.toXml().contains("<WinRouteProtocol>udp</WinRouteProtocol>"));
        Profile y;
        CHECK(y.fromYaml(r.toYaml()) && y.rules[1].protocol == Protocol::Udp);
        req.appName = "parsecd.exe";
        req.ip = QHostAddress("1.2.3.4");
        req.port = 443;
        req.protocol = Protocol::Tcp;
        CHECK(RuleEngine(r).match(req).ruleName == "Default");   // UDP rule skipped for TCP
        req.protocol = Protocol::Udp;
        CHECK(RuleEngine(r).match(req).ruleIndex == 1);          // matched for UDP
        r.rules[1].protocol = Protocol::Tcp;
        CHECK(Profile().fromXml(r.toXml()) && r.toXml().contains("<WinRouteProtocol>tcp</WinRouteProtocol>"));
        r.rules[1].protocol = Protocol::Both;
        CHECK(!r.toXml().contains("WinRouteProtocol"));
        req.appName = "chrome.exe";
        req.protocol = Protocol::Tcp;
    }

    // Per-rule name resolution: saved, and it overrides the profile for the
    // rule's target hosts. A rule needs targets for a resolution of its own.
    {
        Profile r = p;   // rule 0 Localhost (direct), 1 parsecd (proxy 100), 2 Default (direct)
        r.rules[1].targets = "*.example.com";   // scope it, so its override is kept
        r.rules[1].resolve = DnsResolve::Proxy;
        Profile back;
        CHECK(back.fromXml(r.toXml()));
        CHECK(back.rules[1].resolve == DnsResolve::Proxy && back.rules[2].resolve == DnsResolve::Inherit);
        CHECK(!r.toXml().contains("<WinRouteResolve>local"));
        r.rules[1].resolve = DnsResolve::Local;
        CHECK(Profile().fromXml(r.toXml()) && r.toXml().contains("<WinRouteResolve>local</WinRouteResolve>"));

        // The profile's setting is the fallback for every name outside its list.
        r.rules[1].resolve = DnsResolve::Inherit;
        CHECK(RuleEngine(r).resolveNameViaProxy("www.example.com", true));
        CHECK(!RuleEngine(r).resolveNameViaProxy("www.example.com", false));
        CHECK(!RuleEngine(r).resolveNameViaProxy("printer.local", true));   // profile exclusion list
        r.rules[1].resolve = DnsResolve::Proxy;
        CHECK(RuleEngine(r).resolveNameViaProxy("www.example.com", false));  // rule over profile
        CHECK(!RuleEngine(r).resolveNameViaProxy("other.org", false));       // only its target hosts
        CHECK(RuleEngine(r).anyRuleResolvesViaProxy());
        r.rules[1].resolve = DnsResolve::Local;   // resolved locally by the relay later
        CHECK(RuleEngine(r).resolveNameViaProxy("www.example.com", true));
        CHECK(!RuleEngine(r).resolveNameViaProxy("www.example.com", false));
        CHECK(!RuleEngine(r).anyRuleResolvesViaProxy());
        req.hostname = "host.example.com";
        CHECK(engine.match(req).resolve == DnsResolve::Inherit);   // profile p: no per-rule override
        req.appName = "parsecd.exe";
        CHECK(RuleEngine(r).match(req).resolve == DnsResolve::Local);
        req.hostname.clear();

        // A rule with no target hosts cannot set a resolution of its own: it is
        // normalized to Inherit on load and treated as Inherit by the engine, so
        // it never fake-resolves every name (which would drag in direct traffic).
        Profile u = p;             // rule 1 parsecd has no targets
        u.rules[1].resolve = DnsResolve::Proxy;
        Profile loaded;
        CHECK(loaded.fromXml(u.toXml()) && loaded.rules[1].resolve == DnsResolve::Inherit);
        CHECK(loaded.fromYaml(u.toYaml()) && loaded.rules[1].resolve == DnsResolve::Inherit);
        CHECK(!RuleEngine(u).resolveNameViaProxy("anything.com", false));
        CHECK(!RuleEngine(u).anyRuleResolvesViaProxy());

        // Who resolves a connection's name: the rule first, the profile as fallback.
        Profile v = p;   // proxy 100; rule 1 parsecd -> proxy 100; rule 2 Default direct
        v.rules[1].targets = "*.example.com";   // scope it, so its override is kept
        ProxyServer second = v.proxies[0];
        second.id = 200;
        v.proxies << second;
        v.options.dnsAutoDetect = false;   // resolving through a proxy set by hand
        RuleMatch viaRule;
        viaRule.action = {ActionType::Proxy, 100};
        RuleMatch viaDirect;   // Direct
        auto kind = [](const NameResolver &n) { return n.kind; };
        CHECK(kind(RuleEngine(v).resolverFor(viaRule, false)) == NameResolver::Local);
        CHECK(kind(RuleEngine(v).resolverFor(viaRule, true)) == NameResolver::Exit);
        // Unset: the default DNS proxy is the first proxy.
        CHECK(RuleEngine(v).resolverFor(viaDirect, true).proxyId == 100);
        v.options.dnsDirectProxyId = 200;   // direct connections resolve through proxy 200
        CHECK(RuleEngine(v).resolverFor(viaDirect, true).proxyId == 200);
        CHECK(kind(RuleEngine(v).resolverFor(viaRule, true)) == NameResolver::Exit);
        {
            Profile autoMode = v;   // automatic detection uses the defaults
            autoMode.options.dnsAutoDetect = true;
            CHECK(kind(RuleEngine(autoMode).resolverFor(viaRule, true)) == NameResolver::Exit);
            CHECK(kind(RuleEngine(autoMode).resolverFor(viaDirect, true)) == NameResolver::Local);
        }
        v.options.dnsDirectProxyId = 999;    // gone: back to the first proxy
        CHECK(RuleEngine(v).resolverFor(viaDirect, true).proxyId == 100);
        {
            Profile none = v;   // no proxy at all: this computer
            none.proxies.clear();
            CHECK(kind(RuleEngine(none).resolverFor(viaDirect, true)) == NameResolver::Local);
        }
        v.options.dnsDirectProxyId = 200;
        viaRule.resolve = DnsResolve::Proxy;   // the rule's own exit, over the profile
        CHECK(kind(RuleEngine(v).resolverFor(viaRule, false)) == NameResolver::Exit);
        viaRule.resolveProxyId = 200;
        CHECK(RuleEngine(v).resolverFor(viaRule, false).proxyId == 200);
        viaRule.resolveProxyId = 999;          // removed: back to the exit
        CHECK(kind(RuleEngine(v).resolverFor(viaRule, false)) == NameResolver::Exit);
        viaRule.resolve = DnsResolve::Local;
        CHECK(kind(RuleEngine(v).resolverFor(viaRule, true)) == NameResolver::Local);
        viaDirect.resolve = DnsResolve::Proxy;   // a Direct rule following its exit:
        CHECK(RuleEngine(v).resolverFor(viaDirect, true).proxyId == 200);   // the profile's choice
        CHECK(kind(RuleEngine(v).resolverFor(viaDirect, false)) == NameResolver::Local);   // only while on
        v.options.dnsDirectProxyId = 0;   // unset: the first proxy
        CHECK(RuleEngine(v).resolverFor(viaDirect, true).proxyId == 100);

        // Saved: the rule's resolver and the profile's choices.
        v.rules[1].resolve = DnsResolve::Proxy;
        v.rules[1].resolveProxyId = 200;
        v.options.dnsDirectProxyId = 100;
        v.options.dnsProxyServer = "1.1.1.1:53";
        Profile w;
        CHECK(w.fromXml(v.toXml()));
        CHECK(w.rules[1].resolveProxyId == 200 && w.options.dnsDirectProxyId == 100
              && w.options.dnsProxyServer == "1.1.1.1:53");
        CHECK(!p.toXml().contains("WinRouteDns"));   // defaults are not written

        // A rule that matches the name but restricts no application or port
        // hides the rules after it for that name.
        Profile s = r;
        s.rules[0].targets = "*.example.com";
        s.rules[0].applications.clear();
        s.rules[1].targets = "*.example.org";
        s.rules[1].resolve = DnsResolve::Proxy;
        CHECK(!RuleEngine(s).resolveNameViaProxy("www.example.com", false));   // hidden by rule 0
        CHECK(RuleEngine(s).resolveNameViaProxy("www.example.org", false));    // reaches rule 1
    }

    // disabled rule is skipped
    p.rules[1].enabled = false;
    RuleEngine engine2(p);
    req.appName = "parsecd.exe";
    CHECK(engine2.match(req).ruleIndex == 2);
}

// ---- DNS -------------------------------------------------------------------

// ---- IP blacklist ----------------------------------------------------------

static void testIpBlacklist()
{
    QHostAddress a, b;
    CHECK(ipblock::parse("1.2.3.4", &a, &b) && a == QHostAddress("1.2.3.4") && b == a);
    CHECK(ipblock::parse(" 10.0.0.0/8 ", &a, &b) && a == QHostAddress("10.0.0.0") && b == QHostAddress("10.255.255.255"));
    CHECK(ipblock::parse("192.168.1.5/24", &a, &b) && a == QHostAddress("192.168.1.0") && b == QHostAddress("192.168.1.255"));
    CHECK(ipblock::parse("1.2.3.4-1.2.3.200", &a, &b) && a == QHostAddress("1.2.3.4") && b == QHostAddress("1.2.3.200"));
    CHECK(ipblock::parse("2001:db8::/32", &a, &b) && a == QHostAddress("2001:db8::")
          && b == QHostAddress("2001:db8:ffff:ffff:ffff:ffff:ffff:ffff"));
    CHECK(ipblock::parse("::-::1", &a, &b) && a.protocol() == QAbstractSocket::IPv6Protocol);   // "::" stays IPv6
    CHECK(ipblock::parse("::ffff:1.2.3.4", &a, &b) && a == QHostAddress("1.2.3.4"));             // mapped -> IPv4
    CHECK(ipblock::parse("0.0.0.0/0", &a, &b) && b == QHostAddress("255.255.255.255"));
    CHECK(!ipblock::parse("1.2.3.200-1.2.3.4", &a, &b));
    CHECK(!ipblock::parse("1.2.3.4-::1", &a, &b));
    CHECK(!ipblock::parse("10.1", &a, &b));
    CHECK(!ipblock::parse("1.2.3.4/33", &a, &b));
    CHECK(!ipblock::parse("example.com", &a, &b));
    CHECK(!ipblock::parse("", &a, &b));

    PortRange p;
    CHECK(ipblock::parsePort("443", &p) && p.first == 443 && p.second == 443);
    CHECK(ipblock::parsePort("8000-9000", &p) && p.first == 8000 && p.second == 9000);
    CHECK(!ipblock::parsePort("0", &p));
    CHECK(!ipblock::parsePort("65536", &p));
    CHECK(!ipblock::parsePort("9000-8000", &p));
    CHECK(!ipblock::parsePort("http", &p));

    // Records: addresses[:ports[:protocol]], lists separated by ",", white
    // space ignored, the addresses in brackets when IPv6 and ports follow.
    IpFilterEntry e;
    CHECK(ipblock::parseEntry("1.2.3.4", &e) && e.addresses.size() == 1 && !e.hasPorts() && e.protocol == IpProtocol::Any);
    CHECK(ipblock::parseEntry("1.2.3.4:443", &e) && e.ports == (QList<PortRange>{{443, 443}}) && e.protocol == IpProtocol::Any);
    CHECK(ipblock::parseEntry("1.2.3.4, 5.6.7.0/24 : 80, 443, 8000-9000 : TCP", &e) && e.addresses.size() == 2
          && e.addresses[1].second == QHostAddress("5.6.7.255")
          && e.ports == (QList<PortRange>{{80, 80}, {443, 443}, {8000, 9000}}) && e.protocol == IpProtocol::Tcp);
    CHECK(ipblock::parseEntry("10.0.0.0/8:53:udp", &e) && e.protocol == IpProtocol::Udp);
    CHECK(ipblock::parseEntry("1.2.3.4-1.2.3.9:53:all", &e) && e.addresses[0].second == QHostAddress("1.2.3.9")
          && e.protocol == IpProtocol::Any);
    CHECK(ipblock::parseEntry("1.2.3.4::tcp", &e) && !e.hasPorts() && e.protocol == IpProtocol::Tcp);
    CHECK(ipblock::parseEntry("1.2.3.4:*:udp", &e) && !e.hasPorts() && e.protocol == IpProtocol::Udp);
    CHECK(ipblock::parseEntry("2001:db8::1, 2001:db8::/48", &e) && e.addresses.size() == 2 && !e.hasPorts());
    CHECK(ipblock::parseEntry("1.2.3.4, 2001:db8::1", &e) && e.addresses.size() == 2);   // mixed, no port
    CHECK(ipblock::parseEntry("[2001:db8::1, 1.2.3.4]:443,8443:tcp", &e) && e.addresses.size() == 2
          && e.ports.size() == 2 && e.protocol == IpProtocol::Tcp);
    CHECK(!ipblock::parseEntry("1.2.3.4:70000", &e));
    CHECK(!ipblock::parseEntry("1.2.3.4:443:icmp", &e));
    CHECK(!ipblock::parseEntry("1.2.3.4:443:tcp:x", &e));
    CHECK(!ipblock::parseEntry("1.2.3.4,:80", &e));
    CHECK(!ipblock::parseEntry("1.2.3.4:80,:tcp", &e));
    CHECK(!ipblock::parseEntry("2001:db8::1:443:tcp", &e));   // IPv6 with ports needs brackets
    CHECK(!ipblock::parseEntry("[2001:db8::1]443", &e));
    CHECK(!ipblock::parseEntry("[2001:db8::1", &e));
    CHECK(!ipblock::parseEntry("host.example:443", &e));

    // A rule's text: records separated by ";" or new lines, "#" comments,
    // white space removed.
    const QStringList records = ipblock::splitList("1.2.3.4, 5.6.7.8 : 80 ; 10.0.0.0/8\n"
                                                   "[2001:db8::1]:53   # a comment; 9.9.9.9 is not a record\n\n;");
    CHECK(records == (QStringList{"1.2.3.4,5.6.7.8:80", "10.0.0.0/8", "[2001:db8::1]:53"}));
    CHECK(ipblock::joinList(records) == "1.2.3.4,5.6.7.8:80; 10.0.0.0/8; [2001:db8::1]:53");
    CHECK(ipblock::splitList("  # only a comment  ").isEmpty());

    // 0.18.x lists, which also separated items with spaces, become one item
    // per line with their comments kept, and mean what they meant.
    CHECK(ipblock::upgradeLegacyList("1.2.3.4 5.6.7.8, 9.9.9.0/24;10.0.0.1 - 10.0.0.9   # scanners\n"
                                     "# just a note\n\n2001:db8::1")
          == "1.2.3.4\n5.6.7.8\n9.9.9.0/24\n10.0.0.1-10.0.0.9   # scanners\n# just a note\n2001:db8::1");
    {
        IpFilterEntry le;
        const QStringList upgraded = ipblock::splitList(ipblock::upgradeLegacyList("1.2.3.4 5.6.7.8\n10.0.0.1 - 10.0.0.9"));
        CHECK(upgraded.size() == 3);
        for (const QString &r : upgraded)
            CHECK(ipblock::parseEntry(r, &le));
    }

    CHECK(ipblock::contains(QHostAddress("10.0.0.0"), QHostAddress("10.255.255.255"), QHostAddress("10.1.2.3")));
    CHECK(!ipblock::contains(QHostAddress("10.0.0.0"), QHostAddress("10.255.255.255"), QHostAddress("11.0.0.0")));
    CHECK(ipblock::contains(QHostAddress("10.0.0.0"), QHostAddress("10.255.255.255"), QHostAddress("::ffff:10.1.2.3")));
    CHECK(!ipblock::contains(QHostAddress("10.0.0.0"), QHostAddress("10.255.255.255"), QHostAddress("::1")));

    for (BlockDirection d : {BlockDirection::Both, BlockDirection::Outbound, BlockDirection::Inbound})
        CHECK(ipblock::directionFromString(ipblock::directionToString(d)) == d);
    for (IpRuleAction act : {IpRuleAction::Block, IpRuleAction::Allow})
        CHECK(ipblock::actionFromString(ipblock::actionToString(act)) == act);
    for (IpProtocol pr : {IpProtocol::Any, IpProtocol::Tcp, IpProtocol::Udp})
        CHECK(ipblock::protocolFromString(ipblock::protocolToString(pr)) == pr);
    CHECK(ipblock::actionFromString(QString()) == IpRuleAction::Block);   // rules saved before Allow existed

    // Compiled rules: only enabled ones with a valid entry, in order, while the
    // master switch is on; invalid entries dropped.
    IpBlacklist bl;
    IpBlockRule scanners, off, mixed;
    scanners.name = "Scanners";
    scanners.addresses = "203.0.113.7; 198.51.100.0/24; 192.0.2.10-192.0.2.20";
    scanners.direction = BlockDirection::Inbound;
    off.addresses = "8.8.8.8";
    off.enabled = false;
    mixed.name = "Mixed";
    mixed.addresses = "not-an-address; [2001:db8::/32]:80,8080; 2001:db8::/32:8000-9000";   // the last needs brackets
    bl.rules << scanners << off << mixed;
    CHECK(bl.activeRules().isEmpty());
    bl.enabled = true;
    const QList<IpFilterRule> active = bl.activeRules();
    CHECK(active.size() == 2);
    CHECK(active[0].name == "Scanners" && active[0].entries.size() == 3 && active[0].direction == BlockDirection::Inbound);
    CHECK(active[1].name == "Mixed" && active[1].entries.size() == 1
          && active[1].entries[0].ports == (QList<PortRange>{{80, 80}, {8080, 8080}}));

    // Matching: the first rule that matches decides; no rule means allowed.
    {
        IpBlacklist ab;
        ab.enabled = true;
        IpBlockRule allow, block, web;
        allow.name = "Office";
        allow.addresses = "10.0.0.5";
        allow.action = IpRuleAction::Allow;
        block.name = "LAN";
        block.addresses = "10.0.0.0/24";
        ab.rules << allow << block;
        QList<IpFilterRule> r = ab.activeRules();
        CHECK(!ipblock::blocks(r, QHostAddress("10.0.0.5"), 443, IpProtocol::Tcp, true));   // allowed above the block
        CHECK(ipblock::blocks(r, QHostAddress("10.0.0.6"), 443, IpProtocol::Tcp, true));
        CHECK(ipblock::blocks(r, QHostAddress("10.0.0.6"), 0, IpProtocol::Any, false));     // ping: all protocols
        CHECK(!ipblock::blocks(r, QHostAddress("10.0.1.6"), 443, IpProtocol::Tcp, true));   // no rule: allowed
        CHECK(!ipblock::blocks(r, QHostAddress(), 443, IpProtocol::Tcp, true));

        ab.rules = {block, allow};   // the block first: it wins
        CHECK(ipblock::blocks(ab.activeRules(), QHostAddress("10.0.0.5"), 443, IpProtocol::Tcp, true));

        allow.direction = BlockDirection::Inbound;   // an allow for inbound only
        ab.rules = {allow, block};
        CHECK(ipblock::blocks(ab.activeRules(), QHostAddress("10.0.0.5"), 443, IpProtocol::Tcp, true));
        CHECK(!ipblock::blocks(ab.activeRules(), QHostAddress("10.0.0.5"), 443, IpProtocol::Tcp, false));

        // Ports and protocols narrow an entry; an allow for one port of a block.
        allow.direction = BlockDirection::Both;
        allow.addresses = "203.0.113.9:22:tcp";
        web.addresses = "203.0.113.0/24:443:tcp\n203.0.113.0/24:8000-9000; 203.0.113.53, 203.0.113.54:53";
        block.addresses = "203.0.113.9";
        ab.rules = {allow, web, block};
        r = ab.activeRules();
        CHECK(!ipblock::blocks(r, QHostAddress("203.0.113.9"), 22, IpProtocol::Tcp, true));    // allowed port
        CHECK(ipblock::blocks(r, QHostAddress("203.0.113.9"), 22, IpProtocol::Udp, true));     // not the allowed protocol
        CHECK(ipblock::blocks(r, QHostAddress("203.0.113.1"), 443, IpProtocol::Tcp, true));
        CHECK(!ipblock::blocks(r, QHostAddress("203.0.113.1"), 443, IpProtocol::Udp, true));   // 443 is TCP only
        CHECK(ipblock::blocks(r, QHostAddress("203.0.113.1"), 8500, IpProtocol::Udp, true));   // a port, both protocols
        CHECK(!ipblock::blocks(r, QHostAddress("203.0.113.1"), 22, IpProtocol::Tcp, true));
        CHECK(ipblock::blocks(r, QHostAddress("203.0.113.53"), 53, IpProtocol::Udp, true));
        CHECK(ipblock::blocks(r, QHostAddress("203.0.113.54"), 53, IpProtocol::Tcp, true));    // a listed address
        CHECK(!ipblock::blocks(r, QHostAddress("203.0.113.53"), 0, IpProtocol::Any, true));    // a port: no ICMP
        CHECK(ipblock::blocks(r, QHostAddress("203.0.113.9"), 0, IpProtocol::Any, true));      // the plain block
    }

    // WinRoute's own connections (relay, gateway, UDP tunnel) follow the same
    // matching. The user-mode check follows the rules whether or not the
    // filtering platform accepts them (it needs administrator rights, which a
    // test run may lack).
    {
        IpBlocker blocker;
        QString err;
        blocker.apply(active, &err);
        CHECK(!IpBlocker::blocksOutbound(QHostAddress("203.0.113.7"), 443, IpProtocol::Tcp));   // the inbound-only rule
        CHECK(IpBlocker::blocksOutbound(QHostAddress("2001:db8::abcd"), 80, IpProtocol::Tcp));
        CHECK(IpBlocker::blocksOutbound(QHostAddress("2001:db8::abcd"), 80, IpProtocol::Udp));
        CHECK(!IpBlocker::blocksOutbound(QHostAddress("2001:db8::abcd"), 443, IpProtocol::Tcp));   // not its port
        CHECK(!IpBlocker::blocksOutbound(QHostAddress("2001:db9::1"), 80, IpProtocol::Tcp));
        blocker.apply({}, &err);
        CHECK(!IpBlocker::blocksOutbound(QHostAddress("2001:db8::abcd"), 80, IpProtocol::Tcp));
    }
}

static void testDns()
{
    const QByteArray query = dns::buildQuery(0x1234, "www.example.com", dns::TypeA);
    dns::Question q;
    CHECK(dns::parseQuestion(query, &q));
    CHECK(q.id == 0x1234 && q.name == "www.example.com" && q.qtype == dns::TypeA);

    const QByteArray resp = dns::buildResponse(query, q, {QHostAddress("198.18.0.5"), QHostAddress("2001:db8::1")}, 30);
    dns::Question rq;
    QList<dns::Answer> answers;
    CHECK(dns::parseAnswers(resp, &rq, &answers));
    CHECK(rq.id == 0x1234 && (rq.flags & 0x8000));
    CHECK(answers.size() == 2);
    CHECK(answers[0].type == dns::TypeA && answers[0].address == QHostAddress("198.18.0.5") && answers[0].ttl == 30);
    CHECK(answers[1].type == dns::TypeAAAA && answers[1].address == QHostAddress("2001:db8::1"));

    FakeDns fake;
    const QHostAddress a = fake.addressFor("Example.COM");
    CHECK(FakeDns::isFake(a));
    CHECK(fake.addressFor("example.com") == a);
    CHECK(fake.hostnameFor(a) == "example.com");
    CHECK(fake.addressFor("other.com") != a);
    CHECK(!FakeDns::isFake(QHostAddress("8.8.8.8")));
    // Names WinRoute connects to itself are not faked for a while.
    CHECK(!FakeDns::isExempt("updates.example.test"));
    FakeDns::exemptForSelf("Updates.Example.Test");
    CHECK(FakeDns::isExempt("updates.example.test") && !FakeDns::isExempt("other.example.test"));
    FakeDns::exemptForSelf("expired.example.test", -1);
    CHECK(!FakeDns::isExempt("expired.example.test"));
    CHECK(FakeDns::isFake(QHostAddress("198.19.255.1")));
}

// ---- proxy protocols -------------------------------------------------------

// Minimal SOCKS4/4A/5 + HTTP CONNECT proxy that forwards to 127.0.0.1 targets.
class TestProxy : public QTcpServer {
public:
    enum Kind { Socks5, Socks4, Http };
    TestProxy(Kind kind, const QByteArray &user = {}, const QByteArray &pass = {})
        : m_kind(kind), m_user(user), m_pass(pass)
    {
        listen(QHostAddress::LocalHost);
        connect(this, &QTcpServer::newConnection, this, [this] {
            while (QTcpSocket *c = nextPendingConnection())
                handle(c);
        });
    }
    QStringList requests;

private:
    void handle(QTcpSocket *c)
    {
        auto *buf = new QByteArray;
        auto *stage = new int(0);
        connect(c, &QTcpSocket::readyRead, c, [=] {
            *buf += c->readAll();
            process(c, buf, stage);
        });
        connect(c, &QTcpSocket::disconnected, c, [=] {
            delete buf;
            delete stage;
            c->deleteLater();
        });
    }

    void tunnel(QTcpSocket *c, const QString &host, quint16 port, QByteArray *buf, const QByteArray &okReply)
    {
        requests << QString("%1:%2").arg(host).arg(port);
        auto *up = new QTcpSocket(c);
        const QHostAddress addr = (host == "localhost" || host == "echo.test") ? QHostAddress(QHostAddress::LocalHost) : QHostAddress(host);
        connect(up, &QTcpSocket::connected, c, [=] {
            c->write(okReply);
            if (!buf->isEmpty()) {
                up->write(*buf);
                buf->clear();
            }
            disconnect(c, &QTcpSocket::readyRead, nullptr, nullptr);
            connect(c, &QTcpSocket::readyRead, up, [=] { up->write(c->readAll()); });
            connect(up, &QTcpSocket::readyRead, c, [=] { c->write(up->readAll()); });
            connect(up, &QTcpSocket::disconnected, c, [=] { c->disconnectFromHost(); });
        });
        up->connectToHost(addr, port);
    }

    void process(QTcpSocket *c, QByteArray *buf, int *stage)
    {
        if (m_kind == Http) {
            const int end = buf->indexOf("\r\n\r\n");
            if (end < 0)
                return;
            const QByteArray head = buf->left(end);
            buf->remove(0, end + 4);
            if (!m_user.isEmpty() && !head.contains("Proxy-Authorization: Basic " + (m_user + ":" + m_pass).toBase64())) {
                c->write("HTTP/1.1 407 Proxy Authentication Required\r\n\r\n");
                c->disconnectFromHost();
                return;
            }
            const QByteArray authority = head.split(' ').value(1);
            const int colon = authority.lastIndexOf(':');
            tunnel(c, QString::fromLatin1(authority.left(colon)), quint16(authority.mid(colon + 1).toUInt()), buf,
                   "HTTP/1.1 200 Connection established\r\n\r\n");
            return;
        }
        if (m_kind == Socks4) {
            if (buf->size() < 9)
                return;
            const int nul = buf->indexOf('\0', 8);
            if (nul < 0)
                return;
            const quint16 port = qFromBigEndian<quint16>(reinterpret_cast<const uchar *>(buf->constData() + 2));
            const quint32 ip = qFromBigEndian<quint32>(reinterpret_cast<const uchar *>(buf->constData() + 4));
            QString host;
            int consumed = nul + 1;
            if (ip > 0 && ip < 256) {
                const int nul2 = buf->indexOf('\0', nul + 1);
                if (nul2 < 0)
                    return;
                host = QString::fromLatin1(buf->mid(nul + 1, nul2 - nul - 1));
                consumed = nul2 + 1;
            } else {
                host = QHostAddress(ip).toString();
            }
            buf->remove(0, consumed);
            tunnel(c, host, port, buf, QByteArray("\x00\x5A\x00\x00\x00\x00\x00\x00", 8));
            return;
        }
        // SOCKS5
        if (*stage == 0) {
            if (buf->size() < 2 || buf->size() < 2 + quint8((*buf)[1]))
                return;
            const QByteArray methods = buf->mid(2, quint8((*buf)[1]));
            buf->remove(0, 2 + methods.size());
            if (!m_user.isEmpty()) {
                if (!methods.contains('\x02')) {
                    c->write("\x05\xFF");
                    return;
                }
                c->write("\x05\x02");
                *stage = 1;
            } else {
                c->write(QByteArray("\x05\x00", 2));
                *stage = 2;
            }
        }
        if (*stage == 1) {
            if (buf->size() < 2)
                return;
            const int ulen = quint8((*buf)[1]);
            if (buf->size() < 3 + ulen || buf->size() < 3 + ulen + quint8((*buf)[2 + ulen]))
                return;
            const QByteArray u = buf->mid(2, ulen);
            const int plen = quint8((*buf)[2 + ulen]);
            const QByteArray pw = buf->mid(3 + ulen, plen);
            buf->remove(0, 3 + ulen + plen);
            const bool ok = u == m_user && pw == m_pass;
            c->write(ok ? QByteArray("\x01\x00", 2) : QByteArray("\x01\x01", 2));
            if (!ok)
                return;
            *stage = 2;
        }
        if (*stage == 2) {
            if (buf->size() < 5)
                return;
            const quint8 atyp = quint8((*buf)[3]);
            QString host;
            int off;
            if (atyp == 1) {
                if (buf->size() < 10)
                    return;
                host = QHostAddress(qFromBigEndian<quint32>(reinterpret_cast<const uchar *>(buf->constData() + 4))).toString();
                off = 8;
            } else if (atyp == 3) {
                const int len = quint8((*buf)[4]);
                if (buf->size() < 5 + len + 2)
                    return;
                host = QString::fromLatin1(buf->mid(5, len));
                off = 5 + len;
            } else {
                if (buf->size() < 22)
                    return;
                host = QHostAddress(reinterpret_cast<const quint8 *>(buf->constData() + 4)).toString();
                off = 20;
            }
            const quint16 port = qFromBigEndian<quint16>(reinterpret_cast<const uchar *>(buf->constData() + off));
            buf->remove(0, off + 2);
            *stage = 3;
            tunnel(c, host, port, buf, QByteArray("\x05\x00\x00\x01\x00\x00\x00\x00\x00\x00", 10));
        }
    }

    Kind m_kind;
    QByteArray m_user, m_pass;
};

class EchoServer : public QTcpServer {
public:
    EchoServer()
    {
        listen(QHostAddress::LocalHost);
        connect(this, &QTcpServer::newConnection, this, [this] {
            while (QTcpSocket *c = nextPendingConnection()) {
                connect(c, &QTcpSocket::readyRead, c, [c] { c->write(c->readAll()); });
                connect(c, &QTcpSocket::disconnected, c, &QObject::deleteLater);
            }
        });
    }
};

static ProxyServer proxyFor(const TestProxy &p, ProxyType type, const QString &user = {}, const QString &pass = {})
{
    ProxyServer s;
    s.type = type;
    s.address = "127.0.0.1";
    s.port = p.serverPort();
    s.authEnabled = !user.isEmpty();
    s.username = user;
    s.password = pass;
    return s;
}

// Runs a tunnel and checks that an echo round-trip works; returns the error, if any.
static QString runTunnel(const QList<ProxyServer> &hops, const Endpoint &target, bool resolveLocally = false,
                         DnsClient *dns = nullptr)
{
    QTcpSocket sock;
    ProxyConnector conn(&sock, hops, target, dns, 5000);
    conn.setResolveTargetLocally(resolveLocally);
    QString error;
    bool done = false, ok = false;
    QObject::connect(&conn, &ProxyConnector::connected, [&](const QByteArray &) {
        sock.write("ping-through-tunnel");
        ok = true;
    });
    QObject::connect(&conn, &ProxyConnector::failed, [&](const QString &e) {
        error = e;
        done = true;
    });
    conn.start();
    QByteArray echoed;
    QElapsedTimer t;
    t.start();
    while (!done && t.elapsed() < 5000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        if (ok)
            echoed += sock.readAll();
        if (echoed == "ping-through-tunnel")
            return {};
    }
    return error.isEmpty() ? QString("timeout") : error;
}

static void testProxies()
{
    EchoServer echo;
    Endpoint byIp{{}, QHostAddress(QHostAddress::LocalHost), echo.serverPort()};
    Endpoint byName{"echo.test", QHostAddress(QHostAddress::LocalHost), echo.serverPort()};
    Endpoint nameOnly{"echo.test", {}, echo.serverPort()};

    TestProxy socks5(TestProxy::Socks5);
    TestProxy socks5auth(TestProxy::Socks5, "bob", "secret");
    TestProxy socks4(TestProxy::Socks4);
    TestProxy http(TestProxy::Http);
    TestProxy httpAuth(TestProxy::Http, "alice", "pw");

    QString e;
    CHECK((e = runTunnel({}, byIp)).isEmpty());
    CHECK((e = runTunnel({proxyFor(socks5, ProxyType::Socks5)}, byIp)).isEmpty());
    CHECK((e = runTunnel({proxyFor(socks5, ProxyType::Socks5)}, nameOnly)).isEmpty());
    CHECK(socks5.requests.contains(QString("echo.test:%1").arg(echo.serverPort())));
    // A rule that resolves names on this computer gives the proxy the address.
    socks5.requests.clear();
    CHECK((e = runTunnel({proxyFor(socks5, ProxyType::Socks5)}, byName, true)).isEmpty());
    CHECK(socks5.requests.size() == 1 && !socks5.requests[0].contains("echo.test"));
    // ... but for an IPv6 address an IPv4 one of the name, which proxies that
    // cannot reach IPv6 targets (SOCKS5 reply 8) still take. ("127.0.0.1" as
    // the name, which the resolver answers without asking a server.)
    {
        DnsClient dns;
        socks5.requests.clear();
        const Endpoint v6{"127.0.0.1", QHostAddress(QHostAddress::LocalHostIPv6), echo.serverPort()};
        CHECK((e = runTunnel({proxyFor(socks5, ProxyType::Socks5)}, v6, true, &dns)).isEmpty());
        CHECK(socks5.requests == QStringList{QString("127.0.0.1:%1").arg(echo.serverPort())});
        // The name cannot be looked up: the IPv6 address goes, as before.
        socks5.requests.clear();
        const Endpoint unresolvable{"echo.test", QHostAddress(QHostAddress::LocalHostIPv6), echo.serverPort()};
        runTunnel({proxyFor(socks5, ProxyType::Socks5)}, unresolvable, true, &dns);
        CHECK(socks5.requests.size() == 1 && socks5.requests[0].contains("::1"));
    }
    // A proxy that refuses IPv6 targets (reply 8) is remembered, and rules
    // that can only end with it refuse IPv6 connections with no name.
    {
        QTcpServer noV6;
        CHECK(noV6.listen(QHostAddress::LocalHost));
        QObject::connect(&noV6, &QTcpServer::newConnection, [&] {
            QTcpSocket *c = noV6.nextPendingConnection();
            auto *stage = new int(0);
            QObject::connect(c, &QTcpSocket::readyRead, c, [c, stage] {
                c->readAll();
                c->write(*stage == 0 ? QByteArray("\x05\x00", 2) : QByteArray("\x05\x08\x00\x01\x00\x00\x00\x00\x00\x00", 10));
                ++*stage;
            });
            QObject::connect(c, &QTcpSocket::disconnected, c, [c, stage] { delete stage; c->deleteLater(); });
        });
        ProxyServer bad;
        bad.id = 1;
        bad.type = ProxyType::Socks5;
        bad.address = "127.0.0.1";
        bad.port = noV6.serverPort();
        ProxyServer good = proxyFor(socks5, ProxyType::Socks5);
        good.id = 2;
        Profile prof;
        prof.proxies = {bad, good};
        ProxyChain simple{10, "simple", ChainType::Simple, {{2, true}, {1, true}}};
        ProxyChain redundant{11, "redundant", ChainType::Redundancy, {{1, true}, {2, true}}};
        prof.chains = {simple, redundant};
        const RuleAction viaBad{ActionType::Proxy, 1}, viaSimple{ActionType::Chain, 10}, viaRedundant{ActionType::Chain, 11};

        ProxyConnector::forgetIPv6Refusals();
        CHECK(!ProxyConnector::actionRefusesIPv6(prof, viaBad));
        const Endpoint v6only{{}, QHostAddress("2001:db8::1"), 443};
        e = runTunnel({bad}, v6only);
        CHECK(e.contains("does not support IPv6"));
        CHECK(ProxyConnector::refusesIPv6(bad) && !ProxyConnector::refusesIPv6(good));
        QString which;
        CHECK(ProxyConnector::actionRefusesIPv6(prof, viaBad, &which) && which == QString("127.0.0.1:%1").arg(bad.port));
        CHECK(ProxyConnector::actionRefusesIPv6(prof, viaSimple));     // ends with the bad one
        CHECK(!ProxyConnector::actionRefusesIPv6(prof, viaRedundant)); // may use the good one
        CHECK(!ProxyConnector::actionRefusesIPv6(prof, RuleAction{}));  // Direct
        ProxyConnector::forgetIPv6Refusals();
        CHECK(!ProxyConnector::refusesIPv6(bad));
    }
    CHECK((e = runTunnel({proxyFor(socks5auth, ProxyType::Socks5, "bob", "secret")}, byIp)).isEmpty());
    e = runTunnel({proxyFor(socks5auth, ProxyType::Socks5, "bob", "wrong")}, byIp);
    CHECK(e.contains("authentication failed"));
    e = runTunnel({proxyFor(socks5auth, ProxyType::Socks5)}, byIp);
    CHECK(e.contains("requires authentication"));
    CHECK((e = runTunnel({proxyFor(socks4, ProxyType::Socks4)}, byIp)).isEmpty());
    CHECK((e = runTunnel({proxyFor(socks4, ProxyType::Socks4)}, byName)).isEmpty());   // SOCKS4A
    CHECK((e = runTunnel({proxyFor(http, ProxyType::Https)}, byName)).isEmpty());
    CHECK((e = runTunnel({proxyFor(httpAuth, ProxyType::Https, "alice", "pw")}, byIp)).isEmpty());
    e = runTunnel({proxyFor(httpAuth, ProxyType::Https)}, byIp);
    CHECK(e.contains("407"));
    // chain: SOCKS5 -> HTTPS -> SOCKS4 -> target
    CHECK((e = runTunnel({proxyFor(socks5, ProxyType::Socks5), proxyFor(http, ProxyType::Https),
                          proxyFor(socks4, ProxyType::Socks4)}, byName)).isEmpty());
    if (!e.isEmpty())
        std::fprintf(stderr, "  chain error: %s\n", qPrintable(e));
    // unreachable proxy
    ProxyServer dead;
    dead.address = "127.0.0.1";
    dead.port = 1;
    e = runTunnel({dead}, byIp);
    CHECK(e.startsWith("Could not connect to proxy 127.0.0.1:1"));
}

// ---- UDP over SOCKS5 -------------------------------------------------------

// A sockaddr_in as the driver passes it: family(LE) port(BE) addr(BE) + padding.
static QByteArray makeSockaddr4(quint32 ipv4, quint16 port)
{
    QByteArray sa(16, '\0');
    sa[0] = 2;   // AF_INET
    const quint16 bePort = qToBigEndian(port);
    memcpy(sa.data() + 2, &bePort, 2);
    const quint32 beIp = qToBigEndian(ipv4);
    memcpy(sa.data() + 4, &beIp, 4);
    return sa;
}

// A SOCKS5 proxy that supports UDP ASSOCIATE and echoes UDP datagrams back,
// keeping the SOCKS5 UDP header (so the reply appears to come from the target).
class TestUdpProxy : public QTcpServer {
public:
    TestUdpProxy()
    {
        m_udp = new QUdpSocket(this);
        m_udp->bind(QHostAddress::LocalHost, 0);
        m_relayPort = m_udp->localPort();
        connect(m_udp, &QUdpSocket::readyRead, this, [this] {
            while (m_udp->hasPendingDatagrams()) {
                QByteArray buf(int(m_udp->pendingDatagramSize()), '\0');
                QHostAddress from;
                quint16 fp = 0;
                m_udp->readDatagram(buf.data(), buf.size(), &from, &fp);
                if (buf.size() < 4)
                    continue;
                const quint8 atyp = quint8(buf[3]);
                int hdr;
                if (atyp == 1)
                    hdr = 10;
                else if (atyp == 4)
                    hdr = 22;
                else if (atyp == 3)
                    hdr = 5 + quint8(buf[4]) + 2;
                else
                    continue;
                if (buf.size() < hdr)
                    continue;
                lastAtyp = atyp;
                m_udp->writeDatagram(buf, from, fp);   // echo header + payload
            }
        });
        listen(QHostAddress::LocalHost);
        connect(this, &QTcpServer::newConnection, this, [this] {
            while (QTcpSocket *c = nextPendingConnection())
                handle(c);
        });
    }
    quint16 relayPort() const { return m_relayPort; }
    int lastAtyp = 0;

private:
    void handle(QTcpSocket *c)
    {
        auto *buf = new QByteArray;
        auto *stage = new int(0);
        connect(c, &QTcpSocket::readyRead, c, [=] {
            *buf += c->readAll();
            process(c, buf, stage);
        });
        connect(c, &QTcpSocket::disconnected, c, [=] {
            delete buf;
            delete stage;
            c->deleteLater();
        });
    }
    void process(QTcpSocket *c, QByteArray *buf, int *stage)
    {
        if (*stage == 0) {
            if (buf->size() < 2 || buf->size() < 2 + quint8((*buf)[1]))
                return;
            buf->remove(0, 2 + quint8((*buf)[1]));
            c->write(QByteArray("\x05\x00", 2));   // no auth
            *stage = 2;
        }
        if (*stage == 2) {
            if (buf->size() < 5)
                return;
            const quint8 atyp = quint8((*buf)[3]);
            int off;
            if (atyp == 1) {
                if (buf->size() < 10)
                    return;
                off = 8;
            } else if (atyp == 3) {
                const int l = quint8((*buf)[4]);
                if (buf->size() < 5 + l + 2)
                    return;
                off = 5 + l;
            } else {
                if (buf->size() < 22)
                    return;
                off = 20;
            }
            buf->remove(0, off + 2);
            *stage = 3;
            QByteArray rep("\x05\x00\x00\x01", 4);   // success, BND = 127.0.0.1:relayPort
            const quint32 beIp = qToBigEndian<quint32>(0x7F000001);
            rep.append(reinterpret_cast<const char *>(&beIp), 4);
            const quint16 bePort = qToBigEndian(m_relayPort);
            rep.append(reinterpret_cast<const char *>(&bePort), 2);
            c->write(rep);
        }
    }
    QUdpSocket *m_udp;
    quint16 m_relayPort = 0;
};

// Drives one UDP datagram through a UdpRelaySession and returns the delivered
// payload (empty on timeout). gotRemote receives the source handed back.
static QByteArray runUdp(Relay *relay, const ProxyServer &proxy, const UdpDatagram &dg, QByteArray *gotRemote,
                         bool *bypassed = nullptr)
{
    QByteArray payload;
    auto *s = new UdpRelaySession(relay, dg, proxy);
    s->setSinks([&](const QByteArray &r, const QByteArray &pl) { if (gotRemote) *gotRemote = r; payload = pl; },
                [&](const UdpDatagram &) { if (bypassed) *bypassed = true; });
    QElapsedTimer t;
    t.start();
    while (payload.isEmpty() && (!bypassed || !*bypassed) && t.elapsed() < 5000)
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
    s->close();
    QCoreApplication::processEvents();
    return payload;
}

// Reads from sock until it holds at least n bytes (or 5 s pass).
static QByteArray readAtLeast(QTcpSocket &sock, int n, QByteArray *buf)
{
    QElapsedTimer t;
    t.start();
    while (buf->size() < n && t.elapsed() < 5000) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        *buf += sock.readAll();
    }
    const QByteArray head = buf->left(n);
    buf->remove(0, head.size());
    return head;
}

// The proxy gateway: SOCKS5 and HTTP CONNECT tunnels to an echo server, with
// data sent both together with the request and after the tunnel is open.
// DNS over TCP: answers every A query with 203.0.113.7 (or NXDOMAIN for
// "missing.test"), and counts the queries.
class TcpDnsServer : public QTcpServer {
public:
    TcpDnsServer()
    {
        listen(QHostAddress::LocalHost);
        connect(this, &QTcpServer::newConnection, this, [this] {
            while (QTcpSocket *c = nextPendingConnection()) {
                auto buf = std::make_shared<QByteArray>();
                connect(c, &QTcpSocket::readyRead, c, [this, c, buf] {
                    *buf += c->readAll();
                    if (buf->size() < 2)
                        return;
                    const int len = qFromBigEndian<quint16>(reinterpret_cast<const uchar *>(buf->constData()));
                    if (buf->size() < 2 + len)
                        return;
                    const QByteArray query = buf->mid(2, len);
                    dns::Question q;
                    if (!dns::parseQuestion(query, &q))
                        return;
                    ++queries;
                    const bool missing = q.name == "missing.test";
                    const QByteArray resp = dns::buildResponse(query, q, missing ? QList<QHostAddress>{} : QList<QHostAddress>{QHostAddress("203.0.113.7")},
                                                               120, missing ? 3 : 0);
                    QByteArray framed(2, '\0');
                    qToBigEndian<quint16>(quint16(resp.size()), reinterpret_cast<uchar *>(framed.data()));
                    c->write(framed + resp);
                });
                connect(c, &QTcpSocket::disconnected, c, &QObject::deleteLater);
            }
        });
    }
    int queries = 0;
};

static void testProxyDns()
{
    QHostAddress a;
    quint16 port = 0;
    CHECK(ProxyDns::parseServer("8.8.8.8", &a, &port) && a == QHostAddress("8.8.8.8") && port == 53);
    CHECK(ProxyDns::parseServer(" 1.1.1.1:5353 ", &a, &port) && port == 5353);
    CHECK(ProxyDns::parseServer("[2001:db8::1]:54", &a, &port) && a == QHostAddress("2001:db8::1") && port == 54);
    CHECK(ProxyDns::parseServer("2001:db8::1", &a, &port) && port == 53);
    CHECK(!ProxyDns::parseServer("dns.google", &a, &port));
    CHECK(!ProxyDns::parseServer("8.8.8.8:0", &a, &port));

    TcpDnsServer server;
    TestProxy socks5(TestProxy::Socks5);
    Profile profile;
    ProxyServer px = proxyFor(socks5, ProxyType::Socks5);
    px.id = 100;
    profile.proxies << px;
    ProxyChain chain;
    chain.id = 101;
    chain.name = "C";
    chain.members << ChainMember{100, true};
    profile.chains << chain;
    const QString dnsServer = QString("127.0.0.1:%1").arg(server.serverPort());

    ProxyDns resolver(nullptr);
    auto lookup = [&](int id, const QString &name, QString *err) {
        QList<QHostAddress> out;
        bool done = false;
        resolver.resolve(profile, id, dnsServer, name, [&](const QList<QHostAddress> &addrs, const QString &e) {
            out = addrs;
            *err = e;
            done = true;
        });
        QElapsedTimer t;
        t.start();
        while (!done && t.elapsed() < 5000)
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        return out;
    };
    QString err;
    QList<QHostAddress> got = lookup(100, "www.example.com", &err);
    CHECK(got.size() == 1 && got[0] == QHostAddress("203.0.113.7"));
    CHECK(socks5.requests.contains(dnsServer));   // the query went through the proxy
    CHECK(server.queries == 1);
    got = lookup(100, "WWW.example.com", &err);   // cached
    CHECK(got.size() == 1 && server.queries == 1);
    got = lookup(101, "chain.example.com", &err);   // through a chain
    CHECK(got.size() == 1 && server.queries == 2);
    got = lookup(100, "missing.test", &err);
    CHECK(got.isEmpty() && err == "host not found");
    got = lookup(999, "www.example.com", &err);
    CHECK(got.isEmpty() && err.contains("does not exist"));
}

static void testGateway()
{
    EchoServer echo;
    QStringList logLines;
    const QMetaObject::Connection logConn =
        QObject::connect(&Logger::instance(), &Logger::entryAdded, [&](int, const QString &line) { logLines << line; });
    ProxyGateway gw;
    // The forwarded connections are recorded in the packet capture.
    Capture cap;
    cap.setEnabled(true);
    gw.setCapture(&cap);
    ProxyGateway::Config cfg;
    cfg.enabled = true;
    cfg.listenAddress = QHostAddress::LocalHost;
    cfg.httpPort = 0;
    cfg.socksPort = 0;
    cfg.mode = ProxyGateway::Mode::Direct;
    QString err;
    CHECK(gw.start(cfg, &err));
    CHECK(gw.httpPort() != 0 && gw.socksPort() != 0);

    {   // SOCKS5
        QTcpSocket c;
        c.connectToHost(QHostAddress::LocalHost, gw.socksPort());
        c.write(QByteArray("\x05\x01\x00", 3));
        QByteArray buf;
        CHECK(readAtLeast(c, 2, &buf) == QByteArray("\x05\x00", 2));
        QByteArray req("\x05\x01\x00\x01\x7f\x00\x00\x01", 8);
        req += char(echo.serverPort() >> 8);
        req += char(echo.serverPort() & 0xff);
        c.write(req + "early");   // data right behind the request
        const QByteArray reply = readAtLeast(c, 10, &buf);
        CHECK(reply.size() == 10 && reply.at(1) == 0);
        CHECK(readAtLeast(c, 5, &buf) == "early");
        c.write("after-open");    // data once the tunnel is open
        CHECK(readAtLeast(c, 10, &buf) == "after-open");
        c.write("again");
        CHECK(readAtLeast(c, 5, &buf) == "again");
    }
    {   // HTTP CONNECT
        QTcpSocket c;
        c.connectToHost(QHostAddress::LocalHost, gw.httpPort());
        c.write(QString("CONNECT 127.0.0.1:%1 HTTP/1.1\r\nHost: x\r\n\r\n").arg(echo.serverPort()).toLatin1());
        const QByteArray ok("HTTP/1.1 200 Connection Established\r\n\r\n");
        QByteArray buf;
        CHECK(readAtLeast(c, ok.size(), &buf) == ok);
        c.write("tls-hello");
        CHECK(readAtLeast(c, 9, &buf) == "tls-hello");
        c.write("more");
        CHECK(readAtLeast(c, 4, &buf) == "more");
    }
    CHECK(gw.running());
    // Forwarded bytes, both ways ("early" + "after-open" + "again" + "tls-hello" + "more").
    CHECK(gw.totalSent() == 33 && gw.totalReceived() == 33);
    gw.stop();
    CHECK(!gw.running());
    QObject::disconnect(logConn);
    {
        const QList<CaptureSummary> rows = cap.summaries();
        CHECK(rows.size() == 2);
        qint64 up = 0, down = 0;
        for (const CaptureSummary &r : rows) {
            CHECK(r.meta.appName == "[Gateway] 127.0.0.1" && !r.open);
            CHECK(r.meta.target == QString("127.0.0.1:%1").arg(echo.serverPort()));
            CHECK(r.meta.srcAddr == QHostAddress(QHostAddress::LocalHost) && r.meta.dstPort == echo.serverPort());
            up += r.up;
            down += r.down;
        }
        // Exactly the forwarded payload, not the proxy handshakes.
        CHECK(up == 33 && down == 33);
        if (!rows.isEmpty()) {
            const CaptureEntry e = cap.entry(rows.first().meta.id);
            CHECK(!e.segs.isEmpty() && e.segs.first().dir == CaptureDir::Up);
        }
    }
    {
        // Whose traffic is captured can be chosen: this computer's, the gateway's.
        Capture c;
        c.setEnabled(true);
        CHECK(c.capturing(Capture::Source::Local) && c.capturing(Capture::Source::Gateway));
        c.setSourceEnabled(Capture::Source::Local, false);
        CHECK(!c.capturing(Capture::Source::Local) && c.capturing(Capture::Source::Gateway));
        CaptureMeta m;
        m.appName = "app.exe";
        m.srcAddr = QHostAddress::LocalHost;
        m.srcPort = 5000;
        m.dstAddr = QHostAddress("192.0.2.1");
        m.dstPort = 53;
        c.datagram(m, "UDP", CaptureDir::Up, "x", 1);
        CHECK(c.summaries().isEmpty());
        c.setSourceEnabled(Capture::Source::Local, true);
        c.datagram(m, "UDP", CaptureDir::Up, "x", 1);
        CHECK(c.summaries().size() == 1);
        c.setEnabled(false);
        CHECK(!c.capturing(Capture::Source::Gateway));
    }
    // Each connection is logged as the gateway's, with the client's plain IPv4 address.
    const QString opened = QString("[Gateway] 127.0.0.1 - 127.0.0.1:%1 via").arg(echo.serverPort());
    CHECK(logLines.filter(opened).size() == 2);
    // ...with the adapter it actually left through (here, loopback).
    QString loopName;
    for (const netif::Adapter &a : netif::adapters())
        if (a.loopback && a.up)
            loopName = a.name;
    CHECK(!loopName.isEmpty() && logLines.filter(opened).filter(", adapter " + loopName).size() == 2);
    CHECK(logLines.filter("[Gateway] 127.0.0.1 - ").filter("closed").size() == 2);
}

// A local proxy program's own connections are not sent back into it.
static void testLoopGuard()
{
    CHECK(loopguard::isLocalAddress("127.0.0.1") && loopguard::isLocalAddress("localhost") && loopguard::isLocalAddress("::1"));
    CHECK(!loopguard::isLocalAddress("203.0.113.9") && !loopguard::isLocalAddress("proxy.example.com"));
    // This process plays the local proxy: it listens on the proxy's port.
    QTcpServer server;
    CHECK(server.listen(QHostAddress::LocalHost, 0));
    const quint32 self = quint32(QCoreApplication::applicationPid());
    CHECK(loopguard::listeners().value(self).contains(server.serverPort()));
    Profile p = Profile::createDefault();
    ProxyServer local;
    local.id = 100;
    local.address = "127.0.0.1";
    local.port = server.serverPort();
    p.proxies << local;
    CHECK(loopguard::localProxyOf(self, p) == QString("127.0.0.1:%1").arg(server.serverPort()));
    CHECK(loopguard::localProxyOf(4, p).isEmpty());
    // A proxy elsewhere on the same port is not this program's.
    Profile remote = p;
    remote.proxies[remote.proxies.size() - 1].address = "203.0.113.9";
    CHECK(loopguard::localProxyOf(self, remote).isEmpty());

    RuleMatch m;
    m.ruleName = "Default";
    m.action = {ActionType::Proxy, 100};
    CHECK(loopguard::bypass(self, "proxy.exe", p, &m));
    CHECK(m.action.type == ActionType::Direct && m.ruleName == "Default");
    RuleMatch chain;
    chain.action = {ActionType::Chain, 1};
    CHECK(loopguard::bypass(self, "proxy.exe", p, &chain) && chain.action.type == ActionType::Direct);
    RuleMatch block;
    block.action = {ActionType::Block, 0};
    CHECK(!loopguard::bypass(self, "proxy.exe", p, &block) && block.action.type == ActionType::Block);
    // Off with the loop detection option.
    p.options.loopDetection = false;
    RuleMatch off;
    off.action = {ActionType::Proxy, 100};
    CHECK(!loopguard::bypass(self, "proxy.exe", p, &off) && off.action.type == ActionType::Proxy);
    // Not listening any more: an ordinary program again.
    server.close();
    p.options.loopDetection = true;
    QElapsedTimer t;
    t.start();
    while (!loopguard::localProxyOf(self, p).isEmpty() && t.elapsed() < 3000)
        QCoreApplication::processEvents(QEventLoop::AllEvents, 100);
    CHECK(loopguard::localProxyOf(self, p).isEmpty());
}

// Rules bound to a network adapter (Proxifier's rule "Advanced" interface).
static void testInterfaces()
{
    // The loopback adapter is always there, with 127.0.0.1.
    QString loopId;
    for (const netif::Adapter &a : netif::adapters())
        if (a.loopback && a.up)
            loopId = a.id;
    CHECK(!loopId.isEmpty() && loopId.startsWith('{'));
    CHECK(netif::sourceAddress(loopId, QAbstractSocket::IPv4Protocol) == QHostAddress(QHostAddress::LocalHost));
    const QString absent = "{00000000-0000-0000-0000-000000000000}";
    CHECK(!netif::isUp(absent));
    CHECK(netif::sourceAddress(absent, QAbstractSocket::IPv4Protocol).isNull());
    CHECK(netif::displayName(absent) == absent);
    // A local address names its adapter, also as a v4-mapped address.
    CHECK(netif::nameForAddress(QHostAddress(QHostAddress::LocalHost)) == netif::displayName(loopId));
    CHECK(netif::nameForAddress(QHostAddress("::ffff:127.0.0.1")) == netif::displayName(loopId));
    CHECK(netif::nameForAddress(QHostAddress("203.0.113.9")) == "203.0.113.9");

    // The profile keeps the adapter in Proxifier's attributes on <Rule>.
    {
        Profile p = Profile::createDefault();
        Rule r;
        r.name = "bound";
        r.applications = "game.exe";
        r.action.type = ActionType::Direct;
        r.action.interfaceId = loopId;
        r.action.skipIfInterfaceDown = true;
        p.rules.prepend(r);
        Rule b;
        b.name = "blocked";
        b.action.type = ActionType::Block;
        b.action.interfaceId = loopId;   // a blocked connection has no adapter
        p.rules.prepend(b);
        const QByteArray xml = p.toXml();
        CHECK(xml.contains("<Rule enabled=\"true\" interfaceId=\"" + loopId.toUtf8() + "\" skipIfInterfaceDown=\"true\">"));
        Profile q;
        QString err;
        CHECK(q.fromXml(xml, &err));
        CHECK(q.rules.size() >= 2);
        if (q.rules.size() >= 2) {
            CHECK(q.rules[0].action.type == ActionType::Block && q.rules[0].action.interfaceId.isEmpty());
            CHECK(q.rules[1].action.interfaceId == loopId && q.rules[1].action.skipIfInterfaceDown);
        }
        // As Proxifier 4 writes it (a rule of a real profile).
        const QByteArray proxied =
            R"(<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<ProxifierProfile version="102" platform="Windows" product_id="0" product_minver="400">
  <ProxyList><Proxy id="100" type="SOCKS5"><Address>127.0.0.1</Address><Port>1080</Port></Proxy></ProxyList>
  <RuleList>
    <Rule enabled="true" interfaceId="{1D741CCB-726B-4AEB-A0C7-B816F1F8DC3D}" skipIfInterfaceDown="false">
      <Action type="Proxy">100</Action><Applications>game.exe</Applications><Name>p</Name></Rule>
    <Rule enabled="true"><Action type="Direct" /><Name>Default</Name></Rule>
  </RuleList>
</ProxifierProfile>)";
        Profile r2;
        CHECK(r2.fromXml(proxied, &err));
        CHECK(!r2.rules.isEmpty() && r2.rules[0].action.type == ActionType::Proxy && r2.rules[0].action.id == 100
              && r2.rules[0].action.interfaceId == "{1D741CCB-726B-4AEB-A0C7-B816F1F8DC3D}"
              && !r2.rules[0].action.skipIfInterfaceDown);
    }

    // "Ignore" steps over a rule whose adapter is down; "use the default" keeps it.
    {
        Profile p = Profile::createDefault();
        Rule skip;
        skip.name = "office";
        skip.applications = "app.exe";
        skip.action = {ActionType::Block, 0};
        skip.action.type = ActionType::Direct;
        skip.action.interfaceId = absent;
        skip.action.skipIfInterfaceDown = true;
        Rule keep = skip;
        keep.name = "keep";
        keep.applications = "other.exe";
        keep.action.skipIfInterfaceDown = false;
        Rule up = skip;
        up.name = "up";
        up.applications = "loop.exe";
        up.action.interfaceId = loopId;
        p.rules.prepend(up);
        p.rules.prepend(keep);
        p.rules.prepend(skip);
        RuleEngine engine(p);
        ConnectionRequest req;
        req.ip = QHostAddress("1.2.3.4");
        req.port = 80;
        req.appName = "app.exe";
        CHECK(engine.match(req).ruleName != "office");
        req.appName = "other.exe";
        CHECK(engine.match(req).ruleName == "keep");
        req.appName = "loop.exe";
        const RuleMatch m = engine.match(req);
        CHECK(m.ruleName == "up" && m.action.interfaceId == loopId);
    }

    // A connection bound to the loopback adapter, and one whose adapter is gone
    // (made through the system's choice).
    {
        EchoServer echo;
        for (const QString &id : {loopId, absent}) {
            QTcpSocket sock;
            Endpoint target;
            target.ip = QHostAddress::LocalHost;
            target.port = echo.serverPort();
            ProxyConnector conn(&sock, {}, target, nullptr, 5000);
            conn.setInterface(id);
            bool ok = false, done = false;
            QObject::connect(&conn, &ProxyConnector::connected, [&](const QByteArray &) { ok = true; done = true; });
            QObject::connect(&conn, &ProxyConnector::failed, [&](const QString &) { done = true; });
            conn.start();
            QElapsedTimer t;
            t.start();
            while (!done && t.elapsed() < 5000)
                QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            CHECK(ok);
            CHECK(conn.boundInterface() == (id == loopId ? loopId : QString()));
            if (id == loopId)
                CHECK(sock.localAddress() == QHostAddress(QHostAddress::LocalHost));
        }
    }

    // UDP of a direct rule bound to an adapter: sent from it, replies delivered
    // as from the address the application used.
    {
        FlowTable flows;
        Relay relay(&flows);
        QUdpSocket server;
        CHECK(server.bind(QHostAddress::LocalHost, 0));
        QObject::connect(&server, &QUdpSocket::readyRead, [&] {
            while (server.hasPendingDatagrams()) {
                QHostAddress from;
                quint16 port = 0;
                QByteArray d(int(server.pendingDatagramSize()), 0);
                server.readDatagram(d.data(), d.size(), &from, &port);
                server.writeDatagram("re:" + d, from, port);
            }
        });
        UdpDatagram dg;
        dg.id = 7;
        dg.proxyId = 0;
        dg.interfaceId = loopId;
        dg.appName = "app.exe";
        dg.ruleName = "LAN";
        dg.remote = makeSockaddr4(0x7F000001, server.localPort());
        dg.data = "hello";
        QByteArray gotRemote;
        bool bypassed = false;
        QStringList logLines;
        const auto logConn = QObject::connect(&Logger::instance(), &Logger::entryAdded, [&](int, const QString &line) { logLines << line; });
        CHECK(runUdp(&relay, ProxyServer{}, dg, &gotRemote, &bypassed) == "re:hello");
        QObject::disconnect(logConn);
        CHECK(gotRemote == dg.remote && !bypassed);
        // The log names the rule it matched and the adapter it went out through.
        CHECK(logLines.filter("app.exe - ").filter("LAN").filter(netif::displayName(loopId)).size() == 1);
        // The adapter is gone: sent normally (the system's default adapter).
        dg.interfaceId = absent;
        bypassed = false;
        runUdp(&relay, ProxyServer{}, dg, &gotRemote, &bypassed);
        CHECK(bypassed);
    }
}

static void testUdpProxy()
{
    FlowTable flows;
    Relay relay(&flows);
    TestUdpProxy proxy;
    Capture cap;
    cap.setEnabled(true);
    relay.setCapture(&cap);

    ProxyServer p;
    p.type = ProxyType::Socks5;
    p.address = "127.0.0.1";
    p.port = proxy.serverPort();

    // IPv4 target: wrapped with ATYP=1, echoed back as from the same address.
    UdpDatagram dg;
    dg.id = 1;
    dg.remote = makeSockaddr4(0x7F000001, 9999);
    dg.data = "ping-udp";
    QByteArray gotRemote;
    CHECK(runUdp(&relay, p, dg, &gotRemote) == "ping-udp");
    CHECK(gotRemote == dg.remote);
    CHECK(proxy.lastAtyp == 1);
    // The tunnelled datagram and its reply are one UDP entry in the capture.
    {
        const QList<CaptureSummary> rows = cap.summaries();
        CHECK(rows.size() == 1);
        if (!rows.isEmpty()) {
            const CaptureEntry e = cap.entry(rows.first().meta.id);
            CHECK(e.meta.udp && e.proto == "UDP");
            CHECK(e.meta.target == "127.0.0.1:9999");
            CHECK(e.segs.size() == 2);
            if (e.segs.size() == 2) {
                CHECK(e.segs[0].dir == CaptureDir::Up && e.segs[0].data == "ping-udp");
                CHECK(e.segs[1].dir == CaptureDir::Down && e.segs[1].data == "ping-udp");
            }
        }
    }

    // Fake-DNS target: sent by host name with ATYP=3, delivered as from the fake IP.
    UdpDatagram dgn;
    dgn.id = 2;
    dgn.remote = makeSockaddr4(0xC6120005, 5353);   // 198.18.0.5 (a fake DNS address)
    dgn.hostname = "echo.test";
    dgn.fakeIp = true;
    dgn.data = "by-name";
    QByteArray gotRemote2;
    CHECK(runUdp(&relay, p, dgn, &gotRemote2) == "by-name");
    CHECK(gotRemote2 == dgn.remote);
    CHECK(proxy.lastAtyp == 3);
    // A fake-DNS target is captured by host name, without the placeholder IP.
    {
        bool found = false;
        for (const CaptureSummary &r : cap.summaries())
            if (r.meta.hostname == "echo.test") {
                found = true;
                CHECK(r.meta.dstAddr.isNull());
                CHECK(r.meta.target == "echo.test:5353");
                CHECK(r.up == 7 && r.down == 7);
            }
        CHECK(found);
    }
    relay.setCapture(nullptr);

    // A proxy that is not reachable falls back to sending directly (bypass).
    ProxyServer dead;
    dead.type = ProxyType::Socks5;
    dead.address = "127.0.0.1";
    dead.port = 1;
    UdpDatagram dgd;
    dgd.id = 3;
    dgd.remote = makeSockaddr4(0x7F000001, 9999);
    dgd.data = "x";
    bool bypassed = false;
    QByteArray none;
    runUdp(&relay, dead, dgd, &none, &bypassed);
    CHECK(bypassed);
}

// ---- WinDivert packet rewriting -------------------------------------------

// Folds a 16-bit ones-complement sum over bytes read big-endian; a correct
// checksum makes the sum over the covered area (checksum field included) 0xFFFF.
static quint16 onesSum(const unsigned char *p, int n, quint32 acc = 0)
{
    for (; n > 1; n -= 2, p += 2)
        acc += (quint32(p[0]) << 8) | p[1];
    if (n)
        acc += quint32(p[0]) << 8;
    while (acc >> 16)
        acc = (acc & 0xffff) + (acc >> 16);
    return quint16(acc);
}

static void testWinDivertPacket()
{
    // --- IPv4 TCP SYN -------------------------------------------------------
    unsigned char pkt[40] = {
        0x45, 0x00, 0x00, 0x28,            // ver/ihl, tos, total length 40
        0x12, 0x34, 0x00, 0x00,            // id, flags/frag
        0x40, 0x06, 0x00, 0x00,            // ttl, proto=TCP, checksum
        10, 0, 0, 5,                       // src 10.0.0.5
        93, 184, 216, 34,                  // dst 93.184.216.34
        0x30, 0x39, 0x01, 0xbb,            // sport 12345, dport 443
        0x00, 0x00, 0x00, 0x01,            // seq
        0x00, 0x00, 0x00, 0x00,            // ack
        0x50, 0x02, 0xfa, 0xf0,            // data offset 5, SYN, window
        0x00, 0x00, 0x00, 0x00,            // checksum, urg
    };
    CHECK(wdpkt::recalcTcpChecksums(pkt, sizeof(pkt)));
    CHECK(onesSum(pkt, 20) == 0xffff);              // IPv4 header checksum valid

    wdpkt::Endpoints ep;
    CHECK(wdpkt::readTcp(pkt, sizeof(pkt), &ep));
    CHECK(!ep.v6);
    CHECK(ep.srcPort == 12345 && ep.dstPort == 443);
    const unsigned char src[4] = {10, 0, 0, 5};
    const unsigned char dst[4] = {93, 184, 216, 34};
    CHECK(std::memcmp(ep.src, src, 4) == 0);
    CHECK(std::memcmp(ep.dst, dst, 4) == 0);

    // Redirect to the source IP:relayPort, preserving the source port.
    CHECK(wdpkt::setTcpDst(pkt, sizeof(pkt), src, 8888));
    CHECK(wdpkt::readTcp(pkt, sizeof(pkt), &ep));
    CHECK(std::memcmp(ep.dst, src, 4) == 0 && ep.dstPort == 8888 && ep.srcPort == 12345);
    CHECK(onesSum(pkt, 20) == 0xffff);
    {
        // The TCP checksum (pseudo-header + segment) must validate too.
        quint32 acc = 0;
        acc += onesSum(pkt + 12, 8);        // src + dst
        acc += 6 + 20;                      // protocol + TCP length
        CHECK(onesSum(pkt + 20, 20, acc) == 0xffff);
    }

    // Restore the original server as the source on the reply path.
    CHECK(wdpkt::setTcpSrc(pkt, sizeof(pkt), dst, 443));
    CHECK(wdpkt::readTcp(pkt, sizeof(pkt), &ep));
    CHECK(std::memcmp(ep.src, dst, 4) == 0 && ep.srcPort == 443);

    // --- IPv6 TCP -----------------------------------------------------------
    unsigned char p6[60] = {
        0x60, 0x00, 0x00, 0x00,            // version, traffic class, flow label
        0x00, 0x14, 0x06, 0x40,            // payload length 20, next header TCP, hop limit
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,   // src 2001:db8::1
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,   // dst 2001:db8::2
        0xd4, 0x31, 0x01, 0xbb,            // sport 54321, dport 443
        0, 0, 0, 1, 0, 0, 0, 0,
        0x50, 0x02, 0xfa, 0xf0,
        0x00, 0x00, 0x00, 0x00,
    };
    CHECK(wdpkt::recalcTcpChecksums(p6, sizeof(p6)));
    CHECK(wdpkt::readTcp(p6, sizeof(p6), &ep));
    CHECK(ep.v6 && ep.srcPort == 54321 && ep.dstPort == 443);
    {
        quint32 acc = 0;
        acc += onesSum(p6 + 8, 32);         // src + dst
        acc += 20 + 6;                      // TCP length + next header
        CHECK(onesSum(p6 + 40, 20, acc) == 0xffff);
    }

    // Non-TCP / too-short buffers are rejected.
    unsigned char bad[8] = {0x45, 0, 0, 8, 0, 0, 0, 0};
    CHECK(!wdpkt::readTcp(bad, sizeof(bad), &ep));

    // --- UDP build + parse round-trip (IPv4) ----------------------------------
    const unsigned char us[4] = {192, 168, 1, 10};
    const unsigned char ud[4] = {8, 8, 8, 8};
    const unsigned char msg[9] = {'h', 'e', 'l', 'l', 'o', '-', 'u', 'd', 'p'};
    unsigned char ub[64];
    const unsigned un = wdpkt::buildUdp(false, us, 5555, ud, 53, msg, sizeof(msg), ub, sizeof(ub));
    CHECK(un == 20 + 8 + sizeof(msg));
    CHECK(onesSum(ub, 20) == 0xffff);                 // IPv4 header checksum valid
    {
        // UDP checksum (pseudo-header + segment) valid.
        quint32 pseudo = (quint32(ub[12]) << 8 | ub[13]) + (quint32(ub[14]) << 8 | ub[15])
                         + (quint32(ub[16]) << 8 | ub[17]) + (quint32(ub[18]) << 8 | ub[19])
                         + 17u /*proto*/ + (8u + sizeof(msg)) /*udp length*/;
        CHECK(onesSum(ub + 20, int(8 + sizeof(msg)), pseudo) == 0xffff);
    }
    wdpkt::Endpoints uep;
    const unsigned char *up = nullptr;
    unsigned upl = 0;
    CHECK(wdpkt::readUdp(ub, un, &uep, &up, &upl));
    CHECK(!uep.v6 && uep.srcPort == 5555 && uep.dstPort == 53 && upl == sizeof(msg));
    CHECK(std::memcmp(up, msg, sizeof(msg)) == 0);
    CHECK(std::memcmp(uep.src, us, 4) == 0 && std::memcmp(uep.dst, ud, 4) == 0);

    // --- UDP build + parse round-trip (IPv6) ----------------------------------
    unsigned char us6[16] = {0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x0a};
    unsigned char ud6[16] = {0x20, 0x01, 0x48, 0x60, 0x48, 0x60, 0, 0, 0, 0, 0, 0, 0, 0, 0x88, 0x88};
    unsigned char ub6[80];
    const unsigned un6 = wdpkt::buildUdp(true, us6, 6000, ud6, 53, msg, sizeof(msg), ub6, sizeof(ub6));
    CHECK(un6 == 40 + 8 + sizeof(msg));
    CHECK(wdpkt::readUdp(ub6, un6, &uep, &up, &upl));
    CHECK(uep.v6 && uep.srcPort == 6000 && uep.dstPort == 53 && upl == sizeof(msg));
    CHECK(std::memcmp(uep.src, us6, 16) == 0 && std::memcmp(uep.dst, ud6, 16) == 0);
}

// ---- capture, HTTP parsing and exports -------------------------------------

static CaptureSegment seg(CaptureDir dir, const char *data, qint64 ts = 0)
{
    return CaptureSegment{dir, ts, QByteArray(data)};
}

static void testCapture()
{
    // HTTP with Content-Length.
    {
        CaptureEntry e;
        e.proto = "HTTP";
        e.meta.srcAddr = QHostAddress("192.168.1.5");
        e.meta.srcPort = 50000;
        e.meta.dstAddr = QHostAddress("93.184.216.34");
        e.meta.dstPort = 80;
        e.meta.hostname = "example.com";
        e.meta.startMs = 1700000000000LL;
        e.segs << seg(CaptureDir::Up, "GET /x HTTP/1.1\r\nHost: example.com\r\n\r\n", 10)
               << seg(CaptureDir::Down, "HTTP/1.1 200 OK\r\nContent-Length: 5\r\nContent-Type: text/plain\r\n\r\nhello", 20);

        const QList<HttpExchange> xs = parseHttp(e);
        CHECK(xs.size() == 1);
        CHECK(xs[0].request.method == "GET");
        CHECK(xs[0].request.uri == "/x");
        CHECK(xs[0].response.statusCode == 200);
        CHECK(xs[0].response.body == "hello");
        CHECK(xs[0].response.complete);

        // HAR round-trips through JSON with the request/response preserved.
        const QByteArray har = Capture::toHar({e});
        const QJsonObject log = QJsonDocument::fromJson(har).object()["log"].toObject();
        const QJsonArray entries = log["entries"].toArray();
        CHECK(entries.size() == 1);
        const QJsonObject en = entries[0].toObject();
        CHECK(en["request"].toObject()["method"].toString() == "GET");
        CHECK(en["request"].toObject()["url"].toString() == "http://example.com/x");
        CHECK(en["response"].toObject()["status"].toInt() == 200);
    }

    // Chunked response body.
    {
        CaptureEntry e;
        e.segs << seg(CaptureDir::Up, "GET / HTTP/1.1\r\nHost: h\r\n\r\n")
               << seg(CaptureDir::Down, "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n5\r\nhello\r\n6\r\n world\r\n0\r\n\r\n");
        const QList<HttpExchange> xs = parseHttp(e);
        CHECK(xs.size() == 1);
        CHECK(xs[0].response.body == "hello world");
        CHECK(xs[0].response.complete);
    }

    // A non-HTTP stream yields no exchanges.
    {
        CaptureEntry e;
        e.segs << seg(CaptureDir::Up, "\x16\x03\x01\x00\x05hello");
        CHECK(parseHttp(e).isEmpty());
    }

    // PCAPNG export: Section Header Block magic and a plausible size.
    {
        CaptureEntry e;
        e.proto = "HTTP";
        e.meta.srcAddr = QHostAddress("192.168.1.5");
        e.meta.srcPort = 50000;
        e.meta.dstAddr = QHostAddress("93.184.216.34");
        e.meta.dstPort = 80;
        e.meta.startMs = 1700000000000LL;
        e.segs << seg(CaptureDir::Up, "GET / HTTP/1.1\r\n\r\n", 10)
               << seg(CaptureDir::Down, "HTTP/1.1 200 OK\r\n\r\n", 20);
        const QByteArray pcap = Capture::toPcapng({e});
        CHECK(pcap.size() > 100);
        // SHB block type 0x0A0D0D0A, written little-endian.
        CHECK(quint8(pcap[0]) == 0x0A && quint8(pcap[1]) == 0x0D
              && quint8(pcap[2]) == 0x0D && quint8(pcap[3]) == 0x0A);
        // Byte-order magic 0x1A2B3C4D at offset 8 (little-endian).
        CHECK(quint8(pcap[8]) == 0x4D && quint8(pcap[9]) == 0x3C
              && quint8(pcap[10]) == 0x2B && quint8(pcap[11]) == 0x1A);
    }

    // PCAPNG with unknown endpoints (src 0.0.0.0 at connect time, fake-DNS dst):
    // the placeholders must not leak through as 0.0.0.0 / a shared fallback, and
    // a Name Resolution Block must be present.
    {
        CaptureEntry e;
        e.proto = "HTTP";
        e.meta.appName = "curl.exe";
        e.meta.srcAddr = QHostAddress(QHostAddress::AnyIPv4);   // 0.0.0.0
        e.meta.srcPort = 37205;
        e.meta.dstAddr = QHostAddress();                        // unknown (fake DNS)
        e.meta.dstPort = 80;
        e.meta.hostname = "example.com";
        e.meta.startMs = 1700000000000LL;
        e.segs << seg(CaptureDir::Up, "GET / HTTP/1.1\r\n\r\n", 10);
        const QByteArray pcap = Capture::toPcapng({e});

        // Walk the blocks to the first Enhanced Packet Block, and note the NRB.
        bool sawNrb = false;
        int off = 0, firstEpb = -1;
        while (off + 8 <= pcap.size()) {
            const quint32 type = quint8(pcap[off]) | (quint8(pcap[off + 1]) << 8)
                                 | (quint8(pcap[off + 2]) << 16) | (quint32(quint8(pcap[off + 3])) << 24);
            const quint32 len = quint8(pcap[off + 4]) | (quint8(pcap[off + 5]) << 8)
                                | (quint8(pcap[off + 6]) << 16) | (quint32(quint8(pcap[off + 7])) << 24);
            if (type == 0x00000004u)
                sawNrb = true;
            if (type == 0x00000006u) { firstEpb = off; break; }
            if (len < 12)
                break;
            off += len;
        }
        CHECK(sawNrb);
        CHECK(firstEpb >= 0);
        if (firstEpb >= 0) {
            const int ip = firstEpb + 28 + 14;   // EPB header + Ethernet
            CHECK(quint8(pcap[ip + 12]) == 10);   // client placeholder 10.x.x.x
            CHECK(quint8(pcap[ip + 16]) == 198);  // server placeholder 198.18.x.x
        }
    }

    // A decrypted HTTPS connection must not be exported on port 443: the payload
    // is plaintext, and Wireshark would otherwise dissect it as TLS and show a
    // garbled, incomplete stream. HTTP moves to port 80; a raw TLS capture keeps
    // 443 (it really is TLS there).
    {
        // Reads the first EPB's TCP destination port (the synthesized SYN goes
        // client -> server, so its destination port is the server port).
        auto firstTcpDstPort = [](const QByteArray &pcap) -> int {
            int off = 0;
            while (off + 8 <= pcap.size()) {
                const quint32 type = quint8(pcap[off]) | (quint8(pcap[off + 1]) << 8)
                                     | (quint8(pcap[off + 2]) << 16) | (quint32(quint8(pcap[off + 3])) << 24);
                const quint32 len = quint8(pcap[off + 4]) | (quint8(pcap[off + 5]) << 8)
                                    | (quint8(pcap[off + 6]) << 16) | (quint32(quint8(pcap[off + 7])) << 24);
                if (type == 0x00000006u) {
                    const int tcp = off + 28 + 14 + 20;   // EPB hdr + Ethernet + IPv4
                    return (quint8(pcap[tcp + 2]) << 8) | quint8(pcap[tcp + 3]);
                }
                if (len < 12)
                    break;
                off += len;
            }
            return -1;
        };

        CaptureEntry dec;
        dec.proto = "HTTP";
        dec.decrypted = true;
        dec.meta.srcAddr = QHostAddress("192.168.1.5");
        dec.meta.srcPort = 50000;
        dec.meta.dstAddr = QHostAddress("93.184.216.34");
        dec.meta.dstPort = 443;
        dec.segs << seg(CaptureDir::Up, "GET / HTTP/1.1\r\nHost: x\r\n\r\n", 10)
                 << seg(CaptureDir::Down, "HTTP/1.1 200 OK\r\n\r\n", 20);
        CHECK(firstTcpDstPort(Capture::toPcapng({dec})) == 80);
        // Keeping real ports leaves the decrypted stream on its true port.
        CHECK(firstTcpDstPort(Capture::toPcapng({dec}, true)) == 443);

        CaptureEntry raw = dec;
        raw.proto = "TLS";
        raw.decrypted = false;
        CHECK(firstTcpDstPort(Capture::toPcapng({raw})) == 443);
    }

    // Exported PDU: no block may exceed Wireshark's 262144-byte packet limit, so
    // a large run is split across several PDUs.
    {
        CaptureEntry big;
        big.proto = "HTTP";
        big.decrypted = true;
        big.meta.srcAddr = QHostAddress("10.0.0.2");
        big.meta.srcPort = 50000;
        big.meta.dstAddr = QHostAddress("93.184.216.34");
        big.meta.dstPort = 443;
        big.segs << seg(CaptureDir::Up, "GET / HTTP/1.1\r\n\r\n", 10)
                 << seg(CaptureDir::Down, QByteArray(1024 * 1024, 'x'), 20);   // 1 MB body
        const QByteArray pdu = Capture::toExportedPdu({big});
        int off = 0, maxCap = 0, epbs = 0;
        while (off + 8 <= pdu.size()) {
            const quint32 type = quint8(pdu[off]) | (quint8(pdu[off + 1]) << 8)
                                 | (quint8(pdu[off + 2]) << 16) | (quint32(quint8(pdu[off + 3])) << 24);
            const quint32 len = quint8(pdu[off + 4]) | (quint8(pdu[off + 5]) << 8)
                                | (quint8(pdu[off + 6]) << 16) | (quint32(quint8(pdu[off + 7])) << 24);
            if (type == 0x00000006u) {
                ++epbs;
                const int cap = quint8(pdu[off + 20]) | (quint8(pdu[off + 21]) << 8)
                                | (quint8(pdu[off + 22]) << 16) | (int(quint8(pdu[off + 23])) << 24);
                maxCap = qMax(maxCap, cap);
            }
            if (len < 12)
                break;
            off += len;
        }
        CHECK(epbs >= 6);               // 1 MB split into several PDUs
        CHECK(maxCap <= 262144);        // every one within Wireshark's limit
    }

    // Per-connection cap truncates and flags the entry.
    {
        Capture cap;
        cap.setEnabled(true);
        cap.setLimits(10, 0);
        CaptureMeta m;
        m.id = 1;
        cap.note(m);
        cap.append(1, CaptureDir::Up, QByteArray(100, 'a'), 0);
        const CaptureEntry e = cap.entry(1);
        CHECK(e.up == 10);
        CHECK(e.truncated);
    }

    // Capture filter: a list of rules applied as global / whitelist / blacklist.
    {
        Capture cap;
        const QHostAddress ip("93.184.216.34");

        CaptureFilter all;   // All: everything, rules ignored
        cap.setFilter(all);
        CHECK(cap.shouldCapture("chrome.exe", "", "example.com", ip, 443));

        CaptureFilter white;
        white.mode = CaptureFilter::Only;
        white.rules.append(CaptureRule{true, "chrome.exe", "", ""});
        cap.setFilter(white);
        CHECK(cap.shouldCapture("chrome.exe", "", "example.com", ip, 443));    // matches -> captured
        CHECK(!cap.shouldCapture("firefox.exe", "", "example.com", ip, 443));  // no match -> skipped

        CaptureFilter black;
        black.mode = CaptureFilter::Except;
        black.rules.append(CaptureRule{true, "", "", "443"});
        cap.setFilter(black);
        CHECK(!cap.shouldCapture("chrome.exe", "", "example.com", ip, 443));   // matches -> excluded
        CHECK(cap.shouldCapture("chrome.exe", "", "example.com", ip, 80));     // no match -> captured

        // A rule's fields are ANDed: target + port must both match.
        CaptureFilter hostPort;
        hostPort.mode = CaptureFilter::Only;
        hostPort.rules.append(CaptureRule{true, "", "*.example.com", "443"});
        cap.setFilter(hostPort);
        CHECK(cap.shouldCapture("x", "", "www.example.com", QHostAddress(), 443));
        CHECK(!cap.shouldCapture("x", "", "www.example.com", QHostAddress(), 80));   // port differs
        CHECK(!cap.shouldCapture("x", "", "other.org", QHostAddress(), 443));        // host differs

        // Multiple rules are ORed: a connection matching any rule is captured.
        CaptureFilter two;
        two.mode = CaptureFilter::Only;
        two.rules.append(CaptureRule{true, "chrome.exe", "", ""});
        two.rules.append(CaptureRule{true, "", "", "22"});
        cap.setFilter(two);
        CHECK(cap.shouldCapture("chrome.exe", "", "a.com", ip, 443));   // rule 1
        CHECK(cap.shouldCapture("ssh.exe", "", "a.com", ip, 22));       // rule 2
        CHECK(!cap.shouldCapture("ssh.exe", "", "a.com", ip, 443));     // neither

        // A disabled rule is ignored.
        CaptureFilter disabled;
        disabled.mode = CaptureFilter::Only;
        disabled.rules.append(CaptureRule{false, "chrome.exe", "", ""});
        cap.setFilter(disabled);
        CHECK(!cap.shouldCapture("chrome.exe", "", "a.com", ip, 443));

        // Empty whitelist captures nothing; empty blacklist captures everything.
        CaptureFilter emptyWhite;
        emptyWhite.mode = CaptureFilter::Only;
        cap.setFilter(emptyWhite);
        CHECK(!cap.shouldCapture("chrome.exe", "", "example.com", ip, 443));
        CaptureFilter emptyBlack;
        emptyBlack.mode = CaptureFilter::Except;
        cap.setFilter(emptyBlack);
        CHECK(cap.shouldCapture("chrome.exe", "", "example.com", ip, 443));
    }
}

// Certificates are inspected with OpenSSL directly (the same library the CA
// signs them with) rather than QSslCertificate, so the test verifies the real
// security properties: the leaf is signed by the root, carries the right SAN,
// and is not itself a CA.
namespace certtest {

X509 *parse(const QByteArray &pem)
{
    BIO *bio = BIO_new_mem_buf(pem.constData(), int(pem.size()));
    if (!bio)
        return nullptr;
    X509 *x = PEM_read_bio_X509(bio, nullptr, nullptr, nullptr);
    BIO_free(bio);
    return x;
}

QString commonName(X509_NAME *name)
{
    char buf[256] = {0};
    const int n = X509_NAME_get_text_by_NID(name, NID_commonName, buf, sizeof(buf));
    return n > 0 ? QString::fromUtf8(buf, n) : QString();
}

QStringList sans(X509 *x)
{
    QStringList out;
    auto *names = static_cast<GENERAL_NAMES *>(X509_get_ext_d2i(x, NID_subject_alt_name, nullptr, nullptr));
    if (!names)
        return out;
    for (int i = 0; i < sk_GENERAL_NAME_num(names); ++i) {
        const GENERAL_NAME *gn = sk_GENERAL_NAME_value(names, i);
        if (gn->type == GEN_DNS) {
            const auto *s = gn->d.dNSName;
            out << "DNS:" + QString::fromUtf8(reinterpret_cast<const char *>(ASN1_STRING_get0_data(s)),
                                              ASN1_STRING_length(s));
        } else if (gn->type == GEN_IPADD) {
            const auto *s = gn->d.iPAddress;
            if (ASN1_STRING_length(s) == 4) {
                const unsigned char *d = ASN1_STRING_get0_data(s);
                out << QString("IP:%1.%2.%3.%4").arg(d[0]).arg(d[1]).arg(d[2]).arg(d[3]);
            }
        }
    }
    GENERAL_NAMES_free(names);
    return out;
}

} // namespace certtest

// Reads the first Enhanced Packet Block's frame (Ethernet onwards), or empty.
static QByteArray firstEpbFrame(const QByteArray &pcap)
{
    int off = 0;
    while (off + 8 <= pcap.size()) {
        const quint32 type = quint8(pcap[off]) | (quint8(pcap[off + 1]) << 8)
                             | (quint8(pcap[off + 2]) << 16) | (quint32(quint8(pcap[off + 3])) << 24);
        const quint32 len = quint8(pcap[off + 4]) | (quint8(pcap[off + 5]) << 8)
                            | (quint8(pcap[off + 6]) << 16) | (quint32(quint8(pcap[off + 7])) << 24);
        if (type == 0x00000006u) {
            const int capLen = quint8(pcap[off + 20]) | (quint8(pcap[off + 21]) << 8)
                               | (quint8(pcap[off + 22]) << 16) | (quint8(pcap[off + 23]) << 24);
            return pcap.mid(off + 28, capLen);
        }
        if (len < 12)
            break;
        off += len;
    }
    return {};
}

static void testCaptureDatagrams()
{
    CaptureMeta base;
    base.pid = 1234;
    base.appName = "svchost.exe";
    base.srcAddr = QHostAddress("192.168.1.5");
    base.srcPort = 53001;
    base.dstAddr = QHostAddress("8.8.8.8");
    base.dstPort = 53;

    dns::Question q;
    q.name = "www.example.com";
    q.qtype = dns::TypeA;
    const QByteArray query = dns::buildQuery(0x1234, q.name, dns::TypeA);
    CHECK(dns::parseQuestion(query, &q));
    const QByteArray answer = dns::buildResponse(query, q, {QHostAddress("93.184.216.34")}, 300);

    // Off: nothing is recorded.
    {
        Capture cap;
        cap.dnsMessage(base, CaptureDir::Up, query, 1000);
        CHECK(cap.count() == 0);
    }

    // A query and its answer on one socket form one DNS entry.
    Capture cap;
    cap.setEnabled(true);
    cap.dnsMessage(base, CaptureDir::Up, query, 1000);
    cap.dnsMessage(base, CaptureDir::Down, answer, 1010);
    CHECK(cap.count() == 1);
    const QList<CaptureSummary> rows = cap.summaries();
    if (!rows.isEmpty()) {
        const CaptureSummary &r = rows.first();
        CHECK(r.proto == "DNS");
        CHECK(r.meta.udp);
        CHECK(!r.open);
        CHECK(!r.synthesized);
        CHECK(r.meta.target == "www.example.com @ 8.8.8.8:53");
        CHECK(r.meta.id & (quint64(1) << 63));   // apart from the relay's connection ids
        CHECK(r.up == query.size() && r.down == answer.size());
        const CaptureEntry e = cap.entry(r.meta.id);
        CHECK(e.segs.size() == 2);
    }

    // Another socket (source port) is another entry; a made-up answer is flagged.
    CaptureMeta other = base;
    other.srcPort = 53002;
    cap.dnsMessage(other, CaptureDir::Up, query, 2000);
    cap.dnsMessage(other, CaptureDir::Down, answer, 2001, true);
    CHECK(cap.count() == 2);
    bool sawSynth = false;
    for (const CaptureSummary &r : cap.summaries())
        sawSynth = sawSynth || (r.meta.srcPort == 53002 && r.synthesized);
    CHECK(sawSynth);

    // Clearing forgets the flows too: the same socket starts a fresh entry.
    cap.clear();
    CHECK(cap.count() == 0);
    cap.dnsMessage(base, CaptureDir::Up, query, 3000);
    CHECK(cap.count() == 1);

    // The capture filter matches DNS by the name asked for.
    {
        Capture f;
        f.setEnabled(true);
        CaptureFilter flt;
        flt.mode = CaptureFilter::Only;
        CaptureRule rule;
        rule.targets = "*.example.com";
        flt.rules << rule;
        f.setFilter(flt);
        f.dnsMessage(base, CaptureDir::Up, query, 1);
        CaptureMeta m2 = base;
        m2.srcPort = 53010;
        f.dnsMessage(m2, CaptureDir::Up, dns::buildQuery(7, "other.org", dns::TypeA), 2);
        CHECK(f.count() == 1);
    }

    // Exports: real UDP packets on port 53 in PCAPNG, "dns" PDUs, nothing in HAR.
    {
        Capture c;
        c.setEnabled(true);
        c.dnsMessage(base, CaptureDir::Up, query, 1000);
        c.dnsMessage(base, CaptureDir::Down, answer, 1010);
        const CaptureEntry e = c.entry(c.summaries().first().meta.id);

        const QByteArray frame = firstEpbFrame(Capture::toPcapng({e}));
        CHECK(frame.size() == 14 + 20 + 8 + query.size());   // Ethernet + IPv4 + UDP + query, no handshake
        if (frame.size() >= 14 + 20 + 8) {
            CHECK(quint8(frame[14 + 9]) == 17);                                       // IP protocol: UDP
            CHECK(((quint8(frame[34 + 2]) << 8) | quint8(frame[34 + 3])) == 53);     // destination port
            CHECK(((quint8(frame[34]) << 8) | quint8(frame[35])) == 53001);         // source port
            CHECK(frame.mid(42) == query);
        }

        const QByteArray pdu = Capture::toExportedPdu({e});
        CHECK(pdu.contains(QByteArray("dns")));
        CHECK(pdu.contains(query) && pdu.contains(answer));

        const QJsonObject har = QJsonDocument::fromJson(Capture::toHar({e})).object();
        CHECK(har["log"].toObject()["entries"].toArray().isEmpty());
    }
}

static void testCertAuthority()
{
    using namespace certtest;
    // Keep the generated CA out of the real %APPDATA% by pointing it at a temp
    // directory for the duration of the test.
    QTemporaryDir tmp;
    CHECK(tmp.isValid());
    const QByteArray savedAppData = qgetenv("APPDATA");
    qputenv("APPDATA", QDir::toNativeSeparators(tmp.path()).toUtf8());

    QByteArray caPem;
    {
        CertAuthority ca;
        CHECK(!ca.exists());
        QString err;
        CHECK(ca.ensureCa(&err));
        CHECK(ca.exists());

        caPem = ca.caCertPem();
        X509 *caCert = parse(caPem);
        CHECK(caCert != nullptr);
        if (caCert) {
            CHECK(commonName(X509_get_subject_name(caCert)) == QStringLiteral("WinRoute Root CA"));
            // Self-signed root: issuer == subject, and it is a CA.
            CHECK(commonName(X509_get_issuer_name(caCert)) == commonName(X509_get_subject_name(caCert)));
            CHECK(X509_check_ca(caCert) >= 1);
        }

        // A leaf for a host name: CN + DNS SAN, issued by and signed by the root,
        // and not itself a CA.
        const CertAuthority::Leaf leaf = ca.leafFor(QStringLiteral("www.example.com"));
        CHECK(!leaf.certPem.isEmpty());
        CHECK(leaf.keyPem.contains("PRIVATE KEY"));
        X509 *leafCert = parse(leaf.certPem);
        CHECK(leafCert != nullptr);
        if (leafCert && caCert) {
            CHECK(commonName(X509_get_subject_name(leafCert)) == QStringLiteral("www.example.com"));
            CHECK(commonName(X509_get_issuer_name(leafCert)) == QStringLiteral("WinRoute Root CA"));
            CHECK(sans(leafCert).contains(QStringLiteral("DNS:www.example.com")));
            CHECK(X509_check_ca(leafCert) == 0);
            // The signature verifies against the root's public key.
            EVP_PKEY *caPub = X509_get_pubkey(caCert);
            CHECK(caPub && X509_verify(leafCert, caPub) == 1);
            if (caPub)
                EVP_PKEY_free(caPub);
        }

        // A leaf for an IP literal gets an IP SAN instead.
        const CertAuthority::Leaf ipLeaf = ca.leafFor(QStringLiteral("10.1.2.3"));
        X509 *ipCert = parse(ipLeaf.certPem);
        CHECK(ipCert != nullptr);
        if (ipCert) {
            CHECK(sans(ipCert).contains(QStringLiteral("IP:10.1.2.3")));
            X509_free(ipCert);
        }

        // A repeat lookup is cached (same PEM).
        CHECK(ca.leafFor(QStringLiteral("www.example.com")).certPem == leaf.certPem);

        if (leafCert)
            X509_free(leafCert);
        if (caCert)
            X509_free(caCert);
    }
    {
        // A fresh instance loads the CA persisted above rather than making a new
        // one.
        CertAuthority reloaded;
        CHECK(reloaded.exists());
        CHECK(reloaded.caCertPem() == caPem);
    }
    {
        // createCa replaces the CA with a custom subject.
        CertAuthority ca;
        CertAuthority::CaInfo cfg;
        cfg.commonName = QStringLiteral("My Custom CA");
        cfg.organization = QStringLiteral("Acme Ltd");
        cfg.validityDays = 365;
        CHECK(ca.createCa(cfg, nullptr));
        CHECK(ca.caCertPem() != caPem);   // a new certificate

        const CertAuthority::CertDetails d = ca.caDetails();
        CHECK(d.valid);
        CHECK(d.commonName == QStringLiteral("My Custom CA"));
        CHECK(d.organization == QStringLiteral("Acme Ltd"));
        CHECK(d.notBefore.isValid() && d.notAfter.isValid() && d.notAfter > d.notBefore);
        CHECK(!d.sha256.isEmpty() && d.sha256.contains(u':'));
        X509 *c = parse(ca.caCertPem());
        CHECK(c != nullptr);
        if (c) {
            CHECK(commonName(X509_get_subject_name(c)) == QStringLiteral("My Custom CA"));
            char ob[128] = {0};
            const int on = X509_NAME_get_text_by_NID(X509_get_subject_name(c), NID_organizationName, ob, sizeof(ob));
            CHECK(on > 0 && QString::fromUtf8(ob, on) == QStringLiteral("Acme Ltd"));
            X509_free(c);
        }
        // A leaf still verifies against the regenerated root.
        const CertAuthority::Leaf lf = ca.leafFor(QStringLiteral("host.test"));
        X509 *lc = parse(lf.certPem), *cc = parse(ca.caCertPem());
        CHECK(lc && cc);
        if (lc && cc) {
            EVP_PKEY *pub = X509_get_pubkey(cc);
            CHECK(pub && X509_verify(lc, pub) == 1);
            if (pub) EVP_PKEY_free(pub);
        }
        if (lc) X509_free(lc);
        if (cc) X509_free(cc);
        // Querying installation status must not crash (not installed here).
        (void)ca.isInstalled();
    }

    // HTTPS decryption presents a certificate for the name the client asks for
    // (its SNI), not the name WinRoute knows for the address: www. and down.
    // of one site can share an IP.
    {
        QString sni;
        CHECK(tlshello::serverName("GET / HTTP/1.1\r\n", &sni) == tlshello::Result::NotTls);
        // Decryption is decided by the first bytes, on any port.
        CHECK(tlshello::startsWithTls(QByteArray()) == tlshello::Result::NeedMore);
        CHECK(tlshello::startsWithTls(QByteArray("\x16", 1)) == tlshello::Result::NeedMore);
        CHECK(tlshello::startsWithTls(QByteArray("\x16\x03", 2)) == tlshello::Result::Done);
        CHECK(tlshello::startsWithTls(QByteArray("\x16\x03\x01\x06\x2a", 5)) == tlshello::Result::Done);
        CHECK(tlshello::startsWithTls(QByteArray("\x16\x01", 2)) == tlshello::Result::NotTls);
        CHECK(tlshello::startsWithTls("GET / HTTP/1.1\r\n") == tlshello::Result::NotTls);
        CHECK(tlshello::startsWithTls(QByteArray("SSH-2.0", 7)) == tlshello::Result::NotTls);
        CHECK(tlshello::serverName(QByteArray("\x16\x03\x01", 3), &sni) == tlshello::Result::NeedMore);
        CHECK(tlshello::serverName(QByteArray("\x16\x03\x01\x02\x00\x01", 6), &sni) == tlshello::Result::NeedMore);

        CertAuthority ca;
        CHECK(ca.ensureCa(nullptr));
        Capture cap;
        cap.setEnabled(true);
        cap.setDecrypt(Capture::Source::Local, true);
        FlowTable flows;
        Relay relay(&flows);
        relay.setRules(std::make_shared<RuleEngine>(Profile::createDefault()));
        relay.setCapture(&cap);
        relay.setCertAuthority(&ca);
        QString err;
        CHECK(relay.listen(&err));
        // The "server": decryption is only for port 443. It accepts and stays
        // silent, so only the client-side handshake is checked here.
        QTcpServer server;
        if (!server.listen(QHostAddress::LocalHost, 443)) {
            std::printf("  (skipped the SNI relay check: port 443 is in use)\n");
        } else {
            for (const QString &asked : {QStringLiteral("www.example.test"), QString()}) {
                QSslSocket client;
                CHECK(client.bind(QHostAddress::LocalHost, 0));
                RedirectInfo info;
                info.srcAddr = QHostAddress::LocalHost;
                info.srcPort = client.localPort();
                info.dstAddr = QHostAddress::LocalHost;
                info.dstPort = 443;
                info.hostname = "down.example.test";   // what the DNS cache says
                info.appName = "browser.exe";
                info.createdMs = QDateTime::currentMSecsSinceEpoch();
                info.match.ruleName = "Default";
                flows.add(info);
                QSslConfiguration cfg = client.sslConfiguration();
                cfg.setCaCertificates({QSslCertificate(ca.caCertPem(), QSsl::Pem)});
                client.setSslConfiguration(cfg);
                // The SNI sent is the verify name; none at all for a bare IP.
                if (!asked.isEmpty())
                    client.setPeerVerifyName(asked);
                else
                    client.setPeerVerifyMode(QSslSocket::QueryPeer);
                bool done = false;
                QList<QSslError> errors;
                QObject::connect(&client, &QSslSocket::encrypted, [&] { done = true; });
                QObject::connect(&client, &QSslSocket::sslErrors, [&](const QList<QSslError> &e) { errors = e; done = true; });
                QObject::connect(&client, &QAbstractSocket::errorOccurred, [&] { done = true; });
                client.connectToHostEncrypted(QStringLiteral("127.0.0.1"), relay.port());
                QElapsedTimer t;
                t.start();
                while (!done && t.elapsed() < 10000)
                    QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
                const QStringList names = client.peerCertificate().subjectAlternativeNames().values(QSsl::DnsEntry);
                if (!asked.isEmpty()) {
                    CHECK(client.isEncrypted() && errors.isEmpty());
                    CHECK(names == QStringList{asked});
                } else {
                    // No SNI: the known name, as before.
                    CHECK(client.isEncrypted());
                    CHECK(names == QStringList{QStringLiteral("down.example.test")});
                }
                client.abort();
            }
        }
        relay.closeAll();
    }
    // The proxy gateway decrypts HTTPS the same way, for the devices using it.
    // Here the "real" server is a TLS echo server whose certificate WinRoute's
    // CA signed, trusted by adding the CA to the default configuration.
    {
        CertAuthority ca;
        CHECK(ca.ensureCa(nullptr));
        const QSslCertificate caCert(ca.caCertPem(), QSsl::Pem);
        const QSslConfiguration savedDefault = QSslConfiguration::defaultConfiguration();
        QSslConfiguration trusting = savedDefault;
        trusting.addCaCertificate(caCert);
        QSslConfiguration::setDefaultConfiguration(trusting);

        class TlsEcho : public QTcpServer {
        public:
            CertAuthority::Leaf leaf;
        protected:
            void incomingConnection(qintptr fd) override
            {
                auto *s = new QSslSocket(this);
                s->setSocketDescriptor(fd);
                QSslConfiguration cfg = QSslConfiguration::defaultConfiguration();
                cfg.setLocalCertificate(QSslCertificate(leaf.certPem, QSsl::Pem));
                cfg.setPrivateKey(QSslKey(leaf.keyPem, QSsl::Rsa, QSsl::Pem, QSsl::PrivateKey));
                s->setSslConfiguration(cfg);
                QObject::connect(s, &QSslSocket::readyRead, s, [s] { s->write("echo:" + s->readAll()); });
                s->startServerEncryption();
            }
        } server;
        server.leaf = ca.leafFor(QStringLiteral("www.example.test"));
        if (!server.listen(QHostAddress::LocalHost, 443)) {
            std::printf("  (skipped the gateway decryption check: port 443 is in use)\n");
        } else {
            Capture cap;
            cap.setEnabled(true);
            cap.setDecrypt(Capture::Source::Gateway, true);
            // Each source is decrypted only when asked: this computer's is not.
            CHECK(!cap.decrypt(Capture::Source::Local));
            ProxyGateway gw;
            gw.setCapture(&cap);
            gw.setCertAuthority(&ca);
            ProxyGateway::Config cfg;
            cfg.enabled = true;
            cfg.listenAddress = QHostAddress::LocalHost;
            cfg.httpPort = 0;
            cfg.socksPort = 0;
            cfg.mode = ProxyGateway::Mode::Direct;
            QString err;
            CHECK(gw.start(cfg, &err));

            QSslSocket c;
            c.connectToHost(QHostAddress::LocalHost, gw.socksPort());
            c.write(QByteArray("\x05\x01\x00", 3));
            QByteArray buf;
            CHECK(readAtLeast(c, 2, &buf) == QByteArray("\x05\x00", 2));
            c.write(QByteArray("\x05\x01\x00\x01\x7f\x00\x00\x01\x01\xbb", 10));   // 127.0.0.1:443
            buf.clear();
            CHECK(readAtLeast(c, 10, &buf).left(2) == QByteArray("\x05\x00", 2));
            QSslConfiguration ccfg = c.sslConfiguration();
            ccfg.setCaCertificates({caCert});
            c.setSslConfiguration(ccfg);
            c.setPeerVerifyName(QStringLiteral("www.example.test"));
            bool encrypted = false;
            QList<QSslError> errors;
            QObject::connect(&c, &QSslSocket::encrypted, [&] { encrypted = true; });
            QObject::connect(&c, &QSslSocket::sslErrors, [&](const QList<QSslError> &e) { errors = e; });
            c.startClientEncryption();
            QElapsedTimer t;
            t.start();
            while (!encrypted && errors.isEmpty() && t.elapsed() < 10000)
                QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            CHECK(encrypted && errors.isEmpty());
            // WinRoute's certificate, made for the name the device asked for.
            CHECK(c.peerCertificate().issuerInfo(QSslCertificate::CommonName) == caCert.subjectInfo(QSslCertificate::CommonName));
            CHECK(c.peerCertificate().subjectAlternativeNames().values(QSsl::DnsEntry) == QStringList{"www.example.test"});
            c.write("secret");
            buf.clear();
            t.restart();
            while (!buf.contains("echo:secret") && t.elapsed() < 10000) {
                QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
                buf += c.readAll();
            }
            CHECK(buf == "echo:secret");
            c.disconnectFromHost();
            t.restart();
            while (t.elapsed() < 300)
                QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            gw.stop();
            // The capture holds the plaintext, marked decrypted.
            const QList<CaptureSummary> rows = cap.summaries();
            CHECK(rows.size() == 1);
            if (rows.size() == 1) {
                const CaptureEntry e = cap.entry(rows.first().meta.id);
                CHECK(e.decrypted && e.up == 6 && e.down == 11);
                CHECK(!e.segs.isEmpty() && e.segs.first().data == "secret");
            }
        }
        QSslConfiguration::setDefaultConfiguration(savedDefault);
    }

    if (savedAppData.isEmpty())
        qunsetenv("APPDATA");
    else
        qputenv("APPDATA", savedAppData);
}

// Intercept and modify: HTTP/WebSocket framing on a connection, the rule
// actions, the script interface and breakpoints.
namespace {

struct StreamRig {
    TrafficStream *stream = nullptr;
    QByteArray up, down;   // forwarded: toward the server, toward the client
    bool closed = false;
    StreamRig(TrafficEditor *ed, bool tls = true)
    {
        StreamContext ctx;
        ctx.app = "app.exe";
        ctx.host = "example.com";
        ctx.port = tls ? 443 : 80;
        ctx.tls = tls;
        ctx.connection = 7;
        stream = new TrafficStream(ed, ctx);
        stream->onOutput = [this](CaptureDir d, const QByteArray &b) { (d == CaptureDir::Up ? up : down) += b; };
        stream->onClose = [this] { closed = true; };
    }
    ~StreamRig() { delete stream; }
    // Feeds one byte at a time, to try every split.
    void feedSlowly(CaptureDir d, const QByteArray &b)
    {
        for (char c : b)
            stream->feed(d, QByteArray(1, c));
    }
};

bool waitFor(const std::function<bool()> &cond, int ms = 5000)
{
    QElapsedTimer t;
    t.start();
    while (!cond() && t.elapsed() < ms) {
        QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        QThread::msleep(2);
    }
    return cond();
}

EditRule editRule(EditAction action, int stages, const QString &urls = {})
{
    EditRule r;
    r.name = "test";
    r.action = action;
    r.stages = stages;
    r.urls = urls;
    return r;
}

QByteArray unmaskFrame(const QByteArray &f, int *opcode)
{
    *opcode = quint8(f[0]) & 0x0f;
    const bool masked = quint8(f[1]) & 0x80;
    qsizetype hl = 2;
    quint64 len = quint8(f[1]) & 0x7f;
    if (len == 126) {
        len = (quint8(f[2]) << 8) | quint8(f[3]);
        hl = 4;
    }
    QByteArray p = f.mid(hl + (masked ? 4 : 0), qsizetype(len));
    if (masked)
        for (qsizetype i = 0; i < p.size(); ++i)
            p[i] = char(p[i] ^ f[hl + (i % 4)]);
    return p;
}

} // namespace

static QString EditRulesNameFor(EditAction a)
{
    return QStringLiteral("rule%1").arg(int(a));
}

static void testTrafficStream()
{
    TrafficEditor ed;
    const QByteArray get = "GET /a HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip\r\n\r\n";
    const QByteArray post = "POST /b HTTP/1.1\r\nHost: example.com\r\nContent-Length: 5\r\n\r\nhello";
    const QByteArray chunkedReq = "POST /c HTTP/1.1\r\nHost: example.com\r\nTransfer-Encoding: chunked\r\n\r\n"
                                  "3\r\nabc\r\n2;x=y\r\nde\r\n0\r\nTrailer: 1\r\n\r\n";
    const QByteArray resp1 = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\n\r\nok";
    const QByteArray respChunked = "HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\n\r\n4\r\nwxyz\r\n0\r\n\r\n";

    // No rules: every byte goes through as it is, whatever the splits.
    {
        StreamRig rig(&ed);
        rig.feedSlowly(CaptureDir::Up, get + post + chunkedReq);
        rig.feedSlowly(CaptureDir::Down, resp1 + respChunked + "HTTP/1.1 100 Continue\r\n\r\n" + resp1);
        CHECK(rig.up == get + post + chunkedReq);
        CHECK(rig.down == resp1 + respChunked + "HTTP/1.1 100 Continue\r\n\r\n" + resp1);
    }
    // Not HTTP: passes through untouched (and a server that speaks first).
    {
        StreamRig rig(&ed);
        const QByteArray tls = QByteArray::fromHex("16030100a5010000a10303") + QByteArray(40, 'x');
        rig.stream->feed(CaptureDir::Up, tls);
        rig.stream->feed(CaptureDir::Down, "anything");
        CHECK(rig.up == tls && rig.down == "anything");
        StreamRig smtp(&ed, false);
        smtp.stream->feed(CaptureDir::Down, "220 mail ESMTP\r\n");
        smtp.stream->feed(CaptureDir::Up, "EHLO x\r\n");
        CHECK(smtp.down == "220 mail ESMTP\r\n" && smtp.up == "EHLO x\r\n");
    }
    // A response to HEAD, a 204 and a 304 carry no body, whatever their headers.
    {
        StreamRig rig(&ed);
        const QByteArray head = "HEAD /h HTTP/1.1\r\nHost: example.com\r\n\r\n";
        rig.stream->feed(CaptureDir::Up, head + get);
        const QByteArray headResp = "HTTP/1.1 200 OK\r\nContent-Length: 1000\r\n\r\n";
        rig.feedSlowly(CaptureDir::Down, headResp + resp1);
        CHECK(rig.down == headResp + resp1);
    }

    // Drop with an error response: the server never sees the request, and the
    // client gets the error in that request's turn among the real responses.
    {
        EditRule r = editRule(EditAction::Drop, int(EditStage::Request), "*/b");
        r.dropStatus = 404;
        ed.setRules({r});
        StreamRig rig(&ed);
        rig.stream->feed(CaptureDir::Up, get + post + get);
        CHECK(rig.up == get + get);
        CHECK(rig.down.isEmpty());   // the first response is not there yet
        rig.stream->feed(CaptureDir::Down, resp1);
        CHECK(rig.down.startsWith(resp1 + "HTTP/1.1 404 Not Found\r\n"));
        rig.stream->feed(CaptureDir::Down, respChunked);
        CHECK(rig.down.endsWith(respChunked));
        // Dropped first: answered at once.
        StreamRig first(&ed);
        first.stream->feed(CaptureDir::Up, post);
        CHECK(first.up.isEmpty() && first.down.startsWith("HTTP/1.1 404 Not Found\r\n"));
        // Drop that closes the connection.
        r.dropMode = DropMode::Close;
        ed.setRules({r});
        StreamRig closing(&ed);
        closing.stream->feed(CaptureDir::Up, post);
        CHECK(closing.closed && closing.up.isEmpty());
    }
    // A rule that acts on responses asks for them uncompressed.
    {
        ed.setRules({editRule(EditAction::Breakpoint, int(EditStage::Response), "example.com/a")});
        StreamRig rig(&ed);
        rig.stream->feed(CaptureDir::Up, get);
        CHECK(rig.up.contains("Accept-Encoding: identity\r\n") && !rig.up.contains("gzip"));
        StreamRig other(&ed);
        other.stream->feed(CaptureDir::Up, "GET /z HTTP/1.1\r\nHost: example.com\r\nAccept-Encoding: gzip\r\n\r\n");
        CHECK(other.up.contains("gzip"));
    }

    // Scripts: the event and the result, JSON both ways.
    {
        EditItem req;
        req.stage = EditStage::Request;
        req.method = "POST";
        req.target = "/x?y=1";
        req.url = "https://example.com/x?y=1";
        req.headers = {{"Host", "example.com"}, {"X-A", "1"}};
        req.body = "hi";
        req.ruleName = "r";
        req.app = "app.exe";
        const QJsonObject ev = editscript::toEvent(req);
        CHECK(ev.value("version").toInt() == 1 && ev.value("stage").toString() == "request");
        CHECK(ev.value("request").toObject().value("path").toString() == "/x?y=1");
        CHECK(ev.value("request").toObject().value("body").toString() == "hi");
        CHECK(!ev.value("request").toObject().value("isBase64Encoded").toBool());
        CHECK(ev.value("connection").toObject().value("tls").toBool());
        EditItem bin = req;
        bin.body = QByteArray("\xff\x00\x01", 3);
        CHECK(editscript::toEvent(bin).value("request").toObject().value("isBase64Encoded").toBool());

        EditResult out;
        QString err;
        CHECK(editscript::applyResult(QJsonValue(), req, &out, &err) && out.kind == EditResult::Pass);
        CHECK(editscript::applyResult(QJsonObject{{"action", "drop"}}, req, &out, &err) && out.kind == EditResult::Drop);
        CHECK(editscript::applyResult(QJsonObject{{"action", "replace"}, {"request", QJsonObject{{"body", "bye"}}}}, req, &out, &err)
              && out.kind == EditResult::Replace && out.item.body == "bye" && out.item.headers.size() == 2
              && out.item.header("X-A") == "1");
        CHECK(editscript::applyResult(QJsonObject{{"action", "replace"}, {"request", QJsonObject{{"body", "/w=="}, {"isBase64Encoded", true}}}},
                                      req, &out, &err)
              && out.item.body == QByteArray("\xff", 1));
        CHECK(editscript::applyResult(QJsonObject{{"action", "replace"}, {"request", QJsonObject{{"body", "hi"}}}}, req, &out, &err)
              && out.kind == EditResult::Pass);   // nothing changed
        CHECK(editscript::applyResult(QJsonObject{{"action", "respond"}, {"response", QJsonObject{{"status", 418}, {"body", "tea"}}}},
                                      req, &out, &err)
              && out.kind == EditResult::Respond && out.item.status == 418 && out.item.body == "tea");
        CHECK(!editscript::applyResult(QJsonObject{{"action", "explode"}}, req, &out, &err) && !err.isEmpty());
        CHECK(!editscript::applyResult(QJsonObject{{"action", "replace"}, {"request", QJsonObject{{"headers", "x"}}}}, req, &out, &err));
        CHECK(!editscript::applyResult(QJsonObject{{"action", "replace"}, {"request", QJsonObject{{"path", "a b"}}}}, req, &out, &err));
        CHECK(!editscript::applyResult(QJsonValue(3), req, &out, &err));

        // The JavaScript backend.
        CHECK(TrafficEditor::checkScript("javascript", "function handler(e, c) { return null; }").isEmpty());
        CHECK(!TrafficEditor::checkScript("javascript", "function handler(e, c) { return ; ").isEmpty());
        CHECK(!TrafficEditor::checkScript("javascript", "var x = 1;").isEmpty());   // no handler
        CHECK(!TrafficEditor::checkScript("lua", "x").isEmpty());
        // Every template compiles, and there is one for HTTP and one for WebSocket.
        const QList<ScriptBackend::Template> templates = TrafficEditor::scriptTemplates("javascript");
        CHECK(templates.size() >= 3);
        for (const ScriptBackend::Template &t : templates)
            CHECK(!t.title.isEmpty() && TrafficEditor::checkScript("javascript", t.code).isEmpty());
        const int http = int(EditStage::Request) | int(EditStage::Response);
        const int ws = int(EditStage::WsSend) | int(EditStage::WsReceive);
        CHECK(TrafficEditor::scriptTemplate("javascript", ws).contains("event.message"));
        CHECK(TrafficEditor::scriptTemplate("javascript", http).contains("event.response"));
        CHECK(TrafficEditor::scriptTemplate("javascript", 15) == templates.first().code);
        {
            // The HTTP template adds a header to requests and rewrites JSON.
            EditRule t = editRule(EditAction::Script, http);
            t.script = TrafficEditor::scriptTemplate("javascript", http);
            ed.setRules({t});
            StreamRig rig(&ed);
            rig.stream->feed(CaptureDir::Up, get);
            CHECK(waitFor([&] { return !rig.up.isEmpty(); }) && rig.up.contains("X-Debug: 1\r\n"));
            rig.stream->feed(CaptureDir::Down, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: 11\r\n\r\n{ \"a\" : 1 }");
            CHECK(waitFor([&] { return !rig.down.isEmpty(); }) && rig.down.endsWith("Content-Length: 7\r\n\r\n{\"a\":1}"));
            // The WebSocket template drops "heartbeat" messages from the server.
            t = editRule(EditAction::Script, ws);
            t.script = TrafficEditor::scriptTemplate("javascript", ws);
            ed.setRules({t});
            StreamRig w(&ed);
            w.stream->feed(CaptureDir::Up, "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\n\r\n");
            const QByteArray sw = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\n";
            const QByteArray keep = trafficstream::wsFrame(1, "hello", false);
            w.stream->feed(CaptureDir::Down, sw + trafficstream::wsFrame(1, "heartbeat 1", false) + keep);
            CHECK(waitFor([&] { return w.down.size() >= sw.size() + keep.size(); }) && w.down == sw + keep);
            ed.setRules({});
        }

        // A script on a whole exchange: the request gets a header, the
        // chunked response's body is changed and re-framed with a length.
        EditRule s = editRule(EditAction::Script, int(EditStage::Request) | int(EditStage::Response));
        s.script = R"JS(
            var seen = 0;
            function handler(event, context) {
                seen++;
                if (event.stage === "request") {
                    var h = event.request.headers.concat([["X-Seen", String(seen)], ["X-Rule", context.rule]]);
                    return { action: "replace", request: { headers: h } };
                }
                return { action: "replace", response: { body: event.response.body.toUpperCase() + "!" } };
            })JS";
        ed.setRules({s});
        StreamRig rig(&ed);
        rig.stream->feed(CaptureDir::Up, post);
        CHECK(waitFor([&] { return !rig.up.isEmpty(); }));
        CHECK(rig.up.contains("X-Seen: 1\r\n") && rig.up.contains("X-Rule: test\r\n") && rig.up.endsWith("\r\n\r\nhello"));
        rig.stream->feed(CaptureDir::Down, respChunked);
        CHECK(waitFor([&] { return !rig.down.isEmpty(); }));
        CHECK(rig.down.startsWith("HTTP/1.1 200 OK\r\n") && rig.down.contains("Content-Length: 5\r\n")
              && !rig.down.contains("chunked") && rig.down.endsWith("\r\n\r\nWXYZ!"));
        // A chunked request is collected, given to the script decoded.
        rig.up.clear();
        rig.feedSlowly(CaptureDir::Up, chunkedReq);
        CHECK(waitFor([&] { return !rig.up.isEmpty(); }));
        CHECK(rig.up.contains("X-Seen: 3\r\n") && rig.up.contains("Content-Length: 5\r\n") && rig.up.endsWith("abcde"));

        // respond: answered without the server; a mock.
        s.stages = int(EditStage::Request);
        s.script = R"JS(function handler(e) {
            return { action: "respond", response: { status: 200, headers: [["Content-Type", "application/json"]], body: "{\"mock\":true}" } };
        })JS";
        ed.setRules({s});
        StreamRig mock(&ed);
        mock.stream->feed(CaptureDir::Up, get);
        CHECK(waitFor([&] { return !mock.down.isEmpty(); }));
        CHECK(mock.up.isEmpty() && mock.down.startsWith("HTTP/1.1 200 OK\r\n") && mock.down.endsWith("{\"mock\":true}")
              && mock.down.contains("Content-Length: 13\r\n"));

        // null drops; an error, a bad result or a loop pass unchanged.
        const struct { const char *script; bool dropped; } cases[] = {
            {"function handler(e) { return null; }", false},   // null passes
            {"function handler(e) { return { action: 'drop' }; }", true},
            {"function handler(e) { throw new Error('boom'); }", false},
            {"function handler(e) { return { action: 'nope' }; }", false},
            {"function handler(e) { while (true) {} }", false},
        };
        for (const auto &c : cases) {
            s.script = QString::fromLatin1(c.script);
            s.dropStatus = 451;
            s.dropMode = DropMode::Respond;
            ed.setRules({s});
            StreamRig one(&ed);
            one.stream->feed(CaptureDir::Up, get);
            CHECK(waitFor([&] { return !one.up.isEmpty() || !one.down.isEmpty(); }, 6000));
            CHECK(c.dropped ? (one.up.isEmpty() && one.down.startsWith("HTTP/1.1 451")) : one.up == get);
        }
    }

    // Breakpoints: the request is held, what follows waits behind it, and
    // the edited version goes on.
    {
        ed.setRules({editRule(EditAction::Breakpoint, int(EditStage::Request), "*/b")});
        StreamRig rig(&ed);
        rig.stream->feed(CaptureDir::Up, post + get);
        CHECK(rig.up.isEmpty() && rig.stream->holding(CaptureDir::Up));
        QList<EditItem> held = ed.pending();
        CHECK(held.size() == 1 && held[0].method == "POST" && held[0].body == "hello" && held[0].url == "https://example.com/b");
        EditResult r;
        r.kind = EditResult::Replace;
        r.item = held[0];
        QString err;
        CHECK(r.item.setHeadText("PUT /b2 HTTP/1.1\nHost: example.com\nX-Edited: yes", &err));
        r.item.body = "edited body";
        bool resumed = false;
        rig.stream->onResumed = [&] { resumed = true; };
        ed.resolve(held[0].id, r);
        CHECK(waitFor([&] { return resumed; }));
        CHECK(rig.up == "PUT /b2 HTTP/1.1\r\nHost: example.com\r\nX-Edited: yes\r\nContent-Length: 11\r\n\r\nedited body" + get);
        CHECK(!rig.stream->holding(CaptureDir::Up) && ed.pending().isEmpty());
        // A held message whose connection goes away is forgotten.
        auto *gone = new StreamRig(&ed);
        gone->stream->feed(CaptureDir::Up, post);
        CHECK(ed.pending().size() == 1);
        delete gone;
        CHECK(waitFor([&] { return ed.pending().isEmpty(); }));
        // Pass all.
        StreamRig two(&ed);
        two.stream->feed(CaptureDir::Up, post);
        ed.resolveAll(EditResult::Pass);
        CHECK(waitFor([&] { return !two.up.isEmpty(); }) && two.up == post);
    }

    // WebSocket: the upgrade (offered compression removed), then messages.
    {
        EditRule s = editRule(EditAction::Script, int(EditStage::WsSend) | int(EditStage::WsReceive), "wss://example.com/ws*");
        s.script = R"JS(function handler(e) {
            var m = e.message;
            if (e.stage === "ws_receive" && m.data === "drop me") return { action: "drop" };
            if (m.type === "text") return { action: "replace", message: { data: m.data.toUpperCase() } };
            return null;
        })JS";
        ed.setRules({s});
        StreamRig rig(&ed);
        const QByteArray upgrade = "GET /ws HTTP/1.1\r\nHost: example.com\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
                                   "Sec-WebSocket-Key: x\r\nSec-WebSocket-Extensions: permessage-deflate\r\n\r\n";
        rig.stream->feed(CaptureDir::Up, upgrade);
        CHECK(rig.up.startsWith("GET /ws HTTP/1.1\r\n") && !rig.up.contains("Sec-WebSocket-Extensions"));
        const QByteArray switching = "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n";
        rig.stream->feed(CaptureDir::Down, switching + trafficstream::wsFrame(1, "hello", false));
        CHECK(waitFor([&] { return rig.down.size() > switching.size(); }));
        int op = 0;
        CHECK(rig.down.startsWith(switching) && unmaskFrame(rig.down.mid(switching.size()), &op) == "HELLO" && op == 1);
        // A masked, fragmented client message with a ping between its parts.
        rig.up.clear();
        QByteArray part1 = trafficstream::wsFrame(1, "ab", true);
        part1[0] = char(quint8(part1[0]) & 0x7f);   // not FIN
        QByteArray part2 = trafficstream::wsFrame(0, "cd", true);
        const QByteArray ping = trafficstream::wsFrame(9, "p", true);
        rig.feedSlowly(CaptureDir::Up, part1 + ping + part2);
        CHECK(waitFor([&] { return rig.up.size() > ping.size(); }));
        CHECK(rig.up.startsWith(ping));
        const QByteArray msg = rig.up.mid(ping.size());
        CHECK((quint8(msg[1]) & 0x80) && unmaskFrame(msg, &op) == "ABCD" && op == 1);   // masked again
        // Binary passes unchanged; a dropped message is left out.
        rig.down.clear();
        const QByteArray binary = trafficstream::wsFrame(2, QByteArray("\x01\x02", 2), false);
        rig.stream->feed(CaptureDir::Down, trafficstream::wsFrame(1, "drop me", false) + binary);
        CHECK(waitFor([&] { return !rig.down.isEmpty(); }) && rig.down == binary);
        // With no rule for its URL, WebSocket traffic passes untouched.
        StreamRig plain(&ed);
        const QByteArray other = QByteArray(upgrade).replace("/ws", "/other");
        plain.stream->feed(CaptureDir::Up, other);
        plain.stream->feed(CaptureDir::Down, switching + trafficstream::wsFrame(1, "hello", false));
        CHECK(plain.up == other && plain.down == switching + trafficstream::wsFrame(1, "hello", false));
    }

    // The head text of the breakpoint editor.
    {
        EditItem resp;
        resp.stage = EditStage::Response;
        QString err;
        CHECK(resp.setHeadText("HTTP/1.1 302 Found\nLocation: /x\n", &err) && resp.status == 302 && resp.reason == "Found"
              && resp.header("location") == "/x");
        CHECK(!resp.setHeadText("HTTP/1.1 abc\n", &err));
        CHECK(!resp.setHeadText("HTTP/1.1 200 OK\nno colon here", &err));
        CHECK(resp.headText() == "HTTP/1.1 302 Found\nLocation: /x");
    }

    // Rules: first match, sources, applications, methods and URL patterns.
    {
        EditRule pass = editRule(EditAction::Pass, int(EditStage::Request), "*.example.com/static/*");
        EditRule post2 = editRule(EditAction::Drop, int(EditStage::Request), "*.example.com/*");
        post2.methods = "POST; put";
        post2.applications = "app.exe";
        post2.gateway = false;
        ed.setRules({pass, post2});
        const auto m = [&](TrafficEditor::Source src, const char *app, const char *method, const char *url) {
            auto r = ed.match(src, EditStage::Request, app, QString(), method, url);
            return r ? int(r->action) : -1;
        };
        CHECK(m(TrafficEditor::Source::Local, "app.exe", "POST", "https://www.example.com/static/x") == int(EditAction::Pass));
        CHECK(m(TrafficEditor::Source::Local, "app.exe", "PUT", "https://www.example.com/api") == int(EditAction::Drop));
        CHECK(m(TrafficEditor::Source::Local, "app.exe", "GET", "https://www.example.com/api") == -1);
        CHECK(m(TrafficEditor::Source::Local, "other.exe", "POST", "https://www.example.com/api") == -1);
        CHECK(m(TrafficEditor::Source::Gateway, "app.exe", "POST", "https://www.example.com/api") == -1);
        CHECK(m(TrafficEditor::Source::Local, "app.exe", "POST", "https://example.org/api") == -1);
        CHECK(!ed.match(TrafficEditor::Source::Local, EditStage::Response, "app.exe", QString(), "POST", "https://www.example.com/api"));
        CHECK(ed.mayAct(TrafficEditor::Source::Local, int(EditStage::Request), "app.exe", QString(), "https://www.example.com/api"));
        CHECK(!ed.mayAct(TrafficEditor::Source::Local, int(EditStage::Response), "app.exe", QString(), "https://www.example.com/api"));
    }
    ed.setRules({});

    // The rules survive saving and loading, the action above all.
    {
        const QList<EditRule> before = TrafficEditor::loadRules();
        QList<EditRule> rules;
        for (EditAction a : {EditAction::Pass, EditAction::Drop, EditAction::Breakpoint, EditAction::Script}) {
            EditRule r = editRule(a, int(EditStage::Response) | int(EditStage::WsSend), "*/x");
            r.name = EditRulesNameFor(a);
            r.script = "function handler(e) { return null; }";
            r.dropMode = DropMode::Close;
            r.dropStatus = 451;
            rules << r;
        }
        TrafficEditor::saveRules(rules);
        const QList<EditRule> back = TrafficEditor::loadRules();
        CHECK(back.size() == 4);
        for (int i = 0; i < qMin(4, int(back.size())); ++i) {
            CHECK(back[i].action == rules[i].action);
            CHECK(back[i].name == rules[i].name && back[i].stages == rules[i].stages && back[i].urls == "*/x");
            CHECK(back[i].script == rules[i].script && back[i].dropMode == DropMode::Close && back[i].dropStatus == 451);
        }
        TrafficEditor::saveRules(before);

        // Export and import: the same rules come back from the JSON file.
        rules[1].enabled = false;
        rules[2].local = false;
        rules[3].applications = "chrome.exe; curl.exe";
        rules[3].methods = "GET,POST";
        QList<EditRule> imported;
        QString error;
        CHECK(TrafficEditor::rulesFromJson(TrafficEditor::rulesToJson(rules), &imported, &error));
        CHECK(imported.size() == 4);
        for (int i = 0; i < qMin(4, int(imported.size())); ++i) {
            const EditRule &a = rules[i], &b = imported[i];
            CHECK(a.name == b.name && a.enabled == b.enabled && a.local == b.local && a.gateway == b.gateway);
            CHECK(a.applications == b.applications && a.urls == b.urls && a.methods == b.methods);
            CHECK(a.stages == b.stages && a.action == b.action && a.dropMode == b.dropMode && a.dropStatus == b.dropStatus);
            CHECK(a.scriptLanguage == b.scriptLanguage && a.script == b.script);
        }
        CHECK(TrafficEditor::rulesToJson(rules).contains("\"ws_send\""));
        // Other files are refused with a reason; the rules are left alone.
        imported = rules;
        CHECK(!TrafficEditor::rulesFromJson("{\"rules\": []}", &imported, &error) && !error.isEmpty());
        CHECK(!TrafficEditor::rulesFromJson("not json", &imported, &error) && !error.isEmpty());
        CHECK(!TrafficEditor::rulesFromJson("{\"format\":\"winroute-modify-rules\",\"version\":2,\"rules\":[]}",
                                            &imported, &error));
        CHECK(imported.size() == 4);
    }

    // Block QUIC: on by default, in force while this computer's connections
    // are captured with decryption or modify on, for the captured programs.
    {
        Capture cap;
        TrafficEditor e;
        cap.setEditor(&e);
        CHECK(cap.blockQuic() && !cap.blocksQuic());
        cap.setEnabled(true);
        CHECK(!cap.blocksQuic());   // capturing only
        cap.setDecrypt(Capture::Source::Local, true);
        CHECK(cap.blocksQuic());
        cap.setBlockQuic(false);
        CHECK(!cap.blocksQuic());
        cap.setBlockQuic(true);
        cap.setDecrypt(Capture::Source::Local, false);
        e.setEnabled(TrafficEditor::Source::Local, true);
        CHECK(cap.blocksQuic());
        CaptureFilter f;
        f.mode = CaptureFilter::Only;
        CaptureRule cr;
        cr.applications = "chrome.exe";
        f.rules << cr;
        cap.setFilter(f);
        CHECK(cap.shouldBlockQuic("chrome.exe", "C:\\x\\chrome.exe", "yanlei.org", QHostAddress("104.26.4.60")));
        CHECK(!cap.shouldBlockQuic("other.exe", "C:\\x\\other.exe", "yanlei.org", QHostAddress("104.26.4.60")));
        cap.setSourceEnabled(Capture::Source::Local, false);
        CHECK(!cap.blocksQuic());
    }

    // Loopback: off by default; in force while the option is on and this
    // computer's connections are captured, and the interceptor is told each
    // time that changes. The capture filter picks the programs and ports.
    {
        Capture cap;
        QList<bool> told;
        QObject::connect(&cap, &Capture::loopbackChanged, [&](bool on) { told << on; });
        CHECK(!cap.loopback() && !cap.interceptsLoopback());
        cap.setLoopback(true);
        CHECK(!cap.interceptsLoopback() && told.isEmpty());   // not capturing
        cap.setEnabled(true);
        CHECK(cap.interceptsLoopback() && told == QList<bool>{true});
        CHECK(cap.shouldCaptureLoopback("node.exe", "C:\\x\\node.exe", QHostAddress("127.0.0.1"), 3000));
        CaptureFilter f;
        f.mode = CaptureFilter::Only;
        CaptureRule cr;
        cr.applications = "node.exe";
        cr.ports = "3000";
        f.rules << cr;
        cap.setFilter(f);
        CHECK(cap.shouldCaptureLoopback("node.exe", "C:\\x\\node.exe", QHostAddress("127.0.0.1"), 3000));
        CHECK(!cap.shouldCaptureLoopback("node.exe", "C:\\x\\node.exe", QHostAddress("127.0.0.1"), 5432));
        CHECK(!cap.shouldCaptureLoopback("other.exe", "C:\\x\\other.exe", QHostAddress("127.0.0.1"), 3000));
        cap.setSourceEnabled(Capture::Source::Local, false);
        CHECK(!cap.interceptsLoopback() && told == (QList<bool>{true, false}));
        CHECK(!cap.shouldCaptureLoopback("node.exe", "C:\\x\\node.exe", QHostAddress("127.0.0.1"), 3000));
        cap.setSourceEnabled(Capture::Source::Local, true);
        cap.setLoopback(false);
        CHECK(!cap.interceptsLoopback() && told == (QList<bool>{true, false, true, false}));
    }

    // The listener of a local port, which tells WinRoute's own listeners and
    // ports nobody listens on from loopback servers worth capturing.
    {
        QTcpServer server;
        CHECK(server.listen(QHostAddress::LocalHost, 0));
        CHECK(procinfo::tcpListenerPid(QHostAddress::LocalHost, server.serverPort()) == quint32(QCoreApplication::applicationPid()));
        const quint16 port = server.serverPort();
        server.close();
        CHECK(procinfo::tcpListenerPid(QHostAddress::LocalHost, port) == 0);
    }
}

// A tiny HTTP/1.1 origin: answers each request with its path and the value of
// its X-Added header ("<path>|<x-added>"), and counts the requests it saw.
class HttpOrigin : public QTcpServer {
public:
    int requests = 0;
    HttpOrigin()
    {
        listen(QHostAddress::LocalHost);
        connect(this, &QTcpServer::newConnection, this, [this] {
            while (QTcpSocket *c = nextPendingConnection()) {
                auto *buf = new QByteArray;
                connect(c, &QTcpSocket::readyRead, c, [this, c, buf] {
                    *buf += c->readAll();
                    for (;;) {
                        const qsizetype end = buf->indexOf("\r\n\r\n");
                        if (end < 0)
                            return;
                        const QByteArray head = buf->left(end);
                        buf->remove(0, end + 4);
                        ++requests;
                        const QList<QByteArray> lines = head.split('\n');
                        const QByteArray path = lines.value(0).split(' ').value(1);
                        QByteArray added;
                        for (const QByteArray &l : lines)
                            if (l.toLower().startsWith("x-added:"))
                                added = l.mid(8).trimmed();
                        const QByteArray body = path + '|' + added;
                        c->write("HTTP/1.1 200 OK\r\nContent-Length: " + QByteArray::number(body.size()) + "\r\n\r\n" + body);
                    }
                });
                connect(c, &QTcpSocket::disconnected, c, [c, buf] {
                    delete buf;
                    c->deleteLater();
                });
            }
        });
    }
};

// Intercept and modify through the proxy gateway: plain HTTP in a CONNECT
// tunnel changed by a script, an absolute-URI request dropped, and nothing
// changed once it is turned off.
static void testGatewayModify()
{
    HttpOrigin origin;
    TrafficEditor editor;
    Capture cap;
    cap.setEnabled(true);
    cap.setEditor(&editor);
    editor.setEnabled(TrafficEditor::Source::Gateway, true);
    ProxyGateway gw;
    gw.setCapture(&cap);
    ProxyGateway::Config cfg;
    cfg.enabled = true;
    cfg.listenAddress = QHostAddress::LocalHost;
    cfg.httpPort = 0;
    cfg.socksPort = 0;
    cfg.mode = ProxyGateway::Mode::Direct;
    QString err;
    CHECK(gw.start(cfg, &err));

    EditRule script;
    script.name = "upper";
    script.action = EditAction::Script;
    script.stages = int(EditStage::Request) | int(EditStage::Response);
    script.urls = "*/hello*";
    script.script = R"JS(function handler(e) {
        if (e.stage === "request")
            return { action: "replace", request: { headers: e.request.headers.concat([["X-Added", "yes"]]) } };
        return { action: "replace", response: { body: e.response.body.toUpperCase() } };
    })JS";
    EditRule drop;
    drop.name = "block";
    drop.action = EditAction::Drop;
    drop.stages = int(EditStage::Request);
    drop.urls = "*/blocked";
    drop.dropStatus = 403;
    editor.setRules({script, drop});

    const auto readResponse = [](QTcpSocket &c, QByteArray *buf) {
        QElapsedTimer t;
        t.start();
        while (t.elapsed() < 6000) {
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
            *buf += c.readAll();
            const qsizetype end = buf->indexOf("\r\n\r\n");
            if (end >= 0) {
                const qsizetype cl = buf->indexOf("Content-Length: ");
                const int len = cl >= 0 ? buf->mid(cl + 16, buf->indexOf("\r\n", cl) - cl - 16).toInt() : 0;
                if (buf->size() >= end + 4 + len) {
                    const QByteArray r = buf->left(end + 4 + len);
                    buf->remove(0, r.size());
                    return r;
                }
            }
        }
        return QByteArray();
    };

    {   // CONNECT tunnel, plain HTTP inside
        QTcpSocket c;
        c.connectToHost(QHostAddress::LocalHost, gw.httpPort());
        c.write(QString("CONNECT 127.0.0.1:%1 HTTP/1.1\r\nHost: x\r\n\r\n").arg(origin.serverPort()).toLatin1());
        const QByteArray ok("HTTP/1.1 200 Connection Established\r\n\r\n");
        QByteArray buf;
        CHECK(readAtLeast(c, ok.size(), &buf) == ok);
        c.write("GET /hello HTTP/1.1\r\nHost: origin\r\n\r\n");
        const QByteArray r = readResponse(c, &buf);
        CHECK(r.startsWith("HTTP/1.1 200 OK\r\n") && r.endsWith("\r\n\r\n/HELLO|YES"));
        // The next request on the same connection: no rule, unchanged.
        c.write("GET /other HTTP/1.1\r\nHost: origin\r\n\r\n");
        CHECK(readResponse(c, &buf).endsWith("\r\n\r\n/other|"));
    }
    {   // absolute-URI request, dropped with 403: the origin never sees it
        const int before = origin.requests;
        QTcpSocket c;
        c.connectToHost(QHostAddress::LocalHost, gw.httpPort());
        c.write(QString("GET http://127.0.0.1:%1/blocked HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").arg(origin.serverPort()).toLatin1());
        QByteArray buf;
        CHECK(readResponse(c, &buf).startsWith("HTTP/1.1 403 Forbidden\r\n"));
        for (int i = 0; i < 10; ++i)
            QCoreApplication::processEvents(QEventLoop::AllEvents, 20);
        CHECK(origin.requests == before);
    }
    {   // turned off: as it is
        editor.setEnabled(TrafficEditor::Source::Gateway, false);
        QTcpSocket c;
        c.connectToHost(QHostAddress::LocalHost, gw.httpPort());
        c.write(QString("GET http://127.0.0.1:%1/hello HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n").arg(origin.serverPort()).toLatin1());
        QByteArray buf;
        CHECK(readResponse(c, &buf).endsWith("\r\n\r\n/hello|"));
    }
    gw.stop();
    // The capture records what was forwarded: the changed request.
    bool sawAdded = false;
    QStringList acted;
    for (const CaptureSummary &s : cap.summaries())
        for (const EditNote &n : s.edits)
            acted << n.rule + u':' + QString::number(int(n.outcome));
    acted.removeDuplicates();
    acted.sort();
    // The Action column: the script modified the request and the response, the
    // drop rule dropped one.
    CHECK(acted == (QStringList{"block:" + QString::number(int(EditOutcome::Dropped)),
                                "upper:" + QString::number(int(EditOutcome::Modified))}));
    for (const CaptureSummary &s : cap.summaries()) {
        const CaptureEntry e = cap.entry(s.meta.id);
        for (const CaptureSegment &seg : e.segs)
            sawAdded = sawAdded || (seg.dir == CaptureDir::Up && seg.data.contains("X-Added: yes"));
    }
    CHECK(sawAdded);
}

int main(int argc, char **argv)
{
    QCoreApplication app(argc, argv);
    // WinRoute's own sockets never use the Windows system proxy (main.cpp does
    // the same); without this, a system proxy set on the test machine makes Qt
    // reject bind()/connect() on these sockets ("proxy type is invalid").
    QNetworkProxyFactory::setUseSystemConfiguration(false);
    testProfile();
    testYamlProfile();
    testRules();
    testIpBlacklist();
    testDns();
    testProxies();
    testProxyDns();
    testUdpProxy();
    testGateway();
    testInterfaces();
    testLoopGuard();
    testWinDivertPacket();
    testCapture();
    testCaptureDatagrams();
    testCertAuthority();
    testTrafficStream();
    testGatewayModify();
    std::printf("%d checks, %d failures\n", g_checks, g_failures);
    return g_failures == 0 ? 0 : 1;
}
