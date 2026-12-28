#include "UsageStats.h"
#include "core/FakeDns.h"
#include "core/Utils.h"

#include <QCoreApplication>
#include <QGuiApplication>
#include <QJsonArray>
#include <QJsonDocument>
#include <QJsonObject>
#include <QLocale>
#include <QNetworkAccessManager>
#include <QNetworkReply>
#include <QNetworkRequest>
#include <QRandomGenerator>
#include <QScreen>
#include <QSettings>
#include <QSysInfo>
#include <QUrl>
#include <QUrlQuery>
#include <QUuid>

namespace {

const QString kEnabledKey = QStringLiteral("usage/enabled");
const QString kIdKey = QStringLiteral("usage/installId");
// Kept even with statistics off, so that turning them on later does not
// report an update that happened long ago.
const QString kLastVersionKey = QStringLiteral("usage/lastVersion");

QString installId()
{
    QSettings settings = util::appSettings();
    QString id = settings.value(kIdKey).toString();
    if (id.size() != 32) {
        id = QUuid::createUuid().toString(QUuid::Id128);
        settings.setValue(kIdKey, id);
    }
    return id;
}

// Matomo reads the operating system from the user agent.
QString userAgent()
{
    const QString system = QStringLiteral("Windows NT %1; Win64; x64")
                               .arg(QSysInfo::kernelVersion().section(QLatin1Char('.'), 0, 1));
    return QStringLiteral("WinRoute/%1 (%2)").arg(QStringLiteral(WINROUTE_VERSION), system);
}

QString trackingQuery(const QString &id, const QString &category, const QString &action, const QString &name)
{
    QUrlQuery query;
    query.addQueryItem(QStringLiteral("idsite"), QStringLiteral(WINROUTE_MATOMO_SITE_ID));
    query.addQueryItem(QStringLiteral("rec"), QStringLiteral("1"));
    query.addQueryItem(QStringLiteral("apiv"), QStringLiteral("1"));
    query.addQueryItem(QStringLiteral("send_image"), QStringLiteral("0"));
    query.addQueryItem(QStringLiteral("rand"), QString::number(QRandomGenerator::global()->generate()));
    query.addQueryItem(QStringLiteral("_id"), id.left(16));
    query.addQueryItem(QStringLiteral("uid"), id);
    query.addQueryItem(QStringLiteral("url"),
                       QStringLiteral(WINROUTE_HOMEPAGE_URL "app/%1").arg(QStringLiteral(WINROUTE_VERSION)));
    query.addQueryItem(QStringLiteral("ua"), userAgent());
    query.addQueryItem(QStringLiteral("lang"), QLocale::system().name().replace(QLatin1Char('_'), QLatin1Char('-')));
    if (const QScreen *screen = QGuiApplication::primaryScreen()) {
        const QSize size = screen->size() * screen->devicePixelRatio();
        query.addQueryItem(QStringLiteral("res"), QStringLiteral("%1x%2").arg(size.width()).arg(size.height()));
    }
    query.addQueryItem(QStringLiteral("e_c"), category);
    query.addQueryItem(QStringLiteral("e_a"), action);
    if (!name.isEmpty())
        query.addQueryItem(QStringLiteral("e_n"), name);
    return QLatin1Char('?') + query.toString(QUrl::FullyEncoded);
}

// One request for all of them (Matomo's bulk tracking); failures are ignored.
void send(const QList<QStringList> &events)
{
    if (events.isEmpty() || !UsageStats::isAvailable() || !UsageStats::isEnabled())
        return;
    static QNetworkAccessManager *network = new QNetworkAccessManager(qApp);
    const QString id = installId();
    QJsonArray requests;
    for (const QStringList &event : events)
        requests.append(trackingQuery(id, event.value(0), event.value(1), event.value(2)));

    QNetworkRequest request{QUrl(QStringLiteral(WINROUTE_MATOMO_URL))};
    request.setHeader(QNetworkRequest::ContentTypeHeader, QStringLiteral("application/json"));
    request.setHeader(QNetworkRequest::UserAgentHeader, userAgent());
    request.setTransferTimeout(30000);
    // Not a fake address from "resolve through proxy": we connect directly.
    FakeDns::exemptForSelf(request.url().host());
    QNetworkReply *reply =
        network->post(request, QJsonDocument(QJsonObject{{QStringLiteral("requests"), requests}}).toJson(QJsonDocument::Compact));
    QObject::connect(reply, &QNetworkReply::finished, reply, &QObject::deleteLater);
}

} // namespace

namespace UsageStats {

bool isAvailable()
{
    return !QStringLiteral(WINROUTE_MATOMO_SITE_ID).isEmpty() && !QStringLiteral(WINROUTE_MATOMO_URL).isEmpty();
}

bool isEnabled()
{
    return util::appSettings().value(kEnabledKey, true).toBool();
}

void setEnabled(bool enabled)
{
    QSettings settings = util::appSettings();
    settings.setValue(kEnabledKey, enabled);
    // Turned off, the install is forgotten; turned on again, it is a new one.
    if (!enabled)
        settings.remove(kIdKey);
}

void setDefaultEnabled(bool enabled)
{
    QSettings settings = util::appSettings();
    if (!settings.contains(kEnabledKey))
        settings.setValue(kEnabledKey, enabled);
}

void reportStart(const QString &updateMode, const QString &backend)
{
    const QString version = QStringLiteral(WINROUTE_VERSION);
    QSettings settings = util::appSettings();
    QString last = settings.value(kLastVersionKey).toString();
    // An install with no settings at all has never run before.
    const bool firstRun = last.isEmpty() && settings.allKeys().isEmpty();
    settings.setValue(kLastVersionKey, version);

    QList<QStringList> events;
    events.append({QStringLiteral("App"), QStringLiteral("Start"), version});
    events.append({QStringLiteral("Update"), QStringLiteral("Mode"), updateMode});
    events.append({QStringLiteral("Backend"), QStringLiteral("Active"), backend});
    if (firstRun)
        events.append({QStringLiteral("App"), QStringLiteral("First run"), version});
    else if (!last.isEmpty() && last != version)
        events.append({QStringLiteral("App"), QStringLiteral("Updated"), QStringLiteral("%1 -> %2").arg(last, version)});
    send(events);
}

void report(const QString &category, const QString &action, const QString &name)
{
    send({{category, action, name}});
}

} // namespace UsageStats
