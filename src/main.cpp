#include "core/Engine.h"
#include "core/Logger.h"
#include "core/NetFilterInterceptor.h"
#include "core/WinDivertInterceptor.h"
#include "core/ProcessInfo.h"
#include "core/Utils.h"
#include "ui/Language.h"
#include "ui/MainWindow.h"

#include <QApplication>
#include <QLocalServer>
#include <QNetworkProxyFactory>
#include <QSettings>
#include <QLocalSocket>
#include <QMessageBox>
#include <QSslConfiguration>
#include <QSslSocket>
#include <QThread>

#include <thread>

#include <winsock2.h>
#include <windows.h>

static const char *kInstanceKey = "WinRoute-single-instance";
// Checked by the installer (AppMutex) to detect a running WinRoute.
static const wchar_t *kAppMutex = L"WinRoute.AppMutex";

int main(int argc, char *argv[])
{
    QApplication app(argc, argv);
    QApplication::setApplicationName("WinRoute");
    QApplication::setApplicationVersion(WINROUTE_VERSION);
    // Settings live in WinRoute.ini next to the executable (util::appSettings),
    // not the registry; the organization name is kept only for Qt's own use.
    QApplication::setOrganizationName("WinRoute");
    QApplication::setQuitOnLastWindowClosed(false);
    // WinRoute does its own proxying at the driver and SOCKS/HTTP layers, so its
    // own outgoing sockets (relay, gateway, DNS, the proxy checker) must connect
    // directly. Qt otherwise reads the Windows system proxy for every socket with
    // a default proxy, which breaks those connections when another tool has set a
    // system-wide proxy (e.g. "The proxy type is invalid for this operation").
    QNetworkProxyFactory::setUseSystemConfiguration(false);
    // Bring settings over from the registry on the first run after upgrading
    // from a version that still used it; harmless on a fresh install.
    util::migrateLegacySettings();
    i18n::install(app);

    // HTTPS decryption (the Capture tab) terminates TLS with WinRoute's own
    // certificates; the OpenSSL backend does server-side TLS with a supplied
    // key/cert more reliably than SChannel, so prefer it when it is available.
    if (QSslSocket::activeBackend() != QLatin1String("openssl")
        && QSslSocket::availableBackends().contains(QLatin1String("openssl")))
        QSslSocket::setActiveBackend(QStringLiteral("openssl"));

    // --install-driver / --uninstall-driver are run by the installer; with --quiet
    // errors are only reported through the exit code (0 = success, 1 = failure).
    const QStringList args = QApplication::arguments();
    // The installer passes --install-driver=<key> to install the chosen driver;
    // a bare --install-driver (or an unknown key) installs the default.
    bool installDriver = false;
    QString installKey;
    for (const QString &a : args) {
        if (a == "--install-driver")
            installDriver = true;
        else if (a.startsWith("--install-driver=")) {
            installDriver = true;
            installKey = a.mid(QStringLiteral("--install-driver=").size());
        }
    }
    // The installer selects the capture backend here. WinDivert installs its own
    // driver on first use, so it only needs the backend preference recorded.
    if (installDriver && installKey == QLatin1String("windivert")) {
        util::appSettings().setValue("backend/active", "windivert");
        return 0;
    }
    if (installDriver || args.contains("--uninstall-driver")) {
        QString error;
        QString source;
        for (const auto &d : NetFilterInterceptor::availableDrivers())
            if (d.key == installKey)
                source = d.path;
        bool ok;
        if (installDriver) {
            util::appSettings().setValue("backend/active", "netfilter");
            ok = NetFilterInterceptor::installDriver(&error, true, source);
        } else {
            // Remove both backends' drivers; WinDivert installs itself on first
            // use, so a missing service is not an error. Report either failure.
            ok = NetFilterInterceptor::uninstallDriver(&error);
            QString wdError;
            if (!WinDivertInterceptor::uninstall(&wdError) && ok) {
                ok = false;
                error = wdError;
            }
        }
        if (!ok && !args.contains("--quiet"))
            QMessageBox::critical(nullptr, "WinRoute",
                                  installDriver
                                      ? QCoreApplication::translate("main", "Cannot install the network driver: %1").arg(error)
                                      : QCoreApplication::translate("main", "Cannot uninstall the network driver: %1").arg(error));
        return ok ? 0 : 1;
    }

    // After a restart (e.g. language change) give the previous instance time to exit.
    if (args.contains("--restart")) {
        for (int i = 0; i < 100; ++i) {
            QLocalSocket probe;
            probe.connectToServer(kInstanceKey);
            if (!probe.waitForConnected(100))
                break;
            probe.abort();
            QThread::msleep(100);
        }
    }

    // Only one instance may run (it owns the driver). A named mutex is the
    // authoritative lock: it is a kernel object, so the check is race-free and
    // does not depend on a pipe or file that could fail or go stale. If we are
    // the second instance, ask the first one to show its window, then exit.
    HANDLE appMutex = CreateMutexW(nullptr, FALSE, kAppMutex);
    if (appMutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        QLocalSocket probe;
        probe.connectToServer(kInstanceKey);
        if (probe.waitForConnected(1000)) {
            probe.write("show");
            probe.waitForBytesWritten(1000);
        }
        CloseHandle(appMutex);
        return 0;
    }
    QLocalServer instanceServer;
    QLocalServer::removeServer(kInstanceKey);
    instanceServer.listen(kInstanceKey);

    WSADATA wsa;
    WSAStartup(MAKEWORD(2, 2), &wsa);

    // Loading the system CA certificates enumerates the Windows certificate
    // store, which can stall the calling thread for a noticeable time. Done
    // lazily, it happens on the GUI thread during the first TLS handshake (the
    // proxy checker, the updater), freezing the UI. Do it once here on a
    // background thread and install the result as the default configuration, so
    // later handshakes reuse it without touching the store on the GUI thread.
    std::thread([] {
        const QList<QSslCertificate> certs = QSslConfiguration::systemCaCertificates();
        QSslConfiguration cfg = QSslConfiguration::defaultConfiguration();
        cfg.setCaCertificates(certs);
        QSslConfiguration::setDefaultConfiguration(cfg);
    }).detach();

    Engine engine;
    MainWindow window(&engine);
    window.setStartMinimized(args.contains("--minimized"));
    QObject::connect(&instanceServer, &QLocalServer::newConnection, &window, [&] {
        while (QLocalSocket *s = instanceServer.nextPendingConnection()) {
            QObject::connect(s, &QLocalSocket::disconnected, s, &QObject::deleteLater);
            window.showAndActivate();
        }
    });
    window.startEngine();
    const int rc = app.exec();
    engine.stop();
    // Leave no driver service running after WinRoute exits (both backends);
    // each is registered again on the next start. This also releases
    // WinDivert64.sys so an installer/updater can replace it.
    NetFilterInterceptor::stopService(nullptr);
    WinDivertInterceptor::stopService(nullptr);
    WSACleanup();
    if (appMutex)
        CloseHandle(appMutex);
    return rc;
}
