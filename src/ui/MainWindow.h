#pragma once

#include "core/Engine.h"
#include "core/Profile.h"

#include <QHash>
#include <QMainWindow>
#include <QSystemTrayIcon>
#include <QTimer>

#include <memory>

namespace Ui {
class MainWindow;
}

class QAction;
class QActionGroup;
class QLabel;
class QMenu;
class QNetworkProxy;
class QPlainTextEdit;
class QSortFilterProxyModel;
class QTabWidget;
class QToolButton;
class QTreeView;
class CaptureTab;
class ConnectionsModel;
class DnsClient;
class StatisticsWidget;
class TrafficWidget;
class Updater;

class MainWindow : public QMainWindow {
    Q_OBJECT
public:
    explicit MainWindow(Engine *engine, QWidget *parent = nullptr);
    ~MainWindow() override;

    void startEngine();
    void showAndActivate();
    void setStartMinimized(bool minimized) { m_startMinimized = minimized; }

protected:
    void closeEvent(QCloseEvent *e) override;

private:
    // UI construction
    void createActions();
    void createMenus();
    void createToolBar();
    void createCentral();
    void createStatusBar();
    void createTray();

    // profiles
    static QString profilesDir();
    QString profilePath(const QString &name) const;
    QStringList profileNames() const;
    void initialProfile();
    void migrateLegacyProfiles();        // convert WinRoute .ppx profiles to .yml once
    bool importProxifierOnFirstRun();    // ask to take over a Proxifier profile
    bool loadProfile(const QString &name);
    void saveProfile();
    void applyProfile(const Profile &p);
    void rebuildProfileMenus();
    void newProfile();
    void saveProfileAs();
    void importProfile();
    void exportProfile();
    void manageProfiles();
    void resetConfiguration();           // delete all profiles and settings, then restart

    // profile settings
    void showProxyServers();
    void showRules();
    void showNameResolution();
    void showHttpProxies();
    void showServices();
    void showEncryption();
    void showProxyChecker();
    void showProxyServerSettings();
    void showIpBlacklist();
    void logBlacklistState(const IpBlacklist &blacklist);
    void showCapture();
    void showAbout();
    void showTips();         // the "Did You Know?" dialog
    void maybeShowTips();    // show it once, automatically, on first run

    // connections
    QList<int> selectedRows() const;
    void disconnectSelected();
    void endProcessSelected();
    void endProcessTreeSelected();
    void endProcesses(const QSet<quint32> &pids, bool tree);
    void endProcess(quint32 pid);
    void terminateProcess(quint32 pid, const QString &who);
    void createRuleForSelected();
    void createRuleFor(const QString &application, const QString &target = {});
    void copyConnections();

    // log
    void onLogEntry(int level, const QString &line);
    void setLogLevel(int level);
    void setLogFont(int size);

    // traffic
    void onOpened(const ConnectionEvent &ev);
    void onClosed(quint64 id, qint64 sent, qint64 received);
    void onTraffic(const QList<TrafficSample> &samples);
    void onSecondTick();
    void setRefreshRate(int ms);
    void probeLocalDns();

    // misc
    void changeLanguage(const QString &code);
    void setAutostart(bool on);
    static bool autostartEnabled();
    void updateTitle();
    void updateTrayIcon();
    void updateDriverStatus();
    void showCertificateDetails();
    // Manual update check through a proxy: lets the user pick one of the profile's
    // proxies, then checks (and, if they accept, downloads) over it. The plain
    // Check for Updates action stays a direct check.
    void checkForUpdatesViaProxy();
    // The proxy for automatic update checks: a proxy when "check through a
    // proxy" is on, else direct (NoProxy).
    QNetworkProxy autoUpdateProxy() const;

    Engine *m_engine;
    Profile m_profile;
    QString m_profileName;
    bool m_startMinimized = false;
    bool m_quitting = false;

    std::unique_ptr<Ui::MainWindow> ui;
    QTabWidget *m_tabs = nullptr;
    QTreeView *m_connView = nullptr;
    ConnectionsModel *m_connModel = nullptr;
    QSortFilterProxyModel *m_connSort = nullptr;
    TrafficWidget *m_traffic = nullptr;
    StatisticsWidget *m_stats = nullptr;
    CaptureTab *m_captureTab = nullptr;
    QPlainTextEdit *m_log = nullptr;
    QLabel *m_statusState = nullptr;
    QLabel *m_statusConns = nullptr;
    QLabel *m_statusRate = nullptr;
    QLabel *m_statusProfile = nullptr;
    QLabel *m_statusDriver = nullptr;
    QToolButton *m_certButton = nullptr;
    QSystemTrayIcon *m_tray = nullptr;
    QMenu *m_trayMenu = nullptr;
    QMenu *m_loadProfileMenu = nullptr;
    QMenu *m_trayProfileMenu = nullptr;
    QToolBar *m_toolBar = nullptr;

    QAction *m_actNewProfile, *m_actSaveAs, *m_actManage, *m_actImport, *m_actExport, *m_actReset, *m_actAutostart, *m_actCloseWindow, *m_actExit;
    QAction *m_actProxyServers, *m_actRules, *m_actNameResolution, *m_actHttpProxies, *m_actServices, *m_actHandleDirect,
        *m_actLoopDetection, *m_actUdpProxy, *m_actLogDns, *m_actEncryption;
    QAction *m_actDisconnect, *m_actEndProcess, *m_actEndProcessTree, *m_actCreateRule, *m_actCopyConn;
    QAction *m_actLogCopy, *m_actLogSelectAll, *m_actLogClear;
    QAction *m_actTrayIcon, *m_actToolbar, *m_actStatusBar;
    QAction *m_actChecker, *m_actDriver, *m_actCapture, *m_actAbout, *m_actTips, *m_actCheckUpdates, *m_actCheckUpdatesProxy;
    QAction *m_actUpdateViaProxy = nullptr;   // "check through a proxy" (only in non-forum builds)
    Updater *m_updater = nullptr;
    QActionGroup *m_logLevelGroup = nullptr;
    QActionGroup *m_logFileGroup = nullptr;
    QActionGroup *m_refreshGroup = nullptr;
    QActionGroup *m_fontGroup = nullptr;

    int m_logLevel = 1;
    QTimer m_tickTimer;      // connection list refresh (refresh rate)
    QTimer m_secondTimer;    // traffic graph sampling
    QTimer m_dnsProbeTimer;
    DnsClient *m_dnsProbe = nullptr;
    QHash<quint64, QPair<qint64, qint64>> m_lastTotals;
    qint64 m_pendingIn = 0, m_pendingOut = 0;
    qint64 m_gwLastSent = 0, m_gwLastReceived = 0;   // the proxy gateway's totals at the last tick
};
