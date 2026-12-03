#pragma once

#include "core/IpBlacklist.h"

#include <QDialog>

class QCheckBox;
class QPushButton;
class QTreeWidget;

// "IP Blacklist": a master switch and a list of addresses, CIDR blocks and
// ranges whose traffic the driver drops, inbound, outbound or both. The
// settings live in WinRoute.ini, like the proxy gateway's.
class IpBlacklistDialog : public QDialog {
    Q_OBJECT
public:
    explicit IpBlacklistDialog(const IpBlacklist &blacklist, QWidget *parent = nullptr);

    IpBlacklist blacklist() const;

    static QString directionText(BlockDirection d);

private:
    void rebuild(int select);
    void add();
    void edit();
    void remove();
    void updateButtons();
    // The entry editor. Adding takes several addresses, one per line (a
    // trailing "# comment" becomes that entry's note); editing takes one.
    bool editEntries(QList<IpBlockEntry> *entries, bool adding);

    QCheckBox *m_enabled = nullptr;
    QTreeWidget *m_list = nullptr;
    QPushButton *m_editButton = nullptr;
    QPushButton *m_removeButton = nullptr;
    QList<IpBlockEntry> m_entries;
};
