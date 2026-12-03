#pragma once

#include "core/IpBlacklist.h"

#include <QDialog>

class QCheckBox;
class QPushButton;
class QTreeWidget;

// "IP Blacklist": a master switch and a list of rules, each naming any number
// of addresses, CIDR blocks and ranges (not necessarily contiguous) whose
// traffic is refused, inbound, outbound or both. The settings live in
// WinRoute.ini, like the proxy gateway's.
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
    void clone();
    void remove();
    void updateButtons();
    bool editRule(IpBlockRule *rule);   // the rule editor; false when cancelled

    QCheckBox *m_enabled = nullptr;
    QTreeWidget *m_list = nullptr;
    QPushButton *m_editButton = nullptr;
    QPushButton *m_cloneButton = nullptr;
    QPushButton *m_removeButton = nullptr;
    QList<IpBlockRule> m_rules;
};
