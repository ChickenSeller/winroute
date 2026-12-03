#pragma once

#include "core/IpBlacklist.h"

#include <QDialog>

class QCheckBox;
class QPushButton;
class QTreeWidget;

// "IP Filter": a master switch and an ordered list of Block and Allow rules,
// each naming any number of addresses, CIDR blocks and ranges (not
// necessarily contiguous), inbound, outbound or both. Rules are matched from
// the top; the first match decides. The settings live in WinRoute.ini, like
// the proxy gateway's.
class IpBlacklistDialog : public QDialog {
    Q_OBJECT
public:
    explicit IpBlacklistDialog(const IpBlacklist &blacklist, QWidget *parent = nullptr);

    IpBlacklist blacklist() const;

    static QString directionText(BlockDirection d);
    static QString actionText(IpRuleAction a);

private:
    void rebuild(int select);
    void add();
    void edit();
    void clone();
    void remove();
    void move(int delta);
    void updateButtons();
    bool editRule(IpBlockRule *rule);   // the rule editor; false when cancelled

    QCheckBox *m_enabled = nullptr;
    QTreeWidget *m_list = nullptr;
    QPushButton *m_editButton = nullptr;
    QPushButton *m_cloneButton = nullptr;
    QPushButton *m_removeButton = nullptr;
    QPushButton *m_upButton = nullptr;
    QPushButton *m_downButton = nullptr;
    QList<IpBlockRule> m_rules;
};
