#include "RulesDialog.h"
#include "ui_RulesDialog.h"

#include "Icons.h"
#include "core/NetInterfaces.h"
#include "RuleDialog.h"

#include <QComboBox>
#include <QDialogButtonBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QMessageBox>
#include <QPushButton>
#include <QToolButton>
#include <QTreeWidget>
#include <QVBoxLayout>

enum { ColName, ColApps, ColTargets, ColPorts, ColProtocol, ColAction };

RulesDialog::RulesDialog(const Profile &profile, QWidget *parent)
    : QDialog(parent), ui(std::make_unique<Ui::RulesDialog>()), m_profile(profile)
{
    ui->setupUi(this);
    m_list = ui->listTree;
    m_list->setColumnCount(6);
    m_list->setHeaderLabels({tr("Name"), tr("Applications"), tr("Target Hosts"), tr("Target Ports"), tr("Protocol"), tr("Action")});
    m_list->setRootIsDecorated(false);
    m_list->setAllColumnsShowFocus(true);
    m_list->header()->resizeSection(ColName, 150);
    m_list->header()->resizeSection(ColApps, 200);
    m_list->header()->resizeSection(ColTargets, 200);
    m_list->header()->resizeSection(ColPorts, 90);
    m_list->header()->resizeSection(ColProtocol, 80);

    // The move arrows are drawn icons, so they are set here rather than in the .ui.
    ui->upButton->setIcon(icons::arrowUp());
    ui->downButton->setIcon(icons::arrowDown());
    ui->upButton->setToolTip(tr("Move up"));
    ui->downButton->setToolTip(tr("Move down"));

    connect(ui->addButton, &QPushButton::clicked, this, &RulesDialog::add);
    connect(ui->cloneButton, &QPushButton::clicked, this, &RulesDialog::clone);
    connect(ui->editButton, &QPushButton::clicked, this, &RulesDialog::edit);
    connect(ui->removeButton, &QPushButton::clicked, this, &RulesDialog::remove);
    connect(ui->upButton, &QToolButton::clicked, this, [this] { move(-1); });
    connect(ui->downButton, &QToolButton::clicked, this, [this] { move(1); });
    connect(m_list, &QTreeWidget::itemDoubleClicked, this, &RulesDialog::edit);
    connect(m_list, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem *item, int col) {
        if (col != ColName)
            return;
        const int i = m_list->indexOfTopLevelItem(item);
        if (i >= 0 && i < m_profile.rules.size() - 1)
            m_profile.rules[i].enabled = item->checkState(ColName) == Qt::Checked;
    });
    rebuild(0);
}

RulesDialog::~RulesDialog() = default;

void RulesDialog::rebuild(int select)
{
    m_list->blockSignals(true);
    m_list->clear();
    const int last = int(m_profile.rules.size()) - 1;

    // Action options for the inline drop-down, shared by every row: Direct, Block,
    // then each proxy and each chain (the order Proxifier uses).
    struct ActionOption { RuleAction action; QString text; QIcon icon; };
    QList<ActionOption> options;
    options.append({{ActionType::Direct, 0}, m_profile.actionDisplayName({ActionType::Direct, 0}), icons::direct()});
    options.append({{ActionType::Block, 0}, m_profile.actionDisplayName({ActionType::Block, 0}), icons::block()});
    for (const ProxyServer &p : m_profile.proxies)
        options.append({{ActionType::Proxy, p.id}, m_profile.actionDisplayName({ActionType::Proxy, p.id}), icons::proxy()});
    for (const ProxyChain &ch : m_profile.chains)
        options.append({{ActionType::Chain, ch.id}, m_profile.actionDisplayName({ActionType::Chain, ch.id}), icons::chain()});

    for (int i = 0; i <= last; ++i) {
        const Rule &r = m_profile.rules[i];
        auto *item = new QTreeWidgetItem(m_list, {r.name, r.applications.isEmpty() ? tr("Any") : r.applications,
                                                  r.targets.isEmpty() ? tr("Any") : r.targets, r.ports.isEmpty() ? tr("Any") : r.ports,
                                                  protocolDisplayName(r.protocol), QString()});
        for (int c = 0; c < ColAction; ++c)
            item->setToolTip(c, item->text(c));

        // A drop-down in the Action column so the action can be changed in place,
        // like Proxifier. activated() fires only on a user choice, not on the
        // setCurrentIndex below.
        auto *combo = new QComboBox;
        for (const ActionOption &o : options)
            combo->addItem(o.icon, o.text);
        int sel = 0;
        for (int k = 0; k < options.size(); ++k) {
            const RuleAction &a = options[k].action;
            if (a.type == r.action.type
                && (a.type == ActionType::Direct || a.type == ActionType::Block || a.id == r.action.id)) {
                sel = k;
                break;
            }
        }
        combo->setCurrentIndex(sel);
        combo->setToolTip(options.value(sel).text);
        if (!r.action.interfaceId.isEmpty() && r.action.type != ActionType::Block) {
            // The adapter is set in the rule's "Advanced" dialog; show it here.
            const QString via = tr("%1 via %2").arg(options.value(sel).text, netif::displayName(r.action.interfaceId));
            combo->setItemText(sel, via);
            combo->setToolTip(via);
        }
        m_list->setItemWidget(item, ColAction, combo);
        connect(combo, &QComboBox::activated, this, [this, i, options, combo](int idx) {
            if (idx >= 0 && idx < options.size() && i >= 0 && i < m_profile.rules.size()) {
                // The rule keeps its network adapter (none for Block).
                RuleAction &a = m_profile.rules[i].action;
                const RuleAction old = a;
                a = options[idx].action;
                if (a.type != ActionType::Block) {
                    a.interfaceId = old.interfaceId;
                    a.skipIfInterfaceDown = old.skipIfInterfaceDown;
                }
                combo->setToolTip(options[idx].text);
            }
        });
        if (i < last) {
            item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
            item->setCheckState(ColName, r.enabled ? Qt::Checked : Qt::Unchecked);
            if (!r.enabled)
                for (int c = 0; c <= ColAction; ++c)
                    item->setForeground(c, palette().color(QPalette::Disabled, QPalette::Text));
        } else {
            QFont f = item->font(ColName);
            f.setBold(true);
            item->setFont(ColName, f);
        }
    }
    m_list->blockSignals(false);
    if (auto *item = m_list->topLevelItem(qBound(0, select, last)))
        m_list->setCurrentItem(item);
}

int RulesDialog::current() const
{
    return m_list->indexOfTopLevelItem(m_list->currentItem());
}

void RulesDialog::add()
{
    addRuleFor({});
}

void RulesDialog::addRuleFor(const QString &application, const QString &target)
{
    Rule r;
    r.name = !application.isEmpty() ? application : !target.isEmpty() ? target : tr("New");
    r.applications = application;
    r.targets = target;
    if (!m_profile.proxies.isEmpty())
        r.action = {ActionType::Proxy, m_profile.proxies.first().id};
    RuleDialog dlg(r, m_profile, false, this);
    if (dlg.exec() != QDialog::Accepted)
        return;
    // New rules go above the selected rule, never below Default.
    int at = current();
    if (at < 0 || at >= m_profile.rules.size() - 1)
        at = int(m_profile.rules.size()) - 1;
    m_profile.rules.insert(at, dlg.rule());
    rebuild(at);
}

void RulesDialog::clone()
{
    const int i = current();
    if (i < 0 || i >= m_profile.rules.size() - 1)
        return;
    Rule r = m_profile.rules[i];
    r.name += tr(" (copy)");
    m_profile.rules.insert(i + 1, r);
    rebuild(i + 1);
}

void RulesDialog::edit()
{
    const int i = current();
    if (i < 0)
        return;
    const bool isDefault = i == m_profile.rules.size() - 1;
    RuleDialog dlg(m_profile.rules[i], m_profile, isDefault, this);
    if (dlg.exec() == QDialog::Accepted) {
        m_profile.rules[i] = dlg.rule();
        if (isDefault)
            m_profile.rules[i].enabled = true;
        rebuild(i);
    }
}

void RulesDialog::remove()
{
    const int i = current();
    if (i < 0)
        return;
    if (i == m_profile.rules.size() - 1) {
        QMessageBox::information(this, tr("Proxification Rules"),
                                 tr("The Default rule is used when all other rules do not match the connection "
                                 "parameters, so it cannot be removed."));
        return;
    }
    m_profile.rules.removeAt(i);
    rebuild(i);
}

void RulesDialog::move(int delta)
{
    const int i = current();
    const int j = i + delta;
    const int last = int(m_profile.rules.size()) - 1;
    if (i < 0 || i >= last || j < 0 || j >= last)
        return;
    m_profile.rules.swapItemsAt(i, j);
    rebuild(j);
}
