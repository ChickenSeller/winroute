#include "EditRulesDialog.h"
#include "Icons.h"

#include "core/ScriptBackend.h"
#include "core/Utils.h"

#include <QButtonGroup>
#include <QCheckBox>
#include <QComboBox>
#include <QDialogButtonBox>
#include <QDir>
#include <QFile>
#include <QFileDialog>
#include <QFileInfo>
#include <QFontDatabase>
#include <QFormLayout>
#include <QGroupBox>
#include <QHBoxLayout>
#include <QHeaderView>
#include <QLabel>
#include <QLineEdit>
#include <QMenu>
#include <QMessageBox>
#include <QPlainTextEdit>
#include <QPushButton>
#include <QRadioButton>
#include <QSaveFile>
#include <QStandardPaths>
#include <QSpinBox>
#include <QTime>
#include <QTreeWidget>
#include <QVBoxLayout>

#include <algorithm>

enum { ColName, ColStages, ColUrls, ColAction };

QString EditRulesDialog::actionText(EditAction a)
{
    switch (a) {
    case EditAction::Pass: return tr("Pass unchanged");
    case EditAction::Drop: return tr("Drop");
    case EditAction::Breakpoint: return tr("Breakpoint");
    case EditAction::Script: return tr("Script");
    }
    return QString();
}

QString EditRulesDialog::stagesText(int stages)
{
    QStringList parts;
    for (EditStage s : {EditStage::Request, EditStage::Response, EditStage::WsSend, EditStage::WsReceive})
        if (stages & int(s))
            parts << editStageText(s);
    return parts.join(QStringLiteral(", "));
}

static QIcon actionIcon(EditAction a)
{
    switch (a) {
    case EditAction::Pass: return icons::direct();
    case EditAction::Drop: return icons::block();
    case EditAction::Breakpoint: return icons::pause();
    case EditAction::Script: return icons::rules();
    }
    return QIcon();
}

EditRulesDialog::EditRulesDialog(const QList<EditRule> &rules, QWidget *parent)
    : QDialog(parent), m_rules(rules)
{
    setWindowTitle(tr("Modify Rules"));
    setWindowIcon(icons::capture());
    auto *layout = new QVBoxLayout(this);

    auto *intro = new QLabel(tr("HTTP requests and responses and WebSocket messages of the captured connections are matched "
                                "against these rules from the top; the first match decides. HTTPS needs \"Decrypt HTTPS\". "
                                "Messages no rule matches pass unchanged."),
                             this);
    intro->setWordWrap(true);
    layout->addWidget(intro);

    auto *row = new QHBoxLayout;
    m_list = new QTreeWidget(this);
    m_list->setColumnCount(4);
    m_list->setHeaderLabels({tr("Name"), tr("Stages"), tr("URLs"), tr("Action")});
    m_list->setRootIsDecorated(false);
    m_list->setAllColumnsShowFocus(true);
    m_list->setSelectionMode(QAbstractItemView::ExtendedSelection);
    m_list->header()->resizeSection(ColName, 150);
    m_list->header()->resizeSection(ColStages, 170);
    m_list->header()->resizeSection(ColUrls, 260);
    row->addWidget(m_list, 1);

    auto *side = new QVBoxLayout;
    auto *addButton = new QPushButton(tr("&Add..."), this);
    m_editButton = new QPushButton(tr("&Edit..."), this);
    m_cloneButton = new QPushButton(tr("C&lone"), this);
    m_removeButton = new QPushButton(tr("&Remove"), this);
    m_upButton = new QPushButton(icons::arrowUp(), QString(), this);
    m_downButton = new QPushButton(icons::arrowDown(), QString(), this);
    m_upButton->setToolTip(tr("Move up"));
    m_downButton->setToolTip(tr("Move down"));
    side->addWidget(addButton);
    side->addWidget(m_editButton);
    side->addWidget(m_cloneButton);
    side->addWidget(m_removeButton);
    side->addSpacing(12);
    side->addWidget(m_upButton);
    side->addWidget(m_downButton);
    side->addStretch(1);
    auto *importButton = new QPushButton(tr("&Import..."), this);
    m_exportButton = new QPushButton(tr("E&xport..."), this);
    importButton->setToolTip(tr("Add rules from a JSON file exported by WinRoute."));
    m_exportButton->setToolTip(tr("Save the rules to a JSON file, to keep or share them. "
                                  "With some rules selected, you can export just those."));
    side->addWidget(importButton);
    side->addWidget(m_exportButton);
    connect(importButton, &QPushButton::clicked, this, &EditRulesDialog::importRules);
    connect(m_exportButton, &QPushButton::clicked, this, &EditRulesDialog::exportRules);
    row->addLayout(side);
    layout->addLayout(row, 1);

    auto *box = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel | QDialogButtonBox::Apply, this);
    box->button(QDialogButtonBox::Apply)->setToolTip(tr("Put the rules in force now, to try them, without saving them. "
                                                        "OK saves them; Cancel goes back to the saved rules."));
    layout->addWidget(box);
    connect(box, &QDialogButtonBox::accepted, this, &QDialog::accept);
    connect(box, &QDialogButtonBox::rejected, this, &QDialog::reject);
    connect(box->button(QDialogButtonBox::Apply), &QPushButton::clicked, this, [this] { apply(m_rules); });
    setWindowFlags(windowFlags() | Qt::WindowMinMaxButtonsHint);

    connect(addButton, &QPushButton::clicked, this, &EditRulesDialog::add);
    connect(m_editButton, &QPushButton::clicked, this, &EditRulesDialog::edit);
    connect(m_cloneButton, &QPushButton::clicked, this, &EditRulesDialog::clone);
    connect(m_removeButton, &QPushButton::clicked, this, &EditRulesDialog::remove);
    connect(m_upButton, &QPushButton::clicked, this, [this] { move(-1); });
    connect(m_downButton, &QPushButton::clicked, this, [this] { move(1); });
    connect(m_list, &QTreeWidget::itemDoubleClicked, this, &EditRulesDialog::edit);
    connect(m_list, &QTreeWidget::itemSelectionChanged, this, &EditRulesDialog::updateButtons);
    connect(m_list, &QTreeWidget::itemChanged, this, [this](QTreeWidgetItem *item, int col) {
        const int i = m_list->indexOfTopLevelItem(item);
        if (col == ColName && i >= 0 && i < m_rules.size())
            m_rules[i].enabled = item->checkState(ColName) == Qt::Checked;
    });

    resize(760, 440);
    rebuild(0);
}

void EditRulesDialog::rebuild(int select)
{
    m_list->blockSignals(true);
    m_list->clear();
    for (const EditRule &r : m_rules) {
        const QString urls = r.urls.trimmed().isEmpty() ? tr("Any") : r.urls.trimmed();
        auto *item = new QTreeWidgetItem(m_list, {r.name, stagesText(r.stages), urls, actionText(r.action)});
        item->setIcon(ColAction, actionIcon(r.action));
        item->setFlags(item->flags() | Qt::ItemIsUserCheckable);
        item->setCheckState(ColName, r.enabled ? Qt::Checked : Qt::Unchecked);
        item->setToolTip(ColUrls, urls);
        item->setToolTip(ColName, r.name);
    }
    m_list->blockSignals(false);
    if (QTreeWidgetItem *item = m_list->topLevelItem(qMin(select, m_list->topLevelItemCount() - 1)))
        m_list->setCurrentItem(item);
    updateButtons();
}

void EditRulesDialog::updateButtons()
{
    const qsizetype n = m_list->selectedItems().size();
    m_editButton->setEnabled(n == 1);
    m_cloneButton->setEnabled(n == 1);
    m_removeButton->setEnabled(n > 0);
    m_exportButton->setEnabled(!m_rules.isEmpty());
    const int i = n == 1 ? m_list->indexOfTopLevelItem(m_list->selectedItems().first()) : -1;
    m_upButton->setEnabled(i > 0);
    m_downButton->setEnabled(i >= 0 && i < m_rules.size() - 1);
}

void EditRulesDialog::move(int delta)
{
    const QList<QTreeWidgetItem *> sel = m_list->selectedItems();
    if (sel.size() != 1)
        return;
    const int i = m_list->indexOfTopLevelItem(sel.first());
    const int j = i + delta;
    if (i < 0 || j < 0 || j >= m_rules.size())
        return;
    m_rules.swapItemsAt(i, j);
    rebuild(j);
}

void EditRulesDialog::apply(const QList<EditRule> &rules)
{
    m_applied = true;
    if (onApply)
        onApply(rules);
}

void EditRulesDialog::add()
{
    EditRule r;
    r.name = tr("New");
    const QList<QTreeWidgetItem *> sel = m_list->selectedItems();
    int at = sel.size() == 1 ? m_list->indexOfTopLevelItem(sel.first()) : -1;
    if (at < 0)
        at = int(m_rules.size());
    if (!editRule(&r, [this, at](const EditRule &edited) {
            QList<EditRule> list = m_rules;
            list.insert(at, edited);
            return list;
        }))
        return;
    m_rules.insert(at, r);
    rebuild(at);
    if (m_applied)
        apply(m_rules);
}

void EditRulesDialog::edit()
{
    const QList<QTreeWidgetItem *> sel = m_list->selectedItems();
    if (sel.size() != 1)
        return;
    const int i = m_list->indexOfTopLevelItem(sel.first());
    if (i < 0 || i >= m_rules.size())
        return;
    EditRule r = m_rules[i];
    if (!editRule(&r, [this, i](const EditRule &edited) {
            QList<EditRule> list = m_rules;
            list[i] = edited;
            return list;
        }))
        return;
    m_rules[i] = r;
    rebuild(i);
    if (m_applied)
        apply(m_rules);
}

void EditRulesDialog::clone()
{
    const QList<QTreeWidgetItem *> sel = m_list->selectedItems();
    if (sel.size() != 1)
        return;
    const int i = m_list->indexOfTopLevelItem(sel.first());
    if (i < 0 || i >= m_rules.size())
        return;
    EditRule r = m_rules[i];
    r.name += tr(" (copy)");
    m_rules.insert(i + 1, r);
    rebuild(i + 1);
}

void EditRulesDialog::remove()
{
    QList<int> rows;
    for (QTreeWidgetItem *item : m_list->selectedItems())
        rows << m_list->indexOfTopLevelItem(item);
    if (rows.isEmpty())
        return;
    std::sort(rows.begin(), rows.end(), std::greater<int>());
    for (int r : rows)
        if (r >= 0 && r < m_rules.size())
            m_rules.removeAt(r);
    rebuild(rows.last());
}

static QString rulesDir()
{
    const QString dir = util::appSettings().value(QStringLiteral("trafficEditor/lastDir")).toString();
    return dir.isEmpty() ? QStandardPaths::writableLocation(QStandardPaths::DocumentsLocation) : dir;
}

static void rememberRulesDir(const QString &path)
{
    util::appSettings().setValue(QStringLiteral("trafficEditor/lastDir"), QFileInfo(path).absolutePath());
}

void EditRulesDialog::exportRules()
{
    if (m_rules.isEmpty())
        return;
    QList<int> rows;
    for (QTreeWidgetItem *item : m_list->selectedItems())
        rows << m_list->indexOfTopLevelItem(item);
    std::sort(rows.begin(), rows.end());
    QList<EditRule> rules = m_rules;
    if (!rows.isEmpty() && rows.size() < m_rules.size()) {
        // Some, not all, selected: they may be meant as the export.
        const QString question =
            rows.size() == 1 ? tr("Export the selected rule \"%1\", or all %2 rules?").arg(m_rules[rows.first()].name).arg(m_rules.size())
                             : tr("Export the %1 selected rules, or all %2?").arg(rows.size()).arg(m_rules.size());
        QMessageBox ask(QMessageBox::Question, tr("Export Modify Rules"), question, QMessageBox::Cancel, this);
        QPushButton *selected = ask.addButton(tr("Selected (%1)").arg(rows.size()), QMessageBox::AcceptRole);
        QPushButton *all = ask.addButton(tr("All (%1)").arg(m_rules.size()), QMessageBox::AcceptRole);
        ask.setDefaultButton(selected);
        ask.exec();
        if (ask.clickedButton() == selected) {
            rules.clear();
            for (int r : rows)
                if (r >= 0 && r < m_rules.size())
                    rules << m_rules[r];
        } else if (ask.clickedButton() != all) {
            return;
        }
    }
    const QString path = QFileDialog::getSaveFileName(
        this, tr("Export Modify Rules"), QDir(rulesDir()).filePath(QStringLiteral("winroute-modify-rules.json")),
        tr("Modify rules (*.json);;All files (*)"));
    if (path.isEmpty())
        return;
    rememberRulesDir(path);
    QSaveFile f(path);
    if (!f.open(QIODevice::WriteOnly) || f.write(TrafficEditor::rulesToJson(rules)) < 0 || !f.commit()) {
        QMessageBox::warning(this, tr("Export Modify Rules"), tr("Could not write the file:\n%1").arg(f.errorString()));
        return;
    }
}

void EditRulesDialog::importRules()
{
    const QString path = QFileDialog::getOpenFileName(this, tr("Import Modify Rules"), rulesDir(),
                                                      tr("Modify rules (*.json);;All files (*)"));
    if (path.isEmpty())
        return;
    rememberRulesDir(path);
    QFile f(path);
    if (!f.open(QIODevice::ReadOnly)) {
        QMessageBox::warning(this, tr("Import Modify Rules"), tr("Could not read the file:\n%1").arg(f.errorString()));
        return;
    }
    QList<EditRule> imported;
    QString error;
    if (!TrafficEditor::rulesFromJson(f.readAll(), &imported, &error)) {
        QMessageBox::warning(this, tr("Import Modify Rules"), error);
        return;
    }
    if (imported.isEmpty()) {
        QMessageBox::information(this, tr("Import Modify Rules"), tr("The file has no rules."));
        return;
    }
    int at = int(m_rules.size());
    if (!m_rules.isEmpty()) {
        QMessageBox ask(QMessageBox::Question, tr("Import Modify Rules"),
                        tr("The file has %1 rules. Add them after the current %2 rules, or replace the current rules?")
                            .arg(imported.size()).arg(m_rules.size()),
                        QMessageBox::Cancel, this);
        QPushButton *append = ask.addButton(tr("Add"), QMessageBox::AcceptRole);
        QPushButton *replace = ask.addButton(tr("Replace"), QMessageBox::DestructiveRole);
        ask.setDefaultButton(append);
        ask.exec();
        if (ask.clickedButton() == replace) {
            m_rules.clear();
            at = 0;
        } else if (ask.clickedButton() != append) {
            return;
        }
    }
    m_rules.append(imported);
    rebuild(at);
    if (m_applied)
        apply(m_rules);
}

bool EditRulesDialog::editRule(EditRule *rule, const std::function<QList<EditRule>(const EditRule &)> &placed)
{
    QDialog dlg(this);
    dlg.setWindowTitle(tr("Modify Rule"));
    dlg.setWindowFlags(dlg.windowFlags() | Qt::WindowMinMaxButtonsHint);
    auto *layout = new QVBoxLayout(&dlg);

    // What it matches.
    auto *matchBox = new QGroupBox(tr("Matches"), &dlg);
    auto *form = new QFormLayout(matchBox);
    auto *name = new QLineEdit(rule->name, &dlg);
    form->addRow(tr("Name:"), name);

    auto *sources = new QHBoxLayout;
    auto *local = new QCheckBox(tr("This computer"), &dlg);
    auto *gateway = new QCheckBox(tr("Proxy gateway"), &dlg);
    local->setChecked(rule->local);
    gateway->setChecked(rule->gateway);
    sources->addWidget(local);
    sources->addWidget(gateway);
    sources->addStretch(1);
    form->addRow(tr("Source:"), sources);

    auto *apps = new QLineEdit(rule->applications, &dlg);
    apps->setPlaceholderText(tr("Any program; or such as chrome.exe; *\\steam\\*"));
    form->addRow(tr("Applications:"), apps);
    auto *urls = new QLineEdit(rule->urls, &dlg);
    urls->setPlaceholderText(tr("Any URL; or such as *.example.com/api/*; wss://chat.example.com/*"));
    urls->setToolTip(tr("Wildcards (* and ?), several separated by \";\". A pattern without \"://\" matches the URL "
                        "without its scheme. WebSocket messages match their ws:// or wss:// URL as well as the http(s) one."));
    form->addRow(tr("URLs:"), urls);
    auto *methods = new QLineEdit(rule->methods, &dlg);
    methods->setPlaceholderText(tr("Any method; or such as GET; POST"));
    form->addRow(tr("Methods:"), methods);

    auto *stages = new QHBoxLayout;
    QList<QPair<EditStage, QCheckBox *>> stageBoxes;
    for (EditStage s : {EditStage::Request, EditStage::Response, EditStage::WsSend, EditStage::WsReceive}) {
        auto *b = new QCheckBox(editStageText(s), &dlg);
        b->setChecked(rule->stages & int(s));
        stages->addWidget(b);
        stageBoxes << qMakePair(s, b);
    }
    stages->addStretch(1);
    form->addRow(tr("Stages:"), stages);
    layout->addWidget(matchBox);

    // What happens.
    auto *actionBox = new QGroupBox(tr("Action"), &dlg);
    auto *actionLayout = new QVBoxLayout(actionBox);
    auto *actionForm = new QFormLayout;
    auto *action = new QComboBox(&dlg);
    for (EditAction a : {EditAction::Pass, EditAction::Drop, EditAction::Breakpoint, EditAction::Script})
        action->addItem(actionIcon(a), actionText(a), int(a));
    action->setCurrentIndex(action->findData(int(rule->action)));
    actionForm->addRow(tr("Action:"), action);

    auto *dropRow = new QHBoxLayout;
    auto *respond = new QRadioButton(tr("Answer with status"), &dlg);
    auto *status = new QSpinBox(&dlg);
    status->setRange(100, 599);
    status->setValue(rule->dropStatus);
    auto *close = new QRadioButton(tr("Close the connection"), &dlg);
    (rule->dropMode == DropMode::Close ? close : respond)->setChecked(true);
    dropRow->addWidget(respond);
    dropRow->addWidget(status);
    dropRow->addSpacing(16);
    dropRow->addWidget(close);
    dropRow->addStretch(1);
    actionForm->addRow(tr("When dropped:"), dropRow);
    actionLayout->addLayout(actionForm);
    auto *dropHint = new QLabel(tr("A dropped request is not sent to the server; a dropped response is replaced; a "
                                   "dropped WebSocket message is left out. This applies to drops by a breakpoint or "
                                   "a script as well."),
                                &dlg);
    dropHint->setWordWrap(true);
    dropHint->setEnabled(false);
    actionLayout->addWidget(dropHint);

    // The script.
    auto *scriptBox = new QWidget(&dlg);
    auto *scriptLayout = new QVBoxLayout(scriptBox);
    scriptLayout->setContentsMargins(0, 0, 0, 0);
    auto *scriptBar = new QHBoxLayout;
    auto *language = new QComboBox(&dlg);
    for (const QString &l : scriptbackend::languages())
        language->addItem(scriptbackend::displayName(l), l);
    language->setCurrentIndex(qMax(0, language->findData(rule->scriptLanguage)));
    auto *templateButton = new QPushButton(tr("Insert Template"), &dlg);
    auto *checkButton = new QPushButton(tr("Check"), &dlg);
    scriptBar->addWidget(new QLabel(tr("Language:"), &dlg));
    scriptBar->addWidget(language);
    scriptBar->addStretch(1);
    scriptBar->addWidget(templateButton);
    scriptBar->addWidget(checkButton);
    scriptLayout->addLayout(scriptBar);
    auto *script = new QPlainTextEdit(rule->script, &dlg);
    script->setFont(QFontDatabase::systemFont(QFontDatabase::FixedFont));
    script->setLineWrapMode(QPlainTextEdit::NoWrap);
    script->setTabStopDistance(script->fontMetrics().horizontalAdvance(u' ') * 4);
    script->setPlaceholderText(tr("function handler(event, context) { ... }  (\"Insert Template\" for a start)"));
    scriptLayout->addWidget(script, 1);
    auto *scriptHint = new QLabel(tr("The script's handler(event, context) gets each message as plain data and returns "
                                     "what to do: null to pass it on, {action: \"drop\"}, {action: \"replace\", ...} or "
                                     "{action: \"respond\", ...}. It has %1 seconds per message.")
                                      .arg(TrafficEditor::kScriptTimeoutMs / 1000),
                                  &dlg);
    scriptHint->setWordWrap(true);
    scriptHint->setEnabled(false);
    scriptLayout->addWidget(scriptHint);
    actionLayout->addWidget(scriptBox, 1);
    layout->addWidget(actionBox, 1);

    auto *buttons = new QDialogButtonBox(QDialogButtonBox::Ok | QDialogButtonBox::Cancel | QDialogButtonBox::Apply, &dlg);
    QPushButton *applyButton = buttons->button(QDialogButtonBox::Apply);
    applyButton->setToolTip(tr("Put the rule in force now as it stands, to try it on live traffic, without saving it "
                               "or closing (Ctrl+S). Edit and apply again as often as needed; OK keeps it, Cancel "
                               "takes it back."));
    applyButton->setShortcut(QKeySequence::Save);
    auto *appliedLabel = new QLabel(&dlg);
    appliedLabel->setEnabled(false);
    auto *buttonRow = new QHBoxLayout;
    buttonRow->addWidget(appliedLabel, 1);
    buttonRow->addWidget(buttons);
    layout->addLayout(buttonRow);

    const auto currentAction = [action] { return EditAction(action->currentData().toInt()); };
    const auto update = [&] {
        const EditAction a = currentAction();
        scriptBox->setVisible(a == EditAction::Script);
        const bool canDrop = a != EditAction::Pass;
        respond->setEnabled(canDrop);
        close->setEnabled(canDrop);
        status->setEnabled(canDrop && respond->isChecked());
    };
    connect(action, &QComboBox::currentIndexChanged, &dlg, update);
    connect(respond, &QRadioButton::toggled, &dlg, update);
    // A menu of templates, one for each kind of use.
    auto *templateMenu = new QMenu(templateButton);
    templateButton->setMenu(templateMenu);
    connect(templateMenu, &QMenu::aboutToShow, &dlg, [&, templateMenu] {
        templateMenu->clear();
        for (const ScriptBackend::Template &t : TrafficEditor::scriptTemplates(language->currentData().toString())) {
            const QString code = t.code;
            templateMenu->addAction(t.title, &dlg, [&, code] {
                // A script has one handler: a template replaces what is there.
                if (!script->toPlainText().trimmed().isEmpty()
                    && QMessageBox::question(&dlg, dlg.windowTitle(), tr("Replace the current script with the template?"))
                           != QMessageBox::Yes)
                    return;
                script->setPlainText(code);
            });
        }
    });
    connect(checkButton, &QPushButton::clicked, &dlg, [&] {
        const QString error = TrafficEditor::checkScript(language->currentData().toString(), script->toPlainText());
        if (error.isEmpty())
            QMessageBox::information(&dlg, dlg.windowTitle(), tr("The script is fine."));
        else
            QMessageBox::warning(&dlg, dlg.windowTitle(), tr("The script has an error:\n\n%1").arg(error));
    });
    connect(buttons, &QDialogButtonBox::rejected, &dlg, &QDialog::reject);
    // The rule as the fields stand.
    const auto collect = [&] {
        EditRule r = *rule;
        r.name = name->text().trimmed();
        r.local = local->isChecked();
        r.gateway = gateway->isChecked();
        r.applications = apps->text().trimmed();
        r.urls = urls->text().trimmed();
        r.methods = methods->text().trimmed();
        r.stages = 0;
        for (const auto &p : stageBoxes)
            if (p.second->isChecked())
                r.stages |= int(p.first);
        r.action = currentAction();
        r.dropMode = close->isChecked() ? DropMode::Close : DropMode::Respond;
        r.dropStatus = status->value();
        r.scriptLanguage = language->currentData().toString();
        r.script = script->toPlainText();
        return r;
    };
    const auto validate = [&] {
        int st = 0;
        for (const auto &p : stageBoxes)
            if (p.second->isChecked())
                st |= int(p.first);
        if (st == 0) {
            QMessageBox::warning(&dlg, dlg.windowTitle(), tr("Choose at least one stage."));
            return false;
        }
        if (!local->isChecked() && !gateway->isChecked()) {
            QMessageBox::warning(&dlg, dlg.windowTitle(), tr("Choose at least one source."));
            return false;
        }
        if (currentAction() == EditAction::Script) {
            const QString error = TrafficEditor::checkScript(language->currentData().toString(), script->toPlainText());
            if (!error.isEmpty()) {
                QMessageBox::warning(&dlg, dlg.windowTitle(), tr("The script has an error:\n\n%1").arg(error));
                return false;
            }
        }
        return true;
    };
    bool applied = false;   // this editor put its rule in force for a try
    connect(buttons, &QDialogButtonBox::accepted, &dlg, [&] {
        if (validate())
            dlg.accept();
    });
    connect(applyButton, &QPushButton::clicked, &dlg, [&] {
        if (!validate())
            return;
        apply(placed(collect()));
        applied = true;
        appliedLabel->setText(tr("Applied at %1, not saved yet").arg(QTime::currentTime().toString(QStringLiteral("HH:mm:ss"))));
    });

    // An empty script starts from the template for the stages chosen.
    const auto checkedStages = [&] {
        int st = 0;
        for (const auto &p : stageBoxes)
            if (p.second->isChecked())
                st |= int(p.first);
        return st;
    };
    if (rule->action == EditAction::Script && rule->script.trimmed().isEmpty())
        script->setPlainText(TrafficEditor::scriptTemplate(rule->scriptLanguage, rule->stages));
    connect(action, &QComboBox::currentIndexChanged, &dlg, [&] {
        if (currentAction() == EditAction::Script && script->toPlainText().trimmed().isEmpty())
            script->setPlainText(TrafficEditor::scriptTemplate(language->currentData().toString(), checkedStages()));
    });
    update();
    dlg.resize(720, currentAction() == EditAction::Script ? 680 : 420);
    if (dlg.exec() != QDialog::Accepted) {
        // What was tried here is taken back.
        if (applied)
            apply(m_rules);
        return false;
    }
    *rule = collect();
    return true;
}
