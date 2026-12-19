#pragma once

#include "core/TrafficEditor.h"

#include <QDialog>

#include <functional>

class QPushButton;
class QTreeWidget;

// "Modify Rules": the ordered list of intercept-and-modify rules. Each names
// the messages it matches (source, programs, URLs, methods, stages) and what
// happens to them: pass unchanged, drop, a breakpoint, or a script. The first
// rule that matches decides. Kept in WinRoute.ini, not in a profile.
class EditRulesDialog : public QDialog {
    Q_OBJECT
public:
    explicit EditRulesDialog(const QList<EditRule> &rules, QWidget *parent = nullptr);
    QList<EditRule> rules() const { return m_rules; }

    // "Apply": puts rules in force for a try, without saving them or closing.
    // The caller restores the saved rules if the dialog is then cancelled.
    std::function<void(const QList<EditRule> &)> onApply;
    bool applied() const { return m_applied; }

    static QString actionText(EditAction a);
    static QString stagesText(int stages);

private:
    void rebuild(int select);
    void add();
    void edit();
    void clone();
    void remove();
    void move(int delta);
    void updateButtons();
    void exportRules();
    void importRules();
    // The rule editor; false when cancelled. `placed` gives the whole list with
    // the rule as edited in its place, for trying it out with "Apply".
    bool editRule(EditRule *rule, const std::function<QList<EditRule>(const EditRule &)> &placed);
    void apply(const QList<EditRule> &rules);

    QTreeWidget *m_list = nullptr;
    QPushButton *m_editButton = nullptr;
    QPushButton *m_cloneButton = nullptr;
    QPushButton *m_removeButton = nullptr;
    QPushButton *m_upButton = nullptr;
    QPushButton *m_downButton = nullptr;
    QPushButton *m_exportButton = nullptr;
    QList<EditRule> m_rules;
    bool m_applied = false;   // rules were put in force for a try
};
